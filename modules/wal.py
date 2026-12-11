"""TRACE SQLite WAL analysis and reconstruction engine."""

import struct
from pathlib import Path
from contextlib import closing
from tempfile import TemporaryDirectory
from shutil import copyfileobj


DEFAULT_MAX_DATABASE_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_WAL_FRAMES = 250_000


def parse_wal_header(wal_file):
    """Read and interpret the SQLite WAL header."""
    path = Path(wal_file)

    with path.open("rb") as file:
        header = file.read(32)

    if len(header) != 32:
        raise ValueError("Missing or incomplete WAL header")

    magic, version, page_size, checkpoint, salt1, salt2, c1, c2 = (
        struct.unpack(">8I", header)
    )

    if magic not in (0x377f0682, 0x377f0683):
        raise ValueError("Invalid WAL magic number")

    if page_size < 512 or page_size > 65536 or page_size & (page_size - 1):
        raise ValueError("Invalid WAL page size")

    frame_size = 24 + page_size
    payload_size = path.stat().st_size - 32

    return {
        "magic": hex(magic),
        "version": version,
        "page_size": page_size,
        "checkpoint": checkpoint,
        "salt1": salt1,
        "salt2": salt2,
        "checksum1": c1,
        "checksum2": c2,
        "checksum_order": "<" if magic == 0x377f0682 else ">",
        "frame_size": frame_size,
        "frame_count": payload_size // frame_size,
        "trailing_bytes": payload_size % frame_size
    }


def wal_checksum(data, order, s0=0, s1=0):
    """Calculate SQLite's rolling WAL checksum."""
    if len(data) % 8 != 0:
        raise ValueError("Invalid checksum data length")

    for x, y in struct.iter_unpack(order + "II", data):
        s0 = (s0 + x + s1) & 0xffffffff
        s1 = (s1 + y + s0) & 0xffffffff

    return s0, s1


def validate_wal_header(wal_file):
    """Validate the WAL header checksum."""
    header = parse_wal_header(wal_file)

    with Path(wal_file).open("rb") as file:
        data = file.read(24)

    calculated = wal_checksum(
        data, header["checksum_order"]
    )

    expected = (
        header["checksum1"],
        header["checksum2"]
    )

    return calculated == expected


def validate_wal_frames(
    wal_file,
    max_frames=DEFAULT_MAX_WAL_FRAMES,
    max_database_bytes=DEFAULT_MAX_DATABASE_BYTES
):
    """Validate WAL frames within configured resource limits."""
    if max_frames <= 0 or max_database_bytes <= 0:
        raise ValueError("Resource limits must be positive")

    header = parse_wal_header(wal_file)

    if not validate_wal_header(wal_file):
        raise ValueError("Invalid WAL header checksum")

    if header["version"] != 3007000:
        raise ValueError("Unsupported WAL version")

    if header["frame_count"] > max_frames:
        raise ValueError("WAL frame resource limit exceeded")

    page_size = header["page_size"]
    frames = []
    commits = []
    invalid_frame = None

    s0 = header["checksum1"]
    s1 = header["checksum2"]

    with Path(wal_file).open("rb") as file:
        file.seek(32)

        for number in range(1, header["frame_count"] + 1):
            offset = file.tell()
            raw = file.read(header["frame_size"])

            if len(raw) != header["frame_size"]:
                invalid_frame = number
                break

            page, db_size, salt1, salt2, c1, c2 = (
                struct.unpack(">6I", raw[:24])
            )

            if page == 0 or (salt1, salt2) != (
                header["salt1"], header["salt2"]
            ):
                invalid_frame = number
                break

            calculated = wal_checksum(
                raw[:8] + raw[24:],
                header["checksum_order"],
                s0, s1
            )

            if calculated != (c1, c2):
                invalid_frame = number
                break

            if page * page_size > max_database_bytes:
                raise ValueError(
                    f"WAL page resource limit exceeded at frame {number}"
                )

            if db_size * page_size > max_database_bytes:
                raise ValueError(
                    f"Database size resource limit exceeded at frame {number}"
                )

            s0, s1 = calculated

            frames.append({
                "frame": number,
                "page": page,
                "offset": offset,
                "db_size": db_size
            })

            if db_size != 0:
                commits.append(number)

    return {
        "header": header,
        "frames": frames,
        "commits": commits,
        "invalid_frame": invalid_frame,
        "valid_frames": len(frames),
        "commit_count": len(commits)
    }


def require_valid_wal(
    wal_file,
    max_frames=DEFAULT_MAX_WAL_FRAMES,
    max_database_bytes=DEFAULT_MAX_DATABASE_BYTES
):
    """Return validated WAL metadata or reject invalid evidence."""
    result = validate_wal_frames(
        wal_file,
        max_frames=max_frames,
        max_database_bytes=max_database_bytes
    )

    if result["invalid_frame"] is not None:
        raise ValueError(
            f'Invalid WAL frame detected: '
            f'{result["invalid_frame"]}'
        )

    if result["header"]["trailing_bytes"]:
        raise ValueError("Incomplete trailing WAL data detected")

    return result


def validate_database_header(
    database,
    expected_page_size=None,
    max_database_bytes=DEFAULT_MAX_DATABASE_BYTES
):
    """Validate the main database header and physical size."""
    database = Path(database)

    if max_database_bytes <= 0:
        raise ValueError("Resource limits must be positive")

    size = database.stat().st_size

    if size > max_database_bytes:
        raise ValueError("Main database resource limit exceeded")

    if size < 100:
        raise ValueError("Incomplete SQLite database header")

    with database.open("rb") as file:
        header = file.read(100)

    if len(header) != 100:
        raise ValueError("Incomplete SQLite database header")

    if header[:16] != b"SQLite format 3\x00":
        raise ValueError("Invalid SQLite database header")

    page_size = int.from_bytes(header[16:18], "big")

    if page_size == 1:
        page_size = 65536

    if (
        page_size < 512
        or page_size > 65536
        or page_size & (page_size - 1)
    ):
        raise ValueError("Invalid SQLite database page size")

    if size % page_size != 0:
        raise ValueError("Incomplete SQLite database page detected")

    if header[18] not in (1, 2):
        raise ValueError("Unsupported SQLite write format")

    if header[19] not in (1, 2):
        raise ValueError("Unsupported SQLite read format")

    if (
        expected_page_size is not None
        and page_size != expected_page_size
    ):
        raise ValueError("Database and WAL page sizes differ")

    return {
        "size": size,
        "page_size": page_size,
        "physical_pages": size // page_size
    }


def load_database_image(database, page_size, max_database_bytes):
    """Load the actual database size within configured limits."""
    database = Path(database)

    metadata = validate_database_header(
        database,
        expected_page_size=page_size,
        max_database_bytes=max_database_bytes
    )

    size = metadata["size"]
    image = bytearray(size)

    with database.open("rb") as file:
        view = memoryview(image)

        try:
            position = 0

            while position < size:
                count = file.readinto(view[position:])

                if not count:
                    raise ValueError(
                        "Database size changed during loading"
                    )

                position += count

            if file.read(1):
                raise ValueError(
                    "Database size changed during loading"
                )

        finally:
            view.release()

    return image


def _replay_validated_states(
    database,
    wal_file,
    destination,
    result,
    max_database_bytes=DEFAULT_MAX_DATABASE_BYTES
):
    """Internal replay of previously validated, stable WAL evidence."""

    if result["invalid_frame"] is not None:
        raise ValueError("Invalid WAL frame detected")

    if result["header"]["trailing_bytes"]:
        raise ValueError("Incomplete trailing WAL data detected")

    page_size = result["header"]["page_size"]

    image = load_database_image(
        database, page_size, max_database_bytes
    )

    destination = Path(destination)

    with Path(wal_file).open("rb") as wal:
        for frame in result["frames"]:
            wal.seek(frame["offset"] + 24)
            data = wal.read(page_size)

            if len(data) != page_size:
                raise ValueError("Incomplete WAL page")

            start = (frame["page"] - 1) * page_size
            end = start + page_size

            if start < 0 or end > max_database_bytes:
                raise ValueError("Reconstruction resource limit exceeded")

            if end > len(image):
                image.extend(b"\x00" * (end - len(image)))

            image[start:end] = data

            if frame["db_size"]:
                size = frame["db_size"] * page_size

                if size < 0 or size > max_database_bytes:
                    raise ValueError("Commit resource limit exceeded")

                if size < len(image):
                    del image[size:]
                elif size > len(image):
                    image.extend(b"\x00" * (size - len(image)))

                output = destination.open("xb")

                try:
                    with output:
                        output.write(image)

                    yield frame["frame"], destination

                finally:
                    destination.unlink(missing_ok=True)


def reconstruct_committed_states(
    database,
    wal_file,
    destination,
    max_database_bytes=DEFAULT_MAX_DATABASE_BYTES,
    max_frames=DEFAULT_MAX_WAL_FRAMES
):
    """Validate and reconstruct committed WAL states."""
    result = require_valid_wal(
        wal_file,
        max_frames=max_frames,
        max_database_bytes=max_database_bytes
    )

    yield from _replay_validated_states(
        database,
        wal_file,
        destination,
        result,
        max_database_bytes=max_database_bytes
    )


def reconstruct_database(
    database,
    wal_file,
    commit_frame,
    destination,
    max_database_bytes=DEFAULT_MAX_DATABASE_BYTES,
    max_frames=DEFAULT_MAX_WAL_FRAMES
):
    """Reconstruct and retain one selected committed database state."""
    destination = Path(destination)

    with TemporaryDirectory() as folder:
        historical = Path(folder) / "historical.db"

        with closing(reconstruct_committed_states(
            database,
            wal_file,
            historical,
            max_database_bytes=max_database_bytes,
            max_frames=max_frames
        )) as states:

            for commit, snapshot in states:
                if commit == commit_frame:
                    with snapshot.open("rb") as source:
                        with destination.open("xb") as output:
                            copyfileobj(source, output)

                    return destination

    raise ValueError("Selected frame is not a valid commit boundary")