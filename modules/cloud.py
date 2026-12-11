
"""TRACE cloud forensic analysis engine."""

import hashlib
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

MAX_ARCHIVE_SIZE = 512 * 1024 * 1024
MAX_EXPANDED_SIZE = 1024 * 1024 * 1024
MAX_ENTRIES = 10000


def sha256_file(path):
    digest = hashlib.sha256()

    with Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)

    return digest.hexdigest()


def validate_archive(path):
    path = Path(path)

    if not path.is_file():
        raise ValueError("Evidence archive does not exist")

    if path.stat().st_size > MAX_ARCHIVE_SIZE:
        raise ValueError("Archive exceeds supported size limit")

    with ZipFile(path, "r") as archive:
        entries = archive.infolist()

        if len(entries) > MAX_ENTRIES:
            raise ValueError("Archive contains too many entries")

        if sum(e.file_size for e in entries) > MAX_EXPANDED_SIZE:
            raise ValueError("Expanded archive exceeds size limit")

        seen = set()

        for entry in entries:
            original = entry.orig_filename
            name = entry.filename
            member = PurePosixPath(original)

            if (
                original != name
                or "\x00" in original
                or member.is_absolute()
                or ".." in member.parts
                or "\\" in original
                or ":" in original
                or not member.parts
            ):
                raise ValueError(
                    f"Unsafe archive path: {original!r}"
                )

            key = member.as_posix().casefold()

            if key in seen:
                raise ValueError(f"Duplicate archive entry: {name}")

            seen.add(key)

            if entry.flag_bits & 1:
                raise ValueError("Encrypted entries are unsupported")

            mode = (entry.external_attr >> 16) & 0o170000

            if mode == 0o120000:
                raise ValueError("Symbolic links are unsupported")

        corrupted = archive.testzip()

        if corrupted is not None:
            raise ValueError(f"Corrupted archive entry: {corrupted}")

        return {
            "archive_size": path.stat().st_size,
            "entry_count": len(entries),
            "file_count": sum(not e.is_dir() for e in entries),
            "expanded_size": sum(e.file_size for e in entries),
            "crc_validation": "PASS",
        }


def inspect_archive(path):
    path = Path(path)

    before = sha256_file(path)
    validation = validate_archive(path)
    files = {}

    with ZipFile(path, "r") as archive:
        for entry in archive.infolist():
            if entry.is_dir():
                continue

            digest = hashlib.sha256()

            with archive.open(entry, "r") as source:
                for block in iter(
                    lambda: source.read(1024 * 1024), b""
                ):
                    digest.update(block)

            files[entry.filename] = {
                "sha256": digest.hexdigest(),
                "size": entry.file_size,
                "compressed_size": entry.compress_size,
                "crc32": f"{entry.CRC:08x}",
                "zip_timestamp": list(entry.date_time),
            }

    after = sha256_file(path)

    if before != after:
        raise RuntimeError("Evidence changed during examination")

    return {
        "archive": str(path.resolve()),
        "validation": validation,
        "integrity": {
            "before": before,
            "after": after,
            "unchanged": True,
        },
        "files": files,
    }
