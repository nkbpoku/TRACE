"""TRACE ZIP timestamp examination and normalisation."""

import hashlib
import struct
from pathlib import Path
from zipfile import ZipFile

from modules.cloud import validate_archive, sha256_file


def normalise_archive(path):
    path = Path(path)

    original_hash = sha256_file(path)
    validate_archive(path)

    data = bytearray(path.read_bytes())

    if hashlib.sha256(data).hexdigest() != original_hash:
        raise RuntimeError("Archive changed during examination")

    timestamps = []
    offsets = set()

    with ZipFile(path, "r") as archive:
        central_offset = archive.start_dir

        for entry in archive.infolist():
            local_offset = entry.header_offset

            if data[local_offset:local_offset + 4] != b"PK\x03\x04":
                raise ValueError("Invalid local ZIP header")

            if data[central_offset:central_offset + 4] != b"PK\x01\x02":
                raise ValueError("Invalid central directory header")

            local_start = local_offset + 10
            central_start = central_offset + 12

            local_time = bytes(data[local_start:local_start + 4])
            central_time = bytes(data[central_start:central_start + 4])

            timestamps.append({
                "filename": entry.filename,
                "zip_timestamp": list(entry.date_time),
                "local_timestamp_hex": local_time.hex(),
                "central_timestamp_hex": central_time.hex()
            })

            offsets.update(range(local_start, local_start + 4))
            offsets.update(range(central_start, central_start + 4))

            name_length, extra_length, comment_length = struct.unpack_from(
                "<HHH", data, central_offset + 28
            )

            central_offset += (
                46 + name_length + extra_length + comment_length
            )

    for offset in offsets:
        data[offset] = 0

    normalised_hash = hashlib.sha256(data).hexdigest()

    if sha256_file(path) != original_hash:
        raise RuntimeError("Original archive integrity changed")

    return {
        "original_sha256": original_hash,
        "normalised_sha256": normalised_hash,
        "archive_size": len(data),
        "timestamp_bytes_normalised": len(offsets),
        "entry_count": len(timestamps),
        "timestamps": timestamps,
        "original_unchanged": True
    }


def compare_timestamps(before_path, after_path):
    before = normalise_archive(before_path)
    after = normalise_archive(after_path)

    original_match = (
        before["original_sha256"] == after["original_sha256"]
    )

    normalised_match = (
        before["normalised_sha256"] == after["normalised_sha256"]
    )

    if original_match:
        classification = "IDENTICAL_ARCHIVES"
    elif normalised_match:
        classification = "ZIP_TIMESTAMP_ONLY_DIFFERENCE"
    else:
        classification = "OTHER_ARCHIVE_DIFFERENCES"

    return {
        "classification": classification,
        "original_hashes_match": original_match,
        "normalised_hashes_match": normalised_match,
        "before": before,
        "after": after,
        "limitations": [
            "Only standard ZIP header timestamp fields are normalised.",
            "Extended timestamp fields are not normalised.",
            "ZIP timestamps do not independently establish acquisition time.",
            "Matching normalised hashes do not establish backend deletion or retention."
        ]
    }