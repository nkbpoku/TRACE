"""TRACE cross-platform evidence integrity module."""

import hashlib
import re
from pathlib import Path, PurePosixPath, PureWindowsPath


def sha256_file(file_path):
    """Calculate the SHA-256 hash of a file."""
    digest = hashlib.sha256()

    with open(file_path, "rb") as file:
        for block in iter(lambda: file.read(1048576), b""):
            digest.update(block)

    return digest.hexdigest()


def is_junction(path):
    """Detect Windows directory junctions."""
    return getattr(path, "is_junction", lambda: False)()


def validate_directory(directory):
    """Validate the evidence directory and its parent paths."""
    directory = Path(directory).absolute()

    for item in (directory, *directory.parents):
        if item.is_symlink():
            raise ValueError(
                f"Symbolic link in evidence path: {item}"
            )

        if is_junction(item):
            raise ValueError(
                f"Junction in evidence path: {item}"
            )

    directory = directory.resolve()

    if not directory.is_dir():
        raise ValueError("Invalid evidence directory")

    return directory


def normalise_manifest_path(name):
    """Convert manifest paths into portable relative paths."""
    if not isinstance(name, str) or not name:
        raise ValueError("Invalid manifest path")

    if "\x00" in name:
        raise ValueError("Invalid manifest path")

    windows = PureWindowsPath(name)
    portable = name.replace("\\", "/")
    relative = PurePosixPath(portable)

    if (
        windows.drive
        or windows.root
        or relative.is_absolute()
        or ".." in relative.parts
    ):
        raise ValueError("Unsafe manifest path")

    if not relative.parts:
        raise ValueError("Empty manifest path")

    for part in relative.parts:
        if ":" in part:
            raise ValueError("Unsafe manifest path component")

    return relative.as_posix()


def hash_evidence(directory):
    """Generate portable SHA-256 fingerprints of evidence files."""
    directory = validate_directory(directory)
    hashes = {}

    for file in sorted(directory.rglob("*")):
        if file.is_symlink():
            continue

        if is_junction(file):
            raise ValueError(f"Junction detected: {file}")

        if file.is_dir():
            continue

        if not file.is_file():
            raise ValueError(
                f"Unsupported filesystem object: {file}"
            )

        relative = file.relative_to(directory).as_posix()
        canonical = normalise_manifest_path(relative)

        if canonical != relative:
            raise ValueError(
                f"Non-portable evidence path: {relative}"
            )

        if canonical in hashes:
            raise ValueError(
                f"Duplicate evidence path: {canonical}"
            )

        hashes[canonical] = sha256_file(file)

    return dict(sorted(hashes.items()))


def verify_evidence(
    directory,
    expected_hashes,
    strict=True
):
    """Verify evidence against a portable SHA-256 manifest."""
    directory = validate_directory(directory)

    if not isinstance(expected_hashes, dict) or not expected_hashes:
        raise ValueError("Empty or invalid hash manifest")

    results = {}
    canonical_paths = set()

    for name, expected in expected_hashes.items():
        try:
            canonical = normalise_manifest_path(name)
        except ValueError:
            results[name] = "UNSAFE_PATH"
            continue

        if canonical in canonical_paths:
            raise ValueError(
                f"Duplicate manifest path: {canonical}"
            )

        canonical_paths.add(canonical)

        if (
            not isinstance(expected, str)
            or not re.fullmatch(r"[0-9a-fA-F]{64}", expected)
        ):
            results[name] = "INVALID_HASH"
            continue

        relative = PurePosixPath(canonical)
        file = directory.joinpath(*relative.parts)

        paths = (file, *file.parents)

        if any(item.is_symlink() for item in paths):
            results[name] = "UNSUPPORTED_SYMLINK"
            continue

        if any(is_junction(item) for item in paths):
            results[name] = "UNSUPPORTED_JUNCTION"
            continue

        if not file.resolve().is_relative_to(directory):
            results[name] = "UNSAFE_PATH"
            continue

        if not file.is_file():
            results[name] = "MISSING_OR_UNSUPPORTED"
            continue

        actual = sha256_file(file)

        results[name] = (
            "MATCH"
            if actual == expected.lower()
            else "MISMATCH"
        )

    if strict:
        actual_hashes = hash_evidence(directory)

        for name in actual_hashes:
            if name not in canonical_paths:
                results[name] = "UNEXPECTED_FILE"

    return results