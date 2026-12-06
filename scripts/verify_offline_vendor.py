#!/usr/bin/env python3
"""Verify offline Cargo vendor directory completeness and SHA-256 file checksums against Cargo.lock."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import tomllib

CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"


def _sha256_file_bytes(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk_bytes = handle.read(65536)
            if not chunk_bytes:
                break
            digest.update(chunk_bytes)
    return digest.hexdigest()


def verify_cargo_lock_vendor_dir(lockfile_path: Path, vendor_dirs: list[Path]) -> tuple[bool, dict[str, object]]:
    """Audit every crates.io package in Cargo.lock against vendored .cargo-checksum.json directories."""
    if not lockfile_path.is_file() or lockfile_path.is_symlink():
        return False, {"error": f"missing or symlinked lockfile: {lockfile_path}"}
    resolved_roots: list[Path] = []
    for raw_dir in vendor_dirs:
        if raw_dir.is_symlink() or not raw_dir.is_dir():
            return False, {"error": f"missing or symlinked vendor directory: {raw_dir}"}
        resolved_roots.append(raw_dir.resolve())
    if not resolved_roots:
        return False, {"error": "at least one vendor directory is required"}

    lock_data = tomllib.loads(lockfile_path.read_text(encoding="utf-8"))
    packages = lock_data.get("package", [])
    if not isinstance(packages, list):
        return False, {"error": "invalid [[package]] table in Cargo.lock"}

    checked_package_count = 0
    checked_file_count = 0
    missing_packages: list[str] = []
    checksum_errors: list[str] = []

    for pkg in packages:
        if not isinstance(pkg, dict) or "source" not in pkg:
            continue
        name = pkg.get("name")
        version = pkg.get("version")
        source = pkg.get("source")
        expected_pkg_sha = pkg.get("checksum")
        if not isinstance(name, str) or not isinstance(version, str) or not isinstance(source, str):
            checksum_errors.append(f"malformed lock entry: {pkg!r}")
            continue
        if source != CRATES_IO_SOURCE:
            checksum_errors.append(f"non-crates.io source not permitted offline: {name}@{version} ({source})")
            continue

        matched_dir: Path | None = None
        for vroot in resolved_roots:
            versioned = vroot / f"{name}-{version}"
            unversioned = vroot / name
            if versioned.is_dir() and not versioned.is_symlink():
                matched_dir = versioned
                break
            if unversioned.is_dir() and not unversioned.is_symlink():
                cargo_toml = unversioned / "Cargo.toml"
                if cargo_toml.is_file() and not cargo_toml.is_symlink():
                    try:
                        manifest = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
                    except (ValueError, OSError):
                        manifest = {}
                    if manifest.get("package", {}).get("version") == version:
                        matched_dir = unversioned
                        break

        if matched_dir is None:
            missing_packages.append(f"{name}@{version}")
            continue

        checksum_file = matched_dir / ".cargo-checksum.json"
        if not checksum_file.is_file() or checksum_file.is_symlink():
            checksum_errors.append(f"{name}@{version}: missing .cargo-checksum.json")
            continue
        try:
            checksum_doc = json.loads(checksum_file.read_text(encoding="utf-8"))
        except (ValueError, OSError) as exc:
            checksum_errors.append(f"{name}@{version}: invalid .cargo-checksum.json ({exc})")
            continue
        if not isinstance(checksum_doc, dict):
            checksum_errors.append(f"{name}@{version}: .cargo-checksum.json root must be an object")
            continue
        recorded_pkg_sha = checksum_doc.get("package")
        if isinstance(expected_pkg_sha, str) and recorded_pkg_sha != expected_pkg_sha:
            checksum_errors.append(
                f"{name}@{version}: package checksum mismatch (got {recorded_pkg_sha!r}, expected {expected_pkg_sha!r})"
            )
            continue
        files_map = checksum_doc.get("files")
        if not isinstance(files_map, dict):
            checksum_errors.append(f"{name}@{version}: missing files map in .cargo-checksum.json")
            continue
        for rel_file, expected_file_sha in sorted(files_map.items()):
            if not isinstance(rel_file, str) or not isinstance(expected_file_sha, str):
                checksum_errors.append(f"{name}@{version}: invalid file checksum entry")
                break
            file_path = matched_dir / rel_file
            if file_path.is_symlink() or not file_path.is_file():
                checksum_errors.append(f"{name}@{version}: missing or symlinked file {rel_file}")
                break
            actual_sha = _sha256_file_bytes(file_path)
            if actual_sha != expected_file_sha:
                checksum_errors.append(f"{name}@{version}: file digest mismatch on {rel_file}")
                break
            checked_file_count += 1
        checked_package_count += 1

    ok = not missing_packages and not checksum_errors
    return ok, {
        "verified": ok,
        "checked_package_count": checked_package_count,
        "checked_file_count": checked_file_count,
        "missing_package_count": len(missing_packages),
        "missing_packages": missing_packages,
        "checksum_errors": checksum_errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--lockfile",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "Cargo.lock",
        help="Path to Cargo.lock",
    )
    parser.add_argument(
        "--vendor-dir",
        type=Path,
        action="append",
        required=True,
        dest="vendor_dirs",
        help="Vendored Cargo crate directory (may be repeated)",
    )
    args = parser.parse_args(argv)
    ok, report = verify_cargo_lock_vendor_dir(args.lockfile, args.vendor_dirs)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
