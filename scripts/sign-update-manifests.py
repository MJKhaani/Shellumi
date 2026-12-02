#!/usr/bin/env python3
"""Sign official package manifests with an offline-provisioned Ed25519 key.

Only the publish job receives the private key. Never print key material.
An unsigned build remains discovery-only; partial configuration is an error.
"""

import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile


def main():
    directory = pathlib.Path(sys.argv[1])
    tag = sys.argv[2]
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?", tag):
        raise SystemExit("Invalid release tag")
    version = tag[1:]
    public = os.environ.get("SHELLUMI_UPDATE_PUBLIC_KEY_HEX", "")
    private = os.environ.get("SHELLUMI_UPDATE_SIGNING_KEY_PEM", "")
    if not public and not private:
        print("Update signing not configured; packages remain manual-install only.")
        return
    if not private or not re.fullmatch(r"[0-9a-fA-F]{64}", public):
        raise SystemExit("Configure both the update signing key and pinned public key")
    expected = {
        f"shellumi-{version}-windows-x86_64.zip",
        f"Shellumi-{version}-macos-arm64.dmg",
        f"Shellumi-{version}-macos-x86_64.dmg",
        f"shellumi_{version}_amd64.deb",
    }
    with tempfile.TemporaryDirectory() as work:
        key = pathlib.Path(work) / "key.pem"
        fd = os.open(key, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(private)
        derived = subprocess.run(
            ["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"],
            check=True,
            capture_output=True,
        ).stdout
        if derived != bytes.fromhex("302a300506032b6570032100" + public):
            raise SystemExit("Release signing key does not match the embedded Ed25519 key")
        for name in sorted(expected):
            package = directory / name
            if not package.is_file():
                raise SystemExit(f"Missing update package: {name}")
            size = package.stat().st_size
            if not 0 < size <= 512 * 1024 * 1024:
                raise SystemExit(f"Package exceeds updater size limits: {name}")
            with package.open("rb") as handle:
                digest = hashlib.file_digest(handle, "sha256").hexdigest()
            manifest = directory / f"{name}.manifest.json"
            signature = directory / f"{name}.manifest.sig"
            manifest.write_bytes(json.dumps({
                "version": version,
                "package_name": name,
                "size": size,
                "sha256": digest,
            }, sort_keys=True, separators=(",", ":")).encode("utf-8"))
            subprocess.run(
                ["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", str(key),
                 "-in", str(manifest), "-out", str(signature)],
                check=True,
                capture_output=True,
            )
            print(f"Signed {name}")


if __name__ == "__main__":
    main()
