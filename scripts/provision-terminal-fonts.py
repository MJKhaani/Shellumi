#!/usr/bin/env python3
"""Explicit, reproducible build-time provisioning; never runs in the application."""
import hashlib
from pathlib import Path
import urllib.request

ROOT = Path(__file__).resolve().parents[1] / "resources" / "fonts"
BASE = "https://raw.githubusercontent.com/ryanoasis/nerd-fonts/v3.4.0/patched-fonts/"
FILES = [
    ("JetBrainsMono/Ligatures/Regular/JetBrainsMonoNerdFontMono-Regular.ttf", "f6934742bfa1737c3fab7c0371b58453db39d82b", "JetBrainsMonoNerdFontMono-Regular.ttf"),
    ("JetBrainsMono/Ligatures/Bold/JetBrainsMonoNerdFontMono-Bold.ttf", "a03c26bc155b31e480d4c75b3dfb4c013125d6f3", "JetBrainsMonoNerdFontMono-Bold.ttf"),
    ("FiraCode/Regular/FiraCodeNerdFontMono-Regular.ttf", "328e61d11f2b0084b5d40d4dcc88d55a910e81d0", "FiraCodeNerdFontMono-Regular.ttf"),
    ("FiraCode/Bold/FiraCodeNerdFontMono-Bold.ttf", "2bb59ceaf2db5f3046c34b6e5243fdcf21b76c35", "FiraCodeNerdFontMono-Bold.ttf"),
    ("Hack/Regular/HackNerdFontMono-Regular.ttf", "2dc643c2e15aecea8dc4529523c865ecf4333e05", "HackNerdFontMono-Regular.ttf"),
    ("Hack/Bold/HackNerdFontMono-Bold.ttf", "d1795b68f43a555ebe7b780f586c973b407f961a", "HackNerdFontMono-Bold.ttf"),
    ("JetBrainsMono/Ligatures/Regular/OFL.txt", "8bee4148c1d54dbf5dae6d6c117fc80414266abb", "JetBrainsMono-LICENSE.txt"),
    ("FiraCode/Regular/LICENSE", "805e0b38b5cfbf78c7269d42ef7096699eec6559", "FiraCode-LICENSE.txt"),
    ("Hack/Regular/LICENSE.md", "08927e504fce744f928c584c6e4a07328f2e94ed", "Hack-LICENSE.txt"),
    ("JetBrainsMono/README.md", "44ef2a3caed2a3fe7b250b07e99c64830a13fdea", "JetBrainsMono-NOTICES.txt"),
    ("FiraCode/README.md", "819446cdc06d57b11f25e9a1bccb6646507df712", "FiraCode-NOTICES.txt"),
    ("Hack/README.md", "29c6869c53dc9a2d528474d3dce86e3452680d94", "Hack-NOTICES.txt"),
]


def git_blob_id(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def main():
    ROOT.mkdir(parents=True, exist_ok=True)
    for path, expected, filename in FILES:
        target = ROOT / filename
        if target.is_file() and git_blob_id(target.read_bytes()) == expected:
            continue
        with urllib.request.urlopen(BASE + path, timeout=60) as response:
            data = response.read(8 * 1024 * 1024 + 1)
        if len(data) > 8 * 1024 * 1024 or git_blob_id(data) != expected:
            raise RuntimeError(f"Font asset integrity mismatch: {filename}")
        temporary = target.with_suffix(target.suffix + ".tmp")
        temporary.write_bytes(data)
        temporary.replace(target)
        print(f"Provisioned {filename}")


if __name__ == "__main__":
    main()
