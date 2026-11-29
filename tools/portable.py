# Copyright (c) 2026 ItanBlackwell
# SPDX-License-Identifier: MPL-2.0
# This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
# If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
"""Create the versioned portable ZIP and checksums consumed by the updater."""
from pathlib import Path
import hashlib
import json
import zipfile

root = Path(__file__).resolve().parent.parent
pkg = json.loads((root / "package.json").read_text(encoding="utf-8"))
version = pkg["version"]
out = root / "artifacts"
out.mkdir(exist_ok=True)
name = f"Session-Recovery-Portable-{version}.zip"
paths = [
    "package.json", "README.md", "LICENSE", "LICENSE-MIT-previous.txt",
    "LICENSE-Temp-Sanitize.txt", "Install.cmd", "Update.cmd", "Uninstall.cmd",
    "build.mjs", "tools/portable.py",
]
for folder in ("dist", "src", "installer", "tests"):
    paths.extend(str(p.relative_to(root)).replace("\\", "/") for p in sorted((root / folder).rglob("*")) if p.is_file())
with zipfile.ZipFile(out / name, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
    for rel in sorted(set(paths)):
        archive.write(root / rel, "Session-Recovery/" + rel)
digest = hashlib.sha256((out / name).read_bytes()).hexdigest()
(out / "SHA256SUMS.txt").write_text(f"{digest}  {name}\n", encoding="ascii")
print(out / name)
