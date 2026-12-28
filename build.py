# SPDX-License-Identifier: GPL-2.0-or-later
"""Build Clipboard Announcement from the release source tree."""
import gettext
import hashlib
import io
from pathlib import Path
import sys
import zipfile
import zlib


SOURCE = Path(__file__).resolve().parent / "addon"
PACKAGE = "ClipboardAnnouncement-1.2.nvda-addon"
RELEASE_SHA256 = "44025f77cc0b9fb77b8fd46a6458225ae9dc96bb2e8a0f3f1480a7d4c3e15cdf"


def build():
    files = {
        "doc/ar/readme.html",
        "doc/en/readme.html",
        "manifest.ini",
        "locale/ar/manifest.ini",
        "locale/ar/LC_MESSAGES/nvda.po",
        "locale/ar/LC_MESSAGES/nvda.mo",
    }
    modules = list((SOURCE / "globalPlugins/clipboardAnnouncement").glob("*.py"))
    if len(modules) != 33 or not any(p.name == "__init__.py" for p in modules):
        raise ValueError("Expected the 33 Python modules of version 1.2")
    files.update(p.relative_to(SOURCE).as_posix() for p in modules)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in sorted(files):
            data = (SOURCE / name).read_bytes()
            if name.endswith(".py"):
                compile(data, name, "exec")
            elif name.endswith(".mo"):
                gettext.GNUTranslations(io.BytesIO(data))
            entry = zipfile.ZipInfo(name, (2026, 12, 26, 0, 0, 0))
            entry.create_system = 0
            entry.external_attr = 32
            archive.writestr(entry, data, zipfile.ZIP_DEFLATED, 9)
    with zipfile.ZipFile(buffer) as archive:
        if archive.testzip() or any(archive.read(n) != (SOURCE / n).read_bytes() for n in files):
            raise ValueError("Archive verification failed")
    return buffer.getvalue()


def main(args):
    if args not in ([], ["--check"]):
        raise SystemExit("Usage: python build.py [--check]")
    data = build()
    digest = hashlib.sha256(data).hexdigest()
    print(f"Python {sys.version.split()[0]}, zlib {zlib.ZLIB_RUNTIME_VERSION}")
    print(f"{len(data)} bytes, SHA-256 {digest}")
    if args:
        if digest != RELEASE_SHA256:
            raise SystemExit("Release checksum mismatch. Check the source and compression library.")
        return
    with Path(PACKAGE).open("xb") as output:
        output.write(data)
    print(PACKAGE)


if __name__ == "__main__":
    main(sys.argv[1:])
