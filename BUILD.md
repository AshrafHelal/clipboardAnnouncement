# Building version 1.2

Use CPython 3.13.17 with zlib 1.3.1 to reproduce the Windows release.
No additional Python packages, running NVDA instance or network access are
needed. Run the commands from the repository root.

To build in memory and compare the SHA-256 digest with the release:

```console
python build.py --check
```

To write `ClipboardAnnouncement-1.2.nvda-addon` in the current directory:

```console
python build.py
```

The script refuses to overwrite an existing file. It checks Python syntax,
loads the Arabic translation catalog and verifies the archive contents and
CRC. The package consists of the 33 Python modules in
`addon/globalPlugins/clipboardAnnouncement/`, the main and Arabic manifests,
the English and Arabic HTML guides under `addon/doc/`, and the Arabic `.po`
source and `.mo` catalog. It uses the checked-in catalog
as supplied. After editing the translation source, regenerate the catalog
with GNU gettext before building:

```console
msgfmt --check -o addon/locale/ar/LC_MESSAGES/nvda.mo addon/locale/ar/LC_MESSAGES/nvda.po
```

## Reference artifact

* File: `ClipboardAnnouncement-1.2.nvda-addon`
* Size: 197356 bytes
* SHA-256: `44025f77cc0b9fb77b8fd46a6458225ae9dc96bb2e8a0f3f1480a7d4c3e15cdf`

The archive uses sorted member names, fixed ZIP timestamps and DEFLATE
level 9. Preserve the original line endings as specified in `.gitattributes`.
Other compression libraries, including zlib-ng, may produce different ZIP
bytes even when all extracted files match. `--check` requires an exact match.
