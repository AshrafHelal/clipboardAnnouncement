# Building version 1.3

Use CPython 3.13.17 with zlib 1.3.1 to reproduce the Windows release.
No additional Python packages, running NVDA instance or network access are
needed. Run the commands from the repository root.

To build in memory and compare the SHA-256 digest with the release:

```console
python build.py --check
```

To write `ClipboardAnnouncement-1.3.nvda-addon` in the current directory:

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

* File: `ClipboardAnnouncement-1.3.nvda-addon`
* Size: 199592 bytes
* SHA-256: `8c41f7b0e62807561f3467388fdf01b66a833ccddd65b42510ff73213bff08af`

The archive uses sorted member names, fixed ZIP timestamps and DEFLATE
level 9. Preserve the original line endings as specified in `.gitattributes`.
Other compression libraries, including zlib-ng, may produce different ZIP
bytes even when all extracted files match. `--check` requires an exact match.
