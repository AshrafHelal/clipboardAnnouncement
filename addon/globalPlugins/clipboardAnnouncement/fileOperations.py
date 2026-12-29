# SPDX-License-Identifier: GPL-2.0-or-later
"""Evidence for bounded, known Explorer file transfers and their Undo/Redo.

Only selected paths or attachment metadata from an observed copy/cut are tracked.
Clipboard and file contents are NEVER read. A first count change, elapsed timer,
or stable-looking progress dialog is never completion evidence.

File metadata runs on one short-lived daemon worker. Rename checks resolve
their own Shell proxy. Unknown batches, folder copies, reparse points, and
unprovable overwrites are left to explicit application completion notifications.
"""

from concurrent.futures import Future
import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field, replace
import ntpath
import os
import stat
from threading import Event, Lock, Thread
from time import monotonic

from .clipboardUIA import shellClient
from .comWindows import _user32
from .security import observationBlocked


_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
_kernel32.GetDriveTypeW.restype = wintypes.UINT
_kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
_kernel32.CreateFileW.restype = wintypes.HANDLE
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL


MAX_FILE_PROOF_ITEMS = 128
CAPTURE_BUDGET = 0.015


@dataclass(frozen=True)
class FileInfo:
    device: int
    inode: int
    size: int
    modified: int
    directory: bool = False
    created: int | None = field(default=None, compare=False)

    @property
    def data(self):
        return self.size, self.modified


def localPath(path):
    drive, _ = ntpath.splitdrive(path)
    return bool(drive and not drive.startswith("\\\\") and _kernel32.GetDriveTypeW(drive + "\\") == 3)


def fileInfo(path, *, allowDirectory=False):
    try:
        info = os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        return None
    # Do not hydrate cloud files, follow links, or pretend one directory's
    # existence proves completion of a recursive directory transfer.
    attributes = getattr(info, "st_file_attributes", 0)
    directory = stat.S_ISDIR(info.st_mode)
    if attributes & (0x400 | 0x1000 | 0x40000 | 0x400000) or not (
        stat.S_ISREG(info.st_mode) or (directory and allowDirectory and info.st_dev and info.st_ino)
    ):
        raise ValueError("Unverifiable directory, link, offline or cloud item")
    return FileInfo(info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, directory,
                    getattr(info, "st_birthtime_ns", info.st_ctime_ns))


def closedForWriting(path):
    # Share READ|DELETE but NOT WRITE. READ_DATA permission participates in
    # Windows' sharing checks; ATTRIBUTES-only opens can bypass those checks!
    # No ReadFile/mapping/content retrieval is ever performed.
    # This cannot succeed while a normal copy writer still has the file open.
    handle = _kernel32.CreateFileW(path, 0x80 | 0x01, 1 | 4, None, 3, 0x00200000, None)
    if handle in (None, 0, ctypes.c_void_p(-1).value):
        return False
    _kernel32.CloseHandle(handle)
    return True


@dataclass
class Source:
    paths: tuple
    sequence: int
    cut: bool
    finalized: bool = False
    attachments: Future | None = None


@dataclass
class Record:
    key: tuple
    paths: tuple
    before: tuple
    after: tuple


@dataclass
class Proof:
    key: tuple
    paths: tuple
    before: tuple
    expected: tuple
    action: str
    record: object = None
    duplicate: Source | None = None
    finalized: Source | None = None
    crossVolumeFolder: tuple | None = None
    attachments: Source | None = None
    attachmentSizes: tuple = ()
    attachmentTimes: tuple = ()
    viewTotal: int | None = None
    viewSelection: frozenset = frozenset()
    closedBatch: tuple | None = None
    crossCopy: Source | None = None

    def matchesUnselected(self, view, selected, result):
        # Users Files can leave the previous selection intact, even when nonempty.
        # Require the exact growth in that view and two matching closed-file
        # snapshots. For a smaller export, require both original timestamps
        # and a source size identified as the MAPI storage size.
        previous, self.closedBatch = self.closedBatch, None
        if (self.viewTotal is None or selected != self.viewSelection
            or len(result) != len(self.attachmentSizes)):
            return False
        for item, size, times in zip(result, self.attachmentSizes, self.attachmentTimes, strict=True):
            if not item.device or not item.inode:
                return False
            if item.size != size and not (0 < item.size < size and times == (item.created, item.modified)):
                return False
        if view.counts() != (self.viewTotal + len(self.paths), len(selected)):
            return False
        self.closedBatch = result
        return previous == result

    def result(self, cancelled):
        readings = []
        truncated = False
        for path, expected, old in zip(self.paths, self.expected, self.before):
            if cancelled.is_set():
                return None
            value = fileInfo(path, allowDirectory=bool(expected and expected.directory))
            if self.attachments is not None:
                if value is None or not closedForWriting(path):
                    return None
            elif expected is None:
                if value is not None:
                    return None
            elif expected.directory:
                # Only a rename of the very same directory, never a recursive
                # copy. The other half of this proof checks the old path is gone.
                if value is None or not value.directory or (value.device, value.inode) != (expected.device, expected.inode):
                    return None
            else:
                if value is None:
                    return None
                if value.data != expected.data:
                    # Some volumes discard sub-millisecond precision. Accept only
                    # exact truncation, never a tolerance around the original time.
                    if not self.crossCopy or value.data != (expected.size, expected.modified // 1_000_000 * 1_000_000):
                        return None
                    truncated = True
                if not closedForWriting(path):
                    return None
            if self.finalized and expected is not None:
                if not value.inode or not expected.inode:
                    return None
                # File IDs are local to one volume. Across volumes even a
                # move creates a new file, then removes the original.
                if self.crossVolumeFolder:
                    if value.device != self.crossVolumeFolder[0]:
                        return None
                elif value.device != expected.device or self.finalized.cut != (value.inode == expected.inode):
                    return None
                if not self.finalized.cut and fileInfo(self.finalized.paths[len(readings)]) != expected:
                    return None
            if self.duplicate:
                original = self.duplicate.paths[len(readings)]
                if (not value.inode or value.device != expected.device or value.inode == expected.inode
                    or fileInfo(original) != expected):
                    return None
            # Pasting identical metadata over an existing file is ambiguous.
            # Require an actual identity/metadata change or a fresh creation.
            if self.action == "paste" and expected is not None and old is not None and value == old:
                return None
            readings.append(value)
        if truncated:
            if any(self.before):
                return None
            for original, expected, value in zip(self.crossCopy.paths, self.expected, readings, strict=True):
                if (cancelled.is_set() or not (expected.device and expected.inode and value.device and value.inode)
                    or expected.device == value.device or fileInfo(original) != expected):
                    return None
        if self.crossVolumeFolder:
            folder = fileInfo(ntpath.dirname(self.paths[0]), allowDirectory=True)
            if not folder or not folder.directory or (folder.device, folder.inode) != self.crossVolumeFolder:
                return None
        if tuple(readings) == self.before:
            return None
        return tuple(readings)


def _focusedPath(resolve, deadline=None):
    from comtypes import IUnknown

    with shellClient():
        if observationBlocked() or (deadline is not None and monotonic() >= deadline):
            return None
        document = resolve()
        try:
            if isinstance(document, IUnknown):
                from comtypes.client.dynamic import Dispatch

                document = Dispatch(document)
            if deadline is not None and monotonic() >= deadline:
                return None
            path = document.FocusedItem.Path
            return ntpath.normcase(ntpath.normpath(path)) if isinstance(path, str) else None
        finally:
            del document


@dataclass
class RenameProof:
    key: tuple
    path: str
    before: FileInfo
    action: str
    currentPath: str = ""
    resolve: object = None

    def result(self, cancelled):
        if self.resolve is not None and not cancelled.is_set():
            self.currentPath = _focusedPath(self.resolve)
        path = self.currentPath
        if cancelled.is_set() or not path or path == self.path or ntpath.dirname(path) != ntpath.dirname(self.path):
            return None
        if fileInfo(self.path) is not None:
            return None
        value = fileInfo(path)
        if value is None or not value.inode or value != self.before or not closedForWriting(path):
            return None
        # Exact same physical file, a different name, and the original name
        # gone. Changing focus to another file or a mere count change fails.
        return None, value


class Tracker:
    def __init__(self):
        self.source = None
        self.undo = []
        self.redo = []
        self._lock = Lock()
        self._busy = False
        self._closed = False

    def copied(self, paths, sequence, cut=False):
        self.source = Source(tuple(paths), sequence, cut) if paths else None

    def capture(self, context, action, sequence):
        if context is None or action not in ("paste", "undo", "redo"):
            return None
        deadline = monotonic() + CAPTURE_BUDGET
        try:
            key, destination = context.key, context.path
            source = self.source
            record = rename = None
            if action == "paste":
                if source is None or source.sequence != sequence:
                    return None
                if source.attachments is not None:
                    if not source.attachments.done():
                        return None
                elif not 0 < len(source.paths) <= MAX_FILE_PROOF_ITEMS:
                    return None
            else:
                history = self.undo if action == "undo" else self.redo
                previous = history[-1].key if history else None
                # Navigating back rebuilds the view. Rebind only a retired view
                # in the same window and folder, never another live tab.
                if previous and (previous == key or (
                    len(previous) == len(key) == 3 and previous[0] and previous[0] == key[0]
                    and previous[2] == key[2] == destination and key[1] and previous[1]
                    and not _user32.IsWindow(wintypes.HWND(previous[1]))
                )):
                    record = history[-1]
                else:
                    rename = context.documentReference()
            # The baseline must predate forwarding. Bound the wait even when
            # one drive or stat call stalls, including on the very last item.
            result, cancelled = Future(), Event()
            def read():
                return _baseline(key, destination, action, source, record, rename, deadline)
            if monotonic() >= deadline or not self._start(read, cancelled, result.set_result):
                return None
            try:
                proof = result.result(timeout=max(0, deadline - monotonic()))
                return proof if monotonic() < deadline else None
            finally:
                cancelled.set()
        except Exception:
            return None

    def check(self, proof, cancelled, callback):
        return self._start(lambda: proof.result(cancelled), cancelled, callback)

    def _start(self, read, cancelled, callback):
        with self._lock:
            if self._closed or self._busy or cancelled.is_set():
                return False
            self._busy = True

        def run():
            result = None
            try:
                result = read()
            except Exception:
                pass
            finally:
                with self._lock:
                    self._busy = False
            if not cancelled.is_set() and not self._closed:
                callback(result)

        try:
            Thread(target=run, name="ClipboardAnnouncementFileMetadata", daemon=True).start()
        except Exception:
            # A resource/startup failure is not an in-flight worker. Restore
            # the guard so the next bounded verification can try again.
            with self._lock:
                self._busy = False
            return False
        return True

    def confirmed(self, proof, result):
        if isinstance(proof, RenameProof):
            paths = proof.path, proof.currentPath
            if proof.action == "undo":
                self.redo.append(Record(proof.key, paths, result, (proof.before, None)))
                self.redo[:] = self.redo[-8:]
            else:
                self.undo.append(Record(proof.key, paths, (proof.before, None), result))
                self.undo[:] = self.undo[-8:]
        elif proof.action == "paste":
            self.undo.append(Record(proof.key, proof.paths, proof.before, result))
            self.undo[:] = self.undo[-8:]
            self.redo.clear()
        elif proof.action == "undo" and self.undo and self.undo[-1] is proof.record:
            record = self.undo.pop()
            record.key = proof.key
            record.before = result  # Restored files can have new physical IDs.
            self.redo.append(record)
        elif proof.action == "redo" and self.redo and self.redo[-1] is proof.record:
            record = self.redo.pop()
            record.key = proof.key
            record.after = result
            self.undo.append(record)

    def clear(self):
        self.source = None
        self.invalidateHistory()

    def invalidateHistory(self):
        self.undo.clear()
        self.redo.clear()

    def job(self, proof, context):
        if not isinstance(proof, RenameProof):
            return proof
        try:
            return replace(proof, resolve=context.documentReference()) if context.key == proof.key else None
        except Exception:
            return None

    def close(self):
        with self._lock:
            self._closed = True
        self.clear()


def _duplicatePaths(originals, deadline):
    # Predict only the first absent Explorer copy name, BEFORE dispatch.
    # Bound all probes together; don't enumerate the folder or skip errors.
    paths = []
    remaining = MAX_FILE_PROOF_ITEMS
    for original in originals:
        stem, extension = ntpath.splitext(original)
        for index in range(1, remaining + 1):
            if monotonic() >= deadline:
                return None
            number = "" if index == 1 else f" ({index})"
            path = f"{stem} - copy{number}{extension}"
            if fileInfo(path) is None:
                paths.append(path)
                remaining -= index
                break
        else:
            return None
    return tuple(paths)


def _baseline(key, destination, action, source, record, rename, deadline):
    """Worker only. No changes to live history."""
    if monotonic() >= deadline:
        return None
    if action == "paste":
        if source.attachments is not None:
            items = source.attachments.result(timeout=0)
            if not items or not localPath(destination):
                return None
            names, sizes, times = zip(*items)
            paths = tuple(ntpath.join(destination, name) for name in names)
            for path in paths:
                if monotonic() >= deadline or fileInfo(path) is not None:
                    return None  # No proof for overwrite, skip or automatic rename.
            absent = (None,) * len(paths)
            return Proof(key, paths, absent, absent, action, attachments=source,
                         attachmentSizes=sizes if None not in sizes else (), attachmentTimes=times)
        paths = tuple(ntpath.join(destination, ntpath.basename(path)) for path in source.paths)
        duplicate = not source.cut and paths == source.paths
        if len(set(paths)) != len(paths) or (not duplicate and not set(paths).isdisjoint(source.paths)):
            return None
        # Drive type is a volume property. Query each volume once per command.
        drives = set()
        for path in paths + source.paths:
            drive = ntpath.splitdrive(path)[0]
            if drive not in drives:
                if monotonic() >= deadline or not localPath(path):
                    return None
                drives.add(drive)
        crossVolumeFolder = None
        if source.finalized:
            if duplicate or len(drives) > 2:
                return None
            if len(drives) == 2:
                if monotonic() >= deadline:
                    return None
                folder = fileInfo(destination, allowDirectory=True)
                if not folder or not folder.directory:
                    return None
                crossVolumeFolder = folder.device, folder.inode
        if duplicate:
            paths = _duplicatePaths(source.paths, deadline)
            if not paths or len(set(paths)) != len(paths):
                return None
        before, expected = [], []
        localMove = source.cut and len(drives) == 1
        for path, original in zip(paths, source.paths):
            if monotonic() >= deadline:
                return None
            value = fileInfo(original, allowDirectory=True) if localMove else fileInfo(original)
            if value is None or monotonic() >= deadline:
                return None
            if crossVolumeFolder and (not value.device or value.device == crossVolumeFolder[0]
                or (expected and value.device != expected[0].device)):
                return None
            before.append(fileInfo(path))
            if (value.directory or duplicate or source.finalized) and before[-1] is not None:
                return None  # A merge or replacement is not a directory rename.
            expected.append(value)
        if source.cut:
            # Every original must disappear as well as every destination appearing.
            paths += source.paths
            before.extend(expected)
            expected.extend([None] * len(source.paths))
        crossCopy = not source.cut and not source.finalized and len(drives) == 2
        return Proof(key, paths, tuple(before), tuple(expected), action,
                     duplicate=source if duplicate else None, finalized=source if source.finalized else None,
                     crossVolumeFolder=crossVolumeFolder, crossCopy=source if crossCopy else None)
    if rename is not None:
        rename = _focusedPath(rename, deadline)
        if not rename or monotonic() >= deadline:
            return None
        if ntpath.dirname(rename) != destination or not localPath(rename) or monotonic() >= deadline:
            return None
        value = fileInfo(rename)
        return RenameProof(key, rename, value, action) if value is not None and value.inode else None
    expected = record.before if action == "undo" else record.after
    previous = record.after if action == "undo" else record.before
    for path, old in zip(record.paths, previous):
        if monotonic() >= deadline or fileInfo(path, allowDirectory=bool(old and old.directory)) != old:
            return None
    return Proof(key, record.paths, previous, expected, action, record=record)
