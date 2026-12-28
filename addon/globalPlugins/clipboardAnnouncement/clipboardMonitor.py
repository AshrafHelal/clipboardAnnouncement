# SPDX-License-Identifier: GPL-2.0-or-later
"""Event-driven clipboard metadata; never open or retrieve clipboard contents."""

import ctypes
from concurrent.futures import Future, TimeoutError
from ctypes import wintypes
from queue import Empty, SimpleQueue
from threading import Lock, Thread

from windowUtils import CustomWindow


class ClipboardFormats:
    """Classify one VERIFIED clipboard generation with two metadata calls.

    The fixed buffer is reused. Format IDs are not file names, text, or delayed
    rendering requests. Registration happens once at startup, not per command.
    Unknown/mixed data and a racing clipboard replacement keep generic speech.
    """

    LIMIT = 64
    TEXT_FORMATS = frozenset((1, 7, 13))  # CF_TEXT, CF_OEMTEXT, CF_UNICODETEXT
    NON_TEXT_FORMATS = frozenset((2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 14, 17, 0x80, 0x82, 0x83, 0x8E))

    def __init__(self, winapi):
        self._winapi = winapi
        self._buffer = (wintypes.UINT * self.LIMIT)()
        self._count = wintypes.UINT()
        # Keep the internal category name for compatibility. It represents
        # ITEMS (files/folders/virtual Shell items), never an item count.
        files = {15}  # CF_HDROP: file-system items, not a textual path.
        self._descriptorsKnown = True
        for name in ("FileGroupDescriptorW", "FileGroupDescriptor", "Shell IDList Array"):
            try:
                identifier = winapi.RegisterClipboardFormatW(name)
            except Exception:
                identifier = 0
            if 0xC000 <= identifier <= 0xFFFF:
                files.add(identifier)  # Virtual files or Shell namespace items.
            else:
                self._descriptorsKnown = False
        self._fileFormats = frozenset(files)

    def kind(self, expectedSequence):
        if not expectedSequence:
            return None
        try:
            self._count.value = 0
            if not self._winapi.GetUpdatedClipboardFormats(self._buffer, self.LIMIT, ctypes.byref(self._count)):
                return None  # No retries or growing allocations on the speech path.
            count = self._count.value
            if count == 0 and self._winapi.GetClipboardSequenceNumber() == expectedSequence:
                return "empty"  # EmptyClipboard can leave a valid owner HWND.
            if not 0 < count <= self.LIMIT:
                return None
            hasFiles = hasText = hasNonText = hasCustom = False
            for index in range(count):
                identifier = self._buffer[index]
                hasFiles |= identifier in self._fileFormats
                hasText |= identifier in self.TEXT_FORMATS
                hasNonText |= identifier in self.NON_TEXT_FORMATS
                hasCustom |= identifier >= 0xC000
            # Never describe another application's newer clipboard contents as
            # the payload of this operation. This is the second and final call.
            if self._winapi.GetClipboardSequenceNumber() != expectedSequence:
                return None
            if hasFiles:
                return "file"  # Item data may ALSO expose a plain-text format.
            if hasText and not hasNonText and (self._descriptorsKnown or not hasCustom):
                return "text"
        except Exception:
            pass
        return None


class FormatWorker:
    """One reusable metadata reader. A late result belongs only to its caller."""

    def __init__(self, formats):
        self._formats = formats
        self._lock = Lock()
        self._queue = None
        self._busy = self._closed = False

    def kind(self, sequence):
        if not sequence:
            return None
        with self._lock:
            if self._closed or self._busy:
                return None
            if self._queue is None:
                queue = SimpleQueue()
                try:
                    Thread(target=self._run, args=(queue,), name="Clipboard format label", daemon=True).start()
                except Exception:
                    return None
                self._queue = queue
            result = Future()
            self._busy = True
            self._queue.put((sequence, result))
        try:
            return result.result(timeout=0.020)
        except TimeoutError:
            return None

    def watch(self, observe):
        # A verified file label has already started the reader. Never start
        # a thread, wait for a result or queue a provider read on Ctrl+W.
        queue = self._queue
        if queue is not None:
            queue.put(observe)

    def _run(self, queue):
        watch = None
        while True:
            try:
                job = queue.get(timeout=0.025 if watch else None)
            except Empty:
                try:
                    if not watch():
                        watch = None
                except Exception:
                    watch = None
                continue
            if job is None:
                return
            if callable(job):
                watch = job
                continue
            watch = None  # A new publication takes priority over owner exit.
            sequence, result = job
            try:
                kind = self._formats.kind(sequence)
            except Exception:
                kind = None
            with self._lock:
                self._busy = False
                result.set_result(None if self._closed else kind)

    def close(self):
        with self._lock:
            self._closed = True
            if self._queue is not None:
                self._queue.put(None)
                self._queue = None


class ClipboardWindow(CustomWindow):
    className = "ClipboardAnnouncerMetadataWindow"

    def __init__(self, callback, winapi):
        self._callback = callback
        self._winapi = winapi
        self._listening = False
        super().__init__(parent=-3)  # HWND_MESSAGE; no visible window.
        if not winapi.AddClipboardFormatListener(self.handle):
            self.destroy()
            raise RuntimeError("Could not register clipboard notifications")
        self._listening = True

    def windowProc(self, hwnd, msg, wParam, lParam):
        if msg == 0x031D:  # WM_CLIPBOARDUPDATE
            self._callback()
            return 0
        return None

    def destroy(self):
        if self._listening:
            self._winapi.RemoveClipboardFormatListener(self.handle)
            self._listening = False
        if self.handle:
            super().destroy()
