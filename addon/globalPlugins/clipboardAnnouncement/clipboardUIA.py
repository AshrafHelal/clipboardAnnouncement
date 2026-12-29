# SPDX-License-Identifier: GPL-2.0-or-later
"""Read the exact editor without borrowing NVDA's COM objects."""
from concurrent.futures import CancelledError, Future, TimeoutError
from contextlib import contextmanager, nullcontext
from queue import SimpleQueue
from threading import Event, Lock, Thread
from time import monotonic
from typing import NamedTuple

from .comWindows import (
    DOCUMENT_LIMIT, NATIVE_SELECTION_FLAGS, NATIVE_SELECT_TIMEOUT, nativeSelectionProof, workerReference,
)
from .security import observationBlocked


EXCEL_BEFORE_KEY = 0.080
AFTER_KEY = 0.300
RETRY_CLIENT_AFTER = 1.0


class Scope(NamedTuple):
    window: int
    foreground: int
    excelCell: tuple | None = None
    sheetsProcess: int = 0
    history: bool = False
    excelHistoryAction: str | None = None
    sheetsStatusProof: tuple | None = None
    nativeSelectProcess: int = 0
    folderSelection: bool = False
    nativeOnly: bool = False


def _boolValue(value):
    if value is True or value == 1 or value == -1:
        return True
    if value is False or value == 0:
        return False
    return None


def coversDocument(selected, document):
    return (selected.CompareEndpoints(0, document, 0) == 0
            and selected.CompareEndpoints(1, document, 1) == 0)


def nativeSelection(client, process, requireTime, textInterface):
    """Prove a full native-editor selection with the focused UIA TextPattern.

    Runs only inside the dedicated reader thread. No NVDA object or provider
    property is touched on NVDA's main thread.
    """
    requireTime()
    focus = client.GetFocusedElement()
    if not focus:
        return None
    if focus.GetCurrentPropertyValueEx(30002, True) != process:  # ProcessId
        return None
    if _boolValue(focus.GetCurrentPropertyValueEx(30019, True)) is not False:
        return None  # Password or unknown protection.
    runtime = tuple(focus.GetRuntimeId())
    if not runtime:
        return None
    pattern = None
    element = focus
    for _ in range(16):
        requireTime()
        try:
            candidate = element.GetCurrentPattern(10014)  # TextPattern
            pattern = candidate.QueryInterface(textInterface) if candidate is not None else None
        except Exception:
            pattern = None
        if pattern is not None:
            break
        try:
            parent = client.RawViewWalker.GetParentElement(element)
        except Exception:
            return None
        if not parent:
            return None
        element = parent
    if pattern is None:
        return None
    requireTime()
    ranges = pattern.GetSelection()
    if ranges.length != 1:
        return None
    selected = ranges.GetElement(0)
    if selected.CompareEndpoints(0, selected, 1) == 0:
        return False
    document = pattern.DocumentRange
    allSelected = coversDocument(selected, document)
    requireTime()
    if tuple(client.GetFocusedElement().GetRuntimeId()) != runtime:
        return None
    return bool(allSelected)


@contextmanager
def _comApartment(coinit=None):
    from comtypes import CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED

    CoInitializeEx(COINIT_MULTITHREADED if coinit is None else coinit)
    try:
        yield
    finally:
        CoUninitialize()


@contextmanager
def msaaClient():
    with _comApartment():
        yield None, None


@contextmanager
def shellClient():
    from comtypes import COINIT_APARTMENTTHREADED

    with _comApartment(COINIT_APARTMENTTHREADED):
        yield None, None


@contextmanager
def automationClient():
    from comtypes.client import CreateObject
    from comInterfaces.UIAutomationClient import CUIAutomation8, IUIAutomation2, IUIAutomationTextPattern

    with _comApartment():
        client = CreateObject(CUIAutomation8, interface=IUIAutomation2)
        try:
            yield client, IUIAutomationTextPattern
        finally:
            del client


class Read:
    def __init__(self, scope, timeout, selection):
        self.scope = scope
        self.selection = selection
        self.started = monotonic()
        self.deadline = self.started + timeout
        self.cancelled = Event()
        self.finished = Event()
        self.result = Future()

    def cancel(self):
        self.cancelled.set()
        if self.result.cancel() and callable(self.scope):
            self.scope = None

    def beforeKey(self, deadline=None):
        # Keep NVDA's intercepted script on the stack so following typing
        # cannot overtake the edit. Never wait for the provider's COM timeout.
        try:
            cutoff = self.deadline if deadline is None else min(self.deadline, deadline)
            return self.result.result(timeout=max(0, cutoff - monotonic()))
        except TimeoutError:
            if deadline is None:
                self.cancel()
            return None
        except CancelledError:
            return None

    def fallbackResult(self):
        # On Windows a Future timeout can overshoot by a scheduler tick.
        # Race completion against the same deadline, without changing system
        # timer resolution. The callback owns the event even after cancellation.
        if not self.result.done():
            try:
                import win32event
                timer = win32event.CreateWaitableTimerEx(
                    None, None, win32event.CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, win32event.TIMER_ALL_ACCESS,
                )
                ready = win32event.CreateEvent(None, True, False, None)
                self.result.add_done_callback(lambda _: win32event.SetEvent(ready))
                remaining = self.deadline - monotonic()
                if remaining > 0:
                    win32event.SetWaitableTimer(timer, -max(1, int(remaining * 10_000_000)), 0, None, None, False)
                    win32event.WaitForMultipleObjects((ready, timer), False, int(remaining * 1000) + 1)
            except Exception:
                pass  # Older Windows/pywin32: beforeKey uses only the time left.
        return self.beforeKey()

    def requireTime(self):
        if self.cancelled.is_set() or monotonic() >= self.deadline or observationBlocked():
            raise TimeoutError()

    def read(self, client, textInterface):
        if callable(self.scope):
            # A one-shot, apartment-safe provider request. Do not keep its
            # reference alive in the idle reader's last job.
            read, self.scope = self.scope, None
            self.requireTime()
            result = read(self.requireTime)
            self.requireTime()
            return result
        self.requireTime()
        if self.scope.nativeSelectProcess:
            from winUser import getGUIThreadInfo

            if getGUIThreadInfo(0).hwndFocus != self.scope.window:
                return None
            try:
                proof = nativeSelectionProof(self.scope.window, timeout=NATIVE_SELECT_TIMEOUT, flags=NATIVE_SELECTION_FLAGS)
            except RuntimeError:
                proof = None
            if getGUIThreadInfo(0).hwndFocus != self.scope.window:
                return None
            self.requireTime()
            if proof is not None and proof[0] > 0 and proof[1:] == (0, proof[0]):
                return True
            if self.scope.nativeOnly:
                return None
            self.largeSelectionTarget = proof is not None and proof[0] > DOCUMENT_LIMIT
            factory = automationClient() if client is None else nullcontext((client, textInterface))
            with factory as (client, textInterface):
                result = nativeSelection(
                    client, self.scope.nativeSelectProcess, self.requireTime, textInterface,
                )
            if getGUIThreadInfo(0).hwndFocus != self.scope.window:
                return None
            self.requireTime()
            return result
        if self.scope.folderSelection:
            from winUser import getGUIThreadInfo
            from .shellVerification import ShellViews

            if getGUIThreadInfo(0).hwndFocus != self.scope.window:
                return None
            counts = ShellViews().selectionCounts(self.scope.window)
            self.requireTime()
            return counts if getGUIThreadInfo(0).hwndFocus == self.scope.window else None
        if self.scope.sheetsProcess:
            from .sheetsVerification import readSelection
            return readSelection(
                client, self.scope.sheetsProcess, self.selection, self.requireTime,
                statusProof=self.scope.sheetsStatusProof,
            )
        if self.scope.excelCell is not None:
            from .excelVerification import readCommandState
            scope = self.scope
            return readCommandState(
                scope.window, scope.excelCell, scope.history, self.requireTime,
                historyAction=scope.excelHistoryAction,
            )
        return None


class Reader:
    """At most one outstanding job; a stuck provider cannot grow a backlog."""
    def __init__(self, clientFactory=automationClient, *, eager=True):
        self._clientFactory = clientFactory
        self._lock = Lock()
        self._closed = False
        self._retryAfter = 0.0
        self._queue = None
        self._job = None
        if eager:
            self._start()

    def _start(self):
        queue = SimpleQueue()
        self._queue = queue
        try:
            Thread(target=self._run, args=(queue,), name="Clipboard UIA reader", daemon=True).start()
        except Exception:
            self._queue = None
            self._retryAfter = monotonic() + RETRY_CLIENT_AFTER
            return False
        return True

    def submitAfterCancel(self, scope, deadline):
        # Wait only for a cancelled registration to finish removing itself.
        # A busy reader never accumulates a second request.
        with self._lock:
            old = self._job
        if old and old.cancelled.is_set():
            old.finished.wait(max(0, deadline - monotonic()))
        if monotonic() < deadline:
            return self.submit(scope, timeout=0.250)

    def submit(self, scope, *, timeout=AFTER_KEY, selection=False):
        with self._lock:
            if self._closed or (self._job is not None and not self._job.finished.is_set()):
                return None
            if self._queue is None and (monotonic() < self._retryAfter or not self._start()):
                return None
            job = self._job = Read(scope, timeout, selection)
            self._queue.put(job)
            return job

    def close(self):
        with self._lock:
            self._closed = True
            queue, job = self._queue, self._job
        if job is not None:
            job.cancel()
        if queue is not None:
            queue.put(None)

    def _run(self, queue):
        try:
            factory = self._clientFactory() if self._clientFactory is not None else nullcontext((None, None))
            with factory as (client, textInterface):
                while True:
                    job = queue.get()
                    if job is None:
                        break
                    try:
                        if job.result.set_running_or_notify_cancel():
                            try:
                                result = job.read(client, textInterface)
                            except Exception:
                                result = None
                            # The provider has returned. A waiter or completion
                            # callback can now submit the next bounded read, even
                            # before set_result finishes invoking callbacks.
                            with self._lock:
                                if self._job is job:
                                    self._job = None
                            job.result.set_result(None if job.cancelled.is_set() else result)
                            del result
                    finally:
                        job.finished.set()
                        del job
                # Release the thread's last COM reference before CoUninitialize.
                del client
        except Exception:
            with self._lock:
                self._queue = None
                self._retryAfter = monotonic() + RETRY_CLIENT_AFTER
                job, self._job = self._job, None
            if job is not None:
                job.cancel()
                job.finished.set()


_textReader = None
_textFallbackReader = None


def closeTextReader():
    global _textReader, _textFallbackReader
    for reader in (_textReader, _textFallbackReader):
        if reader is not None:
            reader.close()
    _textReader = _textFallbackReader = None


def readProvider(provider, function, *args):
    """One bounded provider request. Never pass an NVDA object to the worker."""
    if observationBlocked():
        raise TimeoutError
    try:
        resolve = workerReference(provider)
    except Exception as error:
        raise NotImplementedError from error
    return readResolved(resolve, function, *args)


def readResolved(resolve, function, *args):
    """Resolve a saved UIA range or an interface in the reader's own apartment."""
    global _textReader, _textFallbackReader
    if observationBlocked():
        raise TimeoutError
    if _textReader is None:
        _textReader = Reader(msaaClient, eager=False)

    def read(check):
        try:
            interface = resolve()
            check()
            return function(interface, check, *args)
        except Exception:
            # A fast unsupported interface may use the editor's fallback.
            # Expiry/cancellation, including during a failed read, may not.
            check()
            return NotImplemented

    job = _textReader.submit(read, timeout=0.020)
    if job is not None:
        result = job.beforeKey()
    else:
        # A cancelled COM call can outlive the edit. Give a new read one
        # bounded worker, never retry a submitted read or queue behind it.
        blocked = _textReader._job
        result = None
        if blocked and blocked.cancelled.is_set() and monotonic() - blocked.started >= AFTER_KEY:
            if _textFallbackReader is None:
                _textFallbackReader = Reader(msaaClient, eager=False)
            job = _textFallbackReader.submit(read, timeout=0.020)
            if job is not None:
                result = job.fallbackResult()
    if result is None or observationBlocked():
        raise TimeoutError
    if result is NotImplemented:
        raise NotImplementedError
    return result
