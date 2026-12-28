# SPDX-License-Identifier: GPL-2.0-or-later
"""Native edit receipts, RichEdit history and empty-clipboard deletion."""

import ctypes
from ctypes import wintypes
from time import monotonic
from threading import Event
from weakref import ref

import api
import controlTypes
import core

from . import clipboardUIA
from . import webVerification
from .clipboardUIA import readProvider
from .comWindows import (
    DOCUMENT_LIMIT, INPUT_SELECTION_TIMEOUT, _windowClass, nativeMessage, nativeSelectionProof,
)
from .webVerification import _cachedProperty as _cachedNVDAProperty
from .verificationPolicy import OFFICE_APPS, appName
from .scheduling import REPEAT_SEQUENCE, REPEAT_VIEW, BrowserEdit, callSoon
from .security import observationBlocked
from .editContext import (
    SAMPLE_SIZE, _clipboardInUse, _embeddedChromium, _nativeSelectForeground, _notepadEditor,
    _protectedSource, _user32, canRead, clipboardHasText, inputHelpActive, nativeEditorHandle, winUser,
)
from .protectedControls import _DeletionWake, _Removal, _nativeSides, _uiaSides
from .textVerification import Snapshot


class _NativeReplace:
    sent = False
    changed = job = None

    def __init__(self, hwnd, process, foreground, sequence, bounds, protected, mark):
        self.hwnd, self.process = hwnd, process
        self.foreground, self.sequence = foreground, sequence
        self.length, self.start, self.end = bounds
        self.protected = protected
        self.modified = mark[1] if mark and mark[0] == hwnd else bool(
            nativeMessage(hwnd, 0x00B8, timeout=INPUT_SELECTION_TIMEOUT)
        )

    def current(self):
        pid = wintypes.DWORD()
        style = _user32.GetWindowLongW(self.hwnd, -16)
        return bool(style and not style & 0x0800 and bool(style & 0x20) == self.protected
                    and _user32.GetWindowThreadProcessId(self.hwnd, ctypes.byref(pid)) and pid.value == self.process
                    and _user32.GetForegroundWindow() == self.foreground == _user32.GetAncestor(self.hwnd, 2)
                    and winUser.getGUIThreadInfo(0).hwndFocus == self.hwnd
                    and _user32.GetClipboardSequenceNumber() == self.sequence)

    active = None
    folded = False

    wake = None

    listenSeconds = 0.198
    onTextChange = None
    hadRedo = False

    def rememberRedo(self):
        # A new edit invalidates the Redo branch even when it replaces
        # the selection with identical text in an already dirty document.
        if _windowClass(self.hwnd) in ("richeditd2dpt", "richedit50w", "richedit20w", "richedit20a"):
            try:
                self.hadRedo = nativeMessage(self.hwnd, 0x0455, timeout=INPUT_SELECTION_TIMEOUT) == 1
            except Exception:
                pass

    def redoReplaced(self, length, left, right):
        # A caret move does not consume Redo. Check both stacks on this
        # dispatch's editor, never invoke either history command.
        if (not self.hadRedo or length != self.length or left != right or left <= self.start
            or not (left == self.end or self.start == 0 and self.end == self.length == left + 1)):
            return False
        try:
            return (nativeMessage(self.hwnd, 0x0455, timeout=INPUT_SELECTION_TIMEOUT) == 0
                    and nativeMessage(self.hwnd, 0x00C6, timeout=INPUT_SELECTION_TIMEOUT) == 1
                    and self.current())
        except Exception:
            return False

    def watch(self, plugin, pending):
        if not self.modified:
            return
        name = _windowClass(self.hwnd)
        if name not in ("edit", "richedit50w"):
            return
        self.changed, self.ready = Event(), Event()
        rich = name == "richedit50w"
        # First UIA registration includes the provider startup. Give only
        # that registration one bounded cold allowance, never a retry loop.
        cold = rich and not plugin._richListenerStarted
        deadline = monotonic() + (0.032 if cold else 0.010)
        reader = plugin._editorReader()
        self.job = reader.submitAfterCancel(self.listen if rich else self.watchEdit, deadline)
        if self.job:
            if cold:
                plugin._richListenerStarted = True
            if not self.ready.wait(max(0, deadline - monotonic())) or not plugin._live(pending):
                self.stop()

    def watchEdit(self, check):
        import win32event

        check()
        if not self.current():
            return
        wake = self.wake = win32event.CreateEvent(None, True, False, None)
        monitor = _DeletionWake()
        token = Event()
        until = monotonic() + 0.198
        target = self.hwnd, 0, self.foreground, self.sequence
        try:
            monitor.start(token, self.changed, until, target, self.process, 0, self)
            if not monitor.handle:
                return
            check()
            self.ready.set()
            msg = wintypes.MSG()
            while not self.changed.is_set():
                check()
                remaining = int((until - monotonic()) * 1000)
                if remaining <= 0 or win32event.MsgWaitForMultipleObjects(
                    (wake,), False, remaining, win32event.QS_ALLINPUT,
                ) != win32event.WAIT_OBJECT_0 + 1:
                    break
                # Deliver out-of-context WinEvents without removing queued messages.
                _user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 0)
        finally:
            token.set()
            monitor.close()
            self.wake = None

    def stop(self):
        self.active = None
        if self.job:
            self.job.cancel()
            self.changed.set()
            wake = self.wake
            if wake is not None:
                import win32event
                win32event.SetEvent(wake)

    def listen(self, check):
        from comtypes import COMObject
        from comInterfaces.UIAutomationClient import IUIAutomationEventHandler, UIA_Text_TextChangedEventId, TreeScope_Element

        receipt = self

        class Listener(COMObject):
            _com_interfaces_ = [IUIAutomationEventHandler]

            def HandleAutomationEvent(self, sender, code):
                if receipt.active is not None and code == UIA_Text_TextChangedEventId:
                    receipt.changed.set()
                return 0

        with clipboardUIA.automationClient() as (client, _):
            check()
            field = client.ElementFromHandle(self.hwnd)
            if (field.CurrentNativeWindowHandle != self.hwnd or field.CurrentProcessId != self.process
                or bool(field.CurrentIsPassword) != self.protected or not self.current()):
                return
            check()
            sink = Listener().QueryInterface(IUIAutomationEventHandler)
            client.AddAutomationEventHandler(UIA_Text_TextChangedEventId, field, TreeScope_Element, None, sink)
            try:
                check()
                self.ready.set()
                if self.changed.wait(self.listenSeconds) and self.onTextChange:
                    self.onTextChange()
            finally:
                self.active = None
                client.RemoveAutomationEventHandler(UIA_Text_TextChangedEventId, field, sink)

    def confirms(self):
        if not self.sent or not self.current():
            return False
        proof = nativeSelectionProof(self.hwnd)
        if not proof:
            return False
        length, left, right = proof
        if self.redoReplaced(length, left, right):
            return True
        if self.folded and (length, left, right) == (self.length, self.start, self.end):
            # A program can select the range again before the next key.
            # A fold and re-selection on their own never confirm a change.
            return self.signalled()
        if left != right or left <= self.start or length - right != self.length - self.end:
            return False
        if not nativeMessage(self.hwnd, 0x00B8, timeout=INPUT_SELECTION_TIMEOUT):
            return False
        self.folded = length == self.length
        return not self.folded or not self.modified or self.signalled()

    def signalled(self):
        return self.changed is not None and self.changed.is_set() and (not self.job or not self.job.cancelled.is_set())


class _RichHistory:
    """Prepare a worker for the next history key beyond the native prefix."""

    def __init__(self, hwnd, process):
        self.hwnd, self.process = hwnd, process
        self.start = Event()
        self.ready = Event()
        self.sent = Event()

    def stop(self):
        self.job.cancel()
        self.start.set()
        self.sent.set()

    def read(self, check):
        # Keep TOM in this worker. Dispatch never waits for the sample.
        import oleacc
        from comInterfaces import tom

        def current():
            check()
            pid = wintypes.DWORD()
            style = _user32.GetWindowLongW(self.hwnd, -16)
            if (not style or style & 0x0820 or winUser.getGUIThreadInfo(0).hwndFocus != self.hwnd
                or not _user32.GetWindowThreadProcessId(self.hwnd, ctypes.byref(pid)) or pid.value != self.process
                or _user32.GetAncestor(self.hwnd, 2) != _user32.GetForegroundWindow()):
                raise ValueError("RichEdit target changed")

        current()
        doc = oleacc.AccessibleObjectFromWindow(self.hwnd, winUser.OBJID_NATIVEOM, interface=tom.ITextDocument)
        current()
        offset = doc.Selection.End - 1
        if offset < DOCUMENT_LIMIT:
            return False
        sample = doc.Range(offset, offset + 1)
        if not self.start.wait(4.0):
            return False
        current()
        # Char is always one code point, even if the live range grows.
        # A selection change alone cannot change this independent range.
        before = sample.Char
        self.ready.set()
        if not self.sent.wait(0.080):
            return False
        for delay in (0, 0.015, 0.035):
            if delay and self.job.cancelled.wait(delay):
                return False
            current()
            changed = sample.Char != before
            current()
            if changed:
                return True
        return False


class _NotepadWatch(_NativeReplace):
    """Prepare an unarmed event sink. Only the next Paste can bind its range."""

    protected = False
    listenSeconds = 4.0

    def __init__(self, hwnd, process, foreground, sequence, target):
        self.hwnd, self.process = hwnd, process
        self.foreground, self.sequence = foreground, sequence
        self.target = target
        self.changed, self.ready = Event(), Event()

    def bind(self, receipt, plugin, pending):
        # Never transfer an event. The listener ignores all notifications
        # until _deliver arms this very object for its one command.
        objID, generations, session, mouse = self.target
        if (not self.job or self.job.cancelled.is_set() or self.job.finished.is_set()
            or self.changed.is_set() or self.active is not None or receipt.protected
            or not receipt.modified or not getattr(pending, "pasteIndependent", True)
            or (receipt.hwnd, receipt.process, receipt.foreground, receipt.sequence)
            != (self.hwnd, self.process, self.foreground, self.sequence)
            or pending.generation not in generations
            or (objID, session, mouse) != (id(pending.obj), plugin._inputSession, pending.officeMouseTime)):
            return False
        self.length, self.start, self.end = receipt.length, receipt.start, receipt.end
        self.modified = receipt.modified
        self.hadRedo = receipt.hadRedo
        self.host, self.owner = ref(plugin), ref(pending)
        return True

    def onTextChange(self):
        # Wake the verifier before COM teardown. Never read the editor or
        # call speech here. Cancellation also sets changed to free the worker.
        if self.active is None or not self.signalled():
            return
        plugin, pending = self.host(), self.owner()
        if (plugin is not None and plugin._live(pending)
            and getattr(pending, "nativeReplace", None) is self):
            callSoon(plugin._check, pending, True)


class NativeEdits:
    def _stopNoteWatch(self):
        watch, self._noteWatch = self._noteWatch, None
        if watch:
            watch.stop()

    def _noteListener(self, obj, hwnd, process, foreground, sequence, generations, mouse):
        if self._richReader is None:
            self._richReader = clipboardUIA.Reader(clipboardUIA.msaaClient)
        target = id(obj), generations, self._inputSession, mouse
        watch = _NotepadWatch(hwnd, process, foreground, sequence, target)
        watch.job = self._richReader.submit(watch.listen, timeout=watch.listenSeconds + 0.050)
        return watch if watch.job else None

    def _prepareNoteWatch(self, p):
        # A history command and the next Paste may share a dispatch generation.
        # Non-Paste input, focus changes and session transitions disarm the sink.
        try:
            hwnd = _notepadEditor(p.obj)
            if not hwnd and p.action == "selectAll":
                candidate = nativeEditorHandle(p.obj)
                if candidate and _windowClass(candidate) == "richedit50w":
                    hwnd = candidate
            if (not hwnd or p.protected or self._terminated or inputHelpActive()
                or api.getFocusObject() is not p.obj or self._noteWatch or observationBlocked()
                or p.generation != self._inputGeneration or p.officeMouseTime != self._officeMouseTime()):
                return
            sequence = _user32.GetClipboardSequenceNumber()
            if not sequence or not clipboardHasText():
                return
            if p.action == "copy" and (not p.clipboardUpdated or p.lastClipboardSequence != sequence):
                return
            generations = (p.generation + 1,)
            if p.action in ("undo", "redo"):
                generations += (p.generation,)
            self._noteWatch = self._noteListener(
                p.obj, hwnd, p.processID, _user32.GetForegroundWindow(), sequence, generations, p.officeMouseTime,
            )
        except Exception:
            pass  # Registration is optional and never blocks the next key.

    def _startNativeReplace(self, pending):
        watch, self._noteWatch = self._noteWatch, None
        try:
            obj = pending.obj
            hwnd = nativeEditorHandle(obj)
            if (not hwnd or appName(obj) in OFFICE_APPS or pending.folder is not None
                or pending.fileProof is not None or not clipboardHasText()):
                return
            sequence = _user32.GetClipboardSequenceNumber()
            foreground = _nativeSelectForeground(obj, hwnd, pending.processID)
            if not sequence or not foreground:
                return
            if pending.protected:
                proof = nativeSelectionProof(hwnd)
            else:
                sample = pending.sample
                if (not isinstance(sample, Snapshot) or not sample.pasteSelection or not sample.document
                    or sample.document.backend != "native"):
                    return
                proof = sample.document.length, *sample.pasteSelection
            if not proof or not 0 <= proof[1] <= proof[2] <= proof[0]:
                return
            # Protected RichEdit does not reliably publish a value event.
            # At a caret, confirms() requires positive growth exactly matching
            # the caret advance, an unchanged suffix and EM_GETMODIFY.
            insertion = proof[1] == proof[2]
            if insertion and (not pending.protected or _windowClass(hwnd) != "richedit50w"):
                return
            mark = getattr(pending.sample, "nativeMark", None)
            receipt = _NativeReplace(hwnd, pending.processID, foreground, sequence, proof, pending.protected, mark)
            if receipt.current() and self._live(pending):
                pending.nativeReplace = receipt
                replacement = not insertion and not pending.protected and getattr(pending, "pasteIndependent", True)
                if replacement:
                    receipt.rememberRedo()
                if (replacement and receipt.modified and watch and _windowClass(hwnd) == "richedit50w"
                    and watch.bind(receipt, self, pending)):
                    pending.nativeReplace, watch = watch, None
                    return
                if replacement and receipt.modified and _notepadEditor(obj) == hwnd:
                    if not watch or watch.job.finished.is_set():
                        watch = self._noteListener(obj, hwnd, pending.processID, foreground, sequence,
                                                   (pending.generation,), pending.officeMouseTime)
                    if watch and watch.bind(receipt, self, pending):
                        pending.nativeReplace, watch = watch, None
                    return
                if not insertion:
                    receipt.watch(self, pending)
        except Exception:
            pass  # Optional evidence must never prevent delivery.
        finally:
            if watch:
                watch.stop()

    def _prepareRichHistory(self, pending, sample, generation, retry=None):
        if (getattr(sample, "nativeHistory", None) and sample.document and not sample.document.complete
            and not getattr(sample, "historyExhausted", False)
            and not self._terminated and generation == self._inputGeneration and not pending.protected
            and _windowClass(sample.nativeHistory[0]) in ("richedit20w", "richedit50w")):
            try:
                if self._richReader is None:
                    self._richReader = clipboardUIA.Reader(clipboardUIA.msaaClient)
                rich = _RichHistory(sample.nativeHistory[0], pending.processID)
                rich.retry = retry
                rich.job = self._richReader.submit(rich.read, timeout=4.0)
                if rich.job:
                    self._richNext = rich
            except Exception:
                pass  # Native prefix, stack and change events remain available.

    def _retryRichHistory(self, pending):
        # An unchanged or missed probe cannot prove this command. Once the
        # reader is free, prepare a fresh same-direction probe on an existing
        # timer turn. Only the next key can start its before/after comparison.
        if hasattr(pending, "richHistory"):
            result = pending.richHistory.job.result
            available = result.done() and not result.cancelled() and result.result() is False
        else:
            available = pending.missedRichJob.finished.is_set()
        if (available and canRead(pending.obj) and self._live(pending) and not self._inputInterrupted(pending)):
            pending.richRetried = True
            self._prepareRichHistory(pending, pending.sample, pending.generation, pending.action)

    def _stopRichHistory(self):
        rich, self._richNext = self._richNext, None
        if rich:
            rich.stop()

    def _takeRichHistory(self, action, source, native):
        rich, self._richNext = self._richNext, None
        if rich:
            if (action in ("undo", "redo") and nativeEditorHandle(source) == native == rich.hwnd
                and source.processID == rich.process and (rich.retry is None or rich.retry == action)
                and canRead(source)):
                rich.start.set()
            else:
                rich.stop()
                rich = None
        return rich

    def _stopEmptyPaste(self, owner=None):
        if self._emptyPaste is not None and (owner is None or owner() is self._emptyPaste):
            receipt, self._emptyPaste = self._emptyPaste, None
            receipt.listen = receipt.verify = receipt.report = None
            receipt.cancelled.set()
            receipt.changed.set()
            self._deletionWake.close(receipt.cancelled)

    def _localRemoval(self, obj, sequence, protected):
        hwnd = nativeEditorHandle(obj)
        element = None if hwnd else getattr(obj, "UIAElement", None)
        if not hwnd and (element is None or obj.role != controlTypes.Role.EDITABLETEXT):
            return
        edit = BrowserEdit("paste", obj, self._inputGeneration)
        target = self._browserTarget(edit)
        if not target or target[-1] != sequence or (hwnd and hwnd != target[-2]):
            return
        mouse, process = self._officeMouseTime(), obj.processID
        deadline = monotonic() + 0.198

        def current():
            return (not self._terminated and self._pending is None and monotonic() < deadline
                    and self._inputGeneration == edit.generation and self._officeMouseTime() == mouse
                    and api.getFocusObject() is obj and obj.processID == process and self._browserTarget(edit) == target
                    and nativeEditorHandle(obj) == hwnd and (hwnd or obj.UIAElement is element)
                    and not _clipboardInUse() and _protectedSource(obj) == protected)

        def sides(before):
            if hwnd:
                return _nativeSides(obj, hwnd, protected, before)
            return readProvider(element, _uiaSides, protected, before)

        if not current():
            return
        expected = sides(True)
        if not expected or not current():
            return
        receipt = _Removal(obj)

        def verify(retry=True):
            # Verify once per distinct wake-up. An early notification with
            # the selection still intact gets one more opportunity.
            receipt.verify = None
            try:
                if not current():
                    return
                observed = sides(False)
                if (not observed or self._clipboardKind(sequence) != "empty" or not current()
                    or self._emptyPaste is not receipt or receipt.cancelled.is_set()):
                    return
                if observed == (0, expected[1]):
                    self._emptyPaste = None
                    self._announce("حُذف التحديد، الحافظة فارغة")
                elif retry and observed == expected:
                    receipt.verify = lambda: verify(False)
            finally:
                if self._emptyPaste is receipt and not receipt.verify:
                    self._emptyPaste = None

        receipt.verify = verify
        return receipt

    def _watchEmptyPaste(self, edit, sequence, protected):
        obj = edit.focus
        target = self._repeatTarget(obj)
        burst = self._officeBurst
        if (not target or not target[REPEAT_VIEW] or target[REPEAT_SEQUENCE] != sequence
            or not burst or burst.obj is not obj or burst.action != "paste"
            or _clipboardInUse() or (not protected and not canRead(obj))):
            return
        when, identity = burst.lastInput, obj.IA2UniqueID
        if not identity:
            return
        # A frozen selection from a clipboard or caret notification is
        # insufficient: a script can replace it silently before Ctrl+V.
        reader = self._editorReader()
        capture = webVerification.watchDeletion(obj, reader, SAMPLE_SIZE, protected=protected)
        selection = capture.beforeKey() if capture else None
        if (not selection or observationBlocked() or inputHelpActive() or self._terminated
            or self._officeBurst is not burst or burst.lastInput != when or self._pending
            or api.getFocusObject() is not obj or obj.IA2UniqueID != identity or self._repeatTarget(obj) != target):
            return
        watching = _Removal(obj)
        cancelled, changed, sent = watching.cancelled, watching.changed, watching.sent
        job = webVerification.watchDeletion(
            obj, reader, SAMPLE_SIZE, sent, cancelled, selection, changed, protected=protected,
        )
        if not job:
            return
        self._emptyPaste = watching
        deadline = job.deadline

        def listen():
            if (self._emptyPaste is not watching or self._terminated or observationBlocked()
                or cancelled.is_set() or job.result.done() or changed.is_set()):
                return
            self._deletionWake.start(cancelled, changed, deadline, target, obj.processID, identity)
            if self._deletionWake.owner is cancelled:
                core.callLater(198, self._deletionWake.close, cancelled)

        def report(verified=True):
            if self._emptyPaste is not watching:
                return
            self._emptyPaste = None
            self._deletionWake.close(cancelled)
            if (not verified or self._terminated or observationBlocked() or inputHelpActive()
                or self._officeBurst is not burst or burst.lastInput != when or self._pending is not None
                or api.getFocusObject() is not obj or obj.IA2UniqueID != identity
                or monotonic() > deadline or self._repeatTarget(obj) != target or _clipboardInUse()
                or _protectedSource(obj) != protected or (not protected and not canRead(obj))
                or clipboardHasText() or _user32.GetClipboardSequenceNumber() != sequence):
                return
            self._announce("حُذف التحديد، الحافظة فارغة")

        def ready(result):
            if cancelled.is_set():
                return
            verified = not result.cancelled() and result.result() is True
            if verified:
                watching.report = report
            callSoon(report, verified)

        watching.listen = listen
        job.result.add_done_callback(ready)
        return watching

    def _pollEmptyUndo(self, pending):
        # A late timer can spend the whole handoff in a slow provider and
        # its backoff. Keep this idle poll off the input path. It may wake
        # Undo, but never supplies the next key's baseline or a receipt.
        gap = self._browserEdits.GAP
        if (not pending.historySent or pending.protected or not pending.budget.checks
            or not getattr(pending, "browserPage", False) or not _embeddedChromium(pending.obj)
            or not 7 * gap <= pending.lastCheck - pending.browserSentAt < 15 * gap
            or api.getFocusObject() is not pending.obj or not isinstance(pending.sample, Snapshot)):
            return False
        backend = pending.sample.emptySource()
        if not backend or getattr(pending.obj, "UIAElement", None) is not None:
            return False
        # Do not warm obj.states on NVDA's thread just for a speculative
        # poll. The IA2 worker checks live protection and focus before text.
        states = _cachedNVDAProperty(pending.obj, "states") or ()
        if controlTypes.State.PROTECTED in states or controlTypes.State.READONLY in states:
            return True
        job = webVerification.undoFromEmpty(pending.obj, SAMPLE_SIZE, backend, reader=self._editorReader())
        if not job:
            return True  # Busy: skip this poll, never fall back to a blocking read.
        pending.emptyPoll = job
        pluginRef, pendingRef = ref(self), ref(pending)

        def ready(result):
            plugin, current = pluginRef(), pendingRef()
            if (plugin is not None and current is not None and not current.cancelled.is_set()
                and not result.cancelled() and result.result() not in (None, ("", (0, 0)))):
                callSoon(plugin._check, current, True)

        job.result.add_done_callback(ready)
        return True
