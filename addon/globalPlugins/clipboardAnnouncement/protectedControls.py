# SPDX-License-Identifier: GPL-2.0-or-later
"""Protected field identity, selection endpoints and metadata-only edit checks."""

import ctypes
from ctypes import wintypes
from hashlib import blake2b
import os
from time import monotonic
from typing import NamedTuple
from threading import Event, current_thread, main_thread

import api
import controlTypes

from . import clipboardUIA
from . import webVerification
from . import uiaVerification
from .clipboardUIA import readProvider
from .comWindows import (
    INPUT_SELECTION_TIMEOUT, NATIVE_SELECTION_FLAGS, _windowClass, nativeMessage, nativeSelectionProof,
)
from .scheduling import BrowserEdits, callSoon
from .security import observationBlocked
from .editContext import (
    _WinEvent, _clipboardInUse, _formatIDs, _nativeEditorClass, _nativeReadable, _protectedSource,
    _staleRenderer, _user32, clipboardHasText, clipboardState, inputHelpActive, nativeEditorHandle, winUser,
)
from .editHistory import _replacementWindow
from .selectionVerification import _editorRange, _protectedSize


def _nativeSides(obj, hwnd, protected, before):
    # Use native UTF-16 coordinates. Do not guess offsets for RichEdit CRLF expansion.
    until = monotonic() + 0.020
    proof = nativeSelectionProof(hwnd, timeout=INPUT_SELECTION_TIMEOUT, flags=NATIVE_SELECTION_FLAGS)
    if not proof:
        return
    length, start, end = proof
    if (before and start == end) or length > 4096:
        return
    if protected:
        return end - start, (start, length - end)
    timeLeft = int((until - monotonic()) * 1000)
    if timeLeft < 1 or not _nativeReadable(obj, hwnd, False):
        return
    buf = ctypes.create_unicode_buffer(length + 1)
    if nativeMessage(hwnd, 13, length + 1, ctypes.addressof(buf), timeout=timeLeft, flags=NATIVE_SELECTION_FLAGS) != length:
        return
    raw = bytes(buf)[:length * 2]
    if b"\r\x00\n\x00" in raw and "richedit" in _windowClass(hwnd):
        return
    return end - start, (start, blake2b(raw[:2 * start] + raw[2 * end:]).digest())


def _uiaSides(element, check, protected, before):
    # Only an exact, focused TextPattern. Never use Value, TextInfo or a parent.
    import UIAHandler
    identity = tuple(element.GetRuntimeId())
    if (not identity or uiaVerification._boolValue(element.GetCurrentPropertyValue(30008)) is not True
        or uiaVerification._boolValue(element.GetCurrentPropertyValue(30019)) is not protected):
        return
    check()
    pattern = element.GetCurrentPattern(10014).QueryInterface(UIAHandler.IUIAutomationTextPattern)
    ranges = pattern.GetSelection()
    if ranges.length != 1:
        return
    selected = ranges.GetElement(0)
    order = selected.CompareEndpoints(0, selected, 1)
    if order > 0 or (before and order == 0):
        return
    check()
    doc = pattern.DocumentRange
    # CompareEndpoints is only an ordering. A nonzero end identifies
    # the still-selected range; zero below is reserved for a caret.
    end = 0
    if order < 0:
        probe = selected.Clone()
        end = -probe.MoveEndpointByUnit(1, 0, -4097)
        if not 0 < end <= 4096 or probe.CompareEndpoints(1, doc, 0) != 0:
            return
    sides = []
    for i in (0, 1):
        check()
        side = selected.Clone()
        if protected:
            # CompareEndpoints gives a sign, not a distance. Use the actual
            # number of character units traversed on the private clone.
            n = side.MoveEndpointByUnit(i, 0, 4097 if i else -4097)
            if abs(n) > 4096 or side.CompareEndpoints(i, doc, i) != 0:
                return
            sides.append(abs(n))
        else:
            side.MoveEndpointByRange(i, doc, i)
            side.MoveEndpointByRange(1 - i, selected, i)
            check()
            if uiaVerification._boolValue(element.GetCurrentPropertyValue(30019)) is not False:
                return
            value = side.GetText(4097)
            if not isinstance(value, str) or len(value) > 4096:
                return
            raw = value.encode("utf-16-le", "surrogatepass")
            distance = None
            if len(raw) >= 2 * 4096:
                # GetText may stop at a UTF-16 limit even though Python's
                # code-point count looks short. A prefix alone cannot prove
                # deletion. Also require the same exact surviving span.
                check()
                probe = selected.Clone()
                distance = abs(probe.MoveEndpointByUnit(i, 0, 4097 if i else -4097))
                if distance > 4096 or probe.CompareEndpoints(i, doc, i) != 0:
                    return
            sides.append((distance, blake2b(raw).digest()))
    check()
    if tuple(element.GetRuntimeId()) == identity and uiaVerification._boolValue(element.GetCurrentPropertyValue(30008)) is True:
        return end, (identity, *sides)


class _Removal:
    """A single receipt, separate from a paste that may insert content."""

    def __init__(self, obj):
        self.obj = obj
        self.cancelled, self.changed, self.sent = Event(), Event(), Event()
        self.listen = self.report = self.verify = None
        self.dispatching = False


class _DeletionWake:
    """Remove every hook on its registering thread. Web deletion stays on the main thread."""
    thread = None
    handle = callback = owner = None
    caretAt = rangeAt = childCaret = None
    pinned = False

    def start(self, token, changed, deadline, target, process, identity, receipt=None, *, caret=False):
        if self.handle or (identity != 0 and current_thread() is not main_thread()) or identity is None or token.is_set():
            return
        window, _, foreground, sequence = target[-4:]
        pid = wintypes.DWORD()
        thread = _user32.GetWindowThreadProcessId(window, ctypes.byref(pid))
        if not thread or not process or pid.value != process or (not caret and changed.is_set()) or monotonic() >= deadline:
            return
        code = 0x11B if caret else 0x800E  # IA2_EVENT_TEXT_CARET_MOVED / EVENT_OBJECT_VALUECHANGE
        if caret:
            origin = ctypes.windll.kernel32.GetTickCount()
            armed = monotonic()

        @_WinEvent
        def signal(hook, event, hwnd, obj, child, source, tick):
            # Wake only an existing proof. No NVDA object, COM or text access.
            # WinEvent time is a wrapping DWORD, not wall-clock time. A callback
            # already queued before dispatch can arrive while the key is in flight.
            if receipt is not None:
                start = receipt.active
                if start is None or ctypes.c_int32(tick - start).value < 0:
                    return
            if (self.owner is token and self.handle == hook and event == code and hwnd == window
                and source == thread and obj == -4 and (child == identity or caret and child < 0) and not token.is_set()
                and monotonic() < deadline and _user32.GetForegroundWindow() == foreground
                and _user32.GetClipboardSequenceNumber() == sequence):
                if caret:
                    when = armed + ((tick - origin) & 0xFFFFFFFF) / 1000
                    if child == identity:
                        if self.caretAt is None:
                            self.caretAt = when
                    elif self.childCaret is None:
                        self.childCaret = child, when
                else:
                    changed.set()

        handle = _user32.SetWinEventHook(code, code, None, signal, process, thread, 0)
        if handle:
            self.thread = current_thread()
            self.callback, self.handle, self.owner = signal, handle, token

    @classmethod
    def trackCaret(cls, pending):
        """Date a possible root or text-child event; the verifier owns identity."""
        held = getattr(pending, "replacement", None)
        if (not held or not held.fingerprint or held.fingerprint.partialCut or getattr(pending, "overlap", ())):
            return
        local = pending.sample.local
        if not (isinstance(local, tuple) and held.fingerprint.flatSelection
                or isinstance(local, webVerification.LocalSample) and local.paragraph and not local.runs):
            return
        process, window, identity, _ = held.fingerprint.target
        if not identity or process != pending.processID or window != pending.obj.windowHandle:
            return
        target = window, 0, _user32.GetForegroundWindow(), held.sequence
        clock = cls()
        clock.start(pending.cancelled, None, pending.browserSentAt + BrowserEdits.QUEUE_LIMIT,
                    target, process, identity, caret=True)
        if clock.handle:
            pending.caretClock = clock

    def close(self, token=None):
        if not self.handle or (token is not None and token is not self.owner):
            return
        if current_thread() is not self.thread:
            if self.thread is main_thread():
                callSoon(self.close, self.owner)
            return
        self.owner = None
        try:
            if _user32.UnhookWinEvent(self.handle):
                self.thread = self.handle = self.callback = None
                if self.pinned:
                    import atexit
                    atexit.unregister(self.close)
                    self.pinned = False
                return
        except Exception:
            pass
        # Never free a native callback still held by Windows. Keep it inert,
        # block further registrations and retry at shutdown.
        if not self.pinned:
            import atexit
            atexit.register(self.close)
            self.pinned = True


class _TouchEditWake(_DeletionWake):
    """One DirectUI dispatch. Only the registering main thread owns the hook."""

    @staticmethod
    def candidate(obj):
        try:
            return (obj.windowClassName or "").lower() in ("directuihwnd", "shell_flyout")
        except Exception:
            return False

    def arm(self, pending, field):
        if self.handle or current_thread() is not main_thread() or not field.current():
            return
        before = self.caret(field)
        pid = wintypes.DWORD()
        thread = _user32.GetWindowThreadProcessId(field.focused, ctypes.byref(pid))
        if not before or not thread or pid.value != field.process:
            return
        paste = pending.action == "paste"
        sequence = _user32.GetClipboardSequenceNumber() if paste else None
        if paste and (not sequence or not clipboardHasText()):
            return
        token = pending.cancelled

        @_WinEvent
        def signal(hook, event, hwnd, obj, child, source, tick):
            # DirectUI assigns a fresh positive object ID to each notification,
            # including the second value event from the enclosing password host.
            # Do not resolve that ID or query the provider inside a WinEvent.
            if (self.owner is not token or self.handle != hook or token.is_set()
                or hwnd != field.focused or source != thread or obj <= 0 or child != 0
                or not 0 <= ctypes.c_int32(tick - self.startTick).value <= 198
                or _user32.GetForegroundWindow() != field.foreground):
                return
            if event == 0x8014:  # EVENT_OBJECT_TEXTSELECTIONCHANGED
                self.selected = True
                self.selectionTick = tick
            elif event == 0x800E:  # EVENT_OBJECT_VALUECHANGE
                self.changed = True
                if self.selected and 0 <= ctypes.c_int32(tick - self.selectionTick).value <= 44:
                    self.inserted = True

        handle = _user32.SetWinEventHook(0x800E, 0x8014, None, signal, field.process, thread, 0)
        if handle:
            self.thread = current_thread()
            self.callback, self.handle = signal, handle
            pending.protectedField = field
            pending.touchBefore, pending.touchSequence = before, sequence
            self.selected = self.changed = self.inserted = False
            self.startTick = ctypes.windll.kernel32.GetTickCount() & 0xFFFFFFFF
            self.owner = token

    @staticmethod
    def caret(field):
        gui = winUser.getGUIThreadInfo(0)
        if gui.hwndCaret == gui.hwndFocus == field.focused:
            rect = gui.rcCaret
            if rect.bottom > rect.top:
                return rect.left, rect.top, rect.bottom

    def result(self, pending):
        field = pending.protectedField
        if (self.owner is not pending.cancelled or pending.cancelled.is_set()
            or api.getFocusObject() is not pending.obj or not field.current()):
            return
        after = self.caret(field)
        if not after or after[1:] != pending.touchBefore[1:]:
            return
        if pending.action == "paste":
            # An identical replacement still emits selection then value.
            # Moving the caret, a rejected paste and the host echo do not.
            if (self.inserted and pending.protectedSent and not _clipboardInUse()
                and pending.touchSequence == _user32.GetClipboardSequenceNumber() and clipboardHasText()):
                return after
        elif not self.changed:
            return after


class _ProtectedField(NamedTuple):
    process: int
    host: int
    focused: int
    foreground: int

    @classmethod
    def capture(cls, obj):
        try:
            field = cls(obj.processID, obj.windowHandle, winUser.getGUIThreadInfo(0).hwndFocus,
                        _user32.GetForegroundWindow())
            if (field.process and field.host and field.focused and field.foreground
                and field.process != os.getpid() and api.getFocusObject() is obj
                and (not nativeEditorHandle(obj) or field.host == field.focused) and field.current()):
                return field
        except Exception:
            pass

    def current(self):
        try:
            if (observationBlocked() or _user32.GetForegroundWindow() != self.foreground
                or winUser.getGUIThreadInfo(0).hwndFocus != self.focused):
                return False
            pid = wintypes.DWORD()
            for hwnd in (self.host, self.focused):
                if (_user32.GetAncestor(hwnd, 2) != self.foreground
                    or not _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid)) or pid.value != self.process):
                    return False
            return True
        except Exception:
            return False

    def native(self):
        return (_nativeEditorClass(_windowClass(self.focused))
                and _user32.GetWindowLongW(self.focused, -16) & 0x20
                and self.host in (self.focused, self.foreground, _user32.GetAncestor(self.focused, 1)))

    def selection(self, check):
        # Called off-thread after Ctrl+A. An MSAA focus object need not
        # expose UIAElement even if Windows has an exact focused TextPattern.
        if not self.current():
            return False
        if self.native():
            proof = nativeSelectionProof(self.focused, timeout=INPUT_SELECTION_TIMEOUT)
            if proof:
                return proof[0] > 0 and proof[1:] == (0, proof[0]) and self.current()
        return self.focusedRange(check)

    def focusedRange(self, check, before=None):
        with clipboardUIA.automationClient() as (client, interface):
            check()
            field = client.GetFocusedElement()
            if (not field or field.CurrentProcessId != self.process or not field.CurrentHasKeyboardFocus
                or not self.current()):
                return
            identity = tuple(field.GetRuntimeId())
            if not identity:
                return
            check()
            # TouchEditInner may delegate TextPattern to its password host.
            # Never search sibling controls or the rest of the dialog.
            element = field
            result = self.rangeProof(element, interface, check, before)
            if result is None and field.CurrentClassName == "TouchEditInner":
                check()
                element = client.RawViewWalker.GetParentElement(field)
                if not element or element.CurrentClassName != "TouchEdit2":
                    return
                result = self.rangeProof(element, interface, check, before)
                if (result is None and before is None and field.CurrentIsPassword and element.CurrentIsPassword
                    and element.CurrentProcessId == self.process and field.CurrentControlType == 50004
                    and not field.GetCurrentPropertyValue(30040) and not element.GetCurrentPropertyValue(30040)):
                    # No TextPattern on either element. Return only the focused
                    # runtime identity; this is not itself a selection proof.
                    result = identity
            check()
            if result is not None and tuple(client.GetFocusedElement().GetRuntimeId()) == identity and self.current():
                return result

    def rangeProof(self, element, interface, check, before):
        from comInterfaces.UIAutomationClient import UIA_TextPatternId, UIA_TextPattern2Id, UIA_TextEditPatternId

        if (element.CurrentProcessId != self.process
            or uiaVerification._boolValue(element.GetCurrentPropertyValueEx(30019, True)) is not True):
            return
        for patternID in (UIA_TextPatternId, UIA_TextPattern2Id, UIA_TextEditPatternId):
            check()
            try:
                pattern = element.GetCurrentPattern(patternID).QueryInterface(interface)
            except Exception:
                continue
            check()
            document = pattern.DocumentRange
            if before is not None:
                runtime = tuple(element.GetRuntimeId())
                if not runtime:
                    return
                if document.CompareEndpoints(0, document, 1) == 0:
                    # An empty editor need not expose a caret range.
                    return None if before else (False, (runtime, 0, 0))
            check()
            try:
                ranges = pattern.GetSelection()
            except Exception:
                continue
            if ranges.length != 1:
                continue
            selected = ranges.GetElement(0)
            order = selected.CompareEndpoints(0, selected, 1)
            check()
            entire = clipboardUIA.coversDocument(selected, document)
            if before is None:
                return order < 0 and entire and document.CompareEndpoints(0, document, 1) < 0
            if entire:
                return (True, (runtime, 0, 0)) if before and order < 0 else None
            sides = _uiaSides(element, check, True, before)
            if sides:
                return bool(sides[0]), sides[1]
            return

    def cutBounds(self, obj, before):
        """Compare the two surviving spans without fetching either span."""
        try:
            if not self.current():
                return
            if self.native():
                sides = _nativeSides(obj, self.focused, True, before)
                if sides:
                    return bool(sides[0]), ("native", *sides[1])
                return
            ia2 = getattr(obj, "IAccessibleTextObject", None)
            if ia2 is not None:
                length, bounds = readProvider(ia2, webVerification.ia2Selection, False, True)
                if bounds:
                    return bounds[0] < bounds[1], ("ia2", bounds[0], length - bounds[1])
                return
            return clipboardUIA.readResolved(lambda: None, self._cutRange, before)
        except Exception:
            return None

    def _cutRange(self, unused, check, before):
        return self.focusedRange(check, before)


class ProtectedControls:
    def _bindMaskedRange(self, p, selected, obj, mouse, independent, *, endpointsOnly=False):
        """Keep only the two endpoints and length of a protected selection."""
        if not independent or not selected and p.action != "paste":
            p.protectedSize = _protectedSize(obj)
            return
        identity = getattr(obj, "IA2UniqueID", None)
        sequence = _user32.GetClipboardSequenceNumber()
        if not identity or not sequence:
            if not endpointsOnly:
                p.protectedSize = _protectedSize(obj)
            return
        size, bounds = _editorRange(obj)
        if endpointsOnly and p.action == "paste" and selected and selected.action == "selectAll":
            # If this read failed, only the immediately verified IA2 selection
            # can supply the baseline. All ownership checks below still apply.
            if size is None and bounds is None and selected.generation == p.generation - 1 and selected.history[0]:
                size = selected.history[0]
                bounds = (0, size)
            else:
                selected = None  # A live selection is always authoritative.
        # A timed-out initial read need not break an entire replacement chain.
        # Only an immediately preceding whole-field paste supplied this end.
        # Undo still needs a fresh caret event and the exact restored range.
        if (not endpointsOnly and size is None and bounds is None and p.action == "undo" and selected
            and selected.action == "paste" and not selected.partial and selected.history[1]):
            size = selected.history[0]
            bounds = (size, size)
        # protectedSize also gates renderer-specific content-event filtering.
        # An endpoint fallback must leave the original event path intact.
        if not endpointsOnly:
            p.protectedSize = size
        if not size or not bounds:
            return
        # Navigation or a manual selection retires the previous edit chain.
        # Only this Paste's live, non-empty range can start another one.
        if p.action == "paste" and selected and selected.generation not in (p.generation - 1, p.generation):
            selected = None
        if selected:
            length, undo, redo = selected.history
            sameRange = length == size and (
                p.action == "undo" and undo and selected.action in ("selectAll", "undo") and bounds == (0, size)
                or p.action == "redo" and redo and selected.action == "redo" and bounds == (size, size)
            )
            if (selected.target != id(obj) or selected.generation not in (p.generation - 1, p.generation)
                or selected.mouse != mouse or selected.sequence != sequence or selected.identity != identity
                or monotonic() >= selected.deadline or not (
                    p.action == "paste" and selected.action in ("selectAll", "undo")
                    or sameRange or p.action == "undo" and selected.action in ("paste", "redo")
                    or p.action == "redo" and selected.action == "undo")):
                return
            prior = selected.partial
            if prior and size != prior[0]:
                return
            span = prior[1] if prior else (0, size)
            if length == size:
                p.maskedHistory = selected.history
            if sameRange:
                if endpointsOnly:
                    return
                p.fixedRange = True
            elif bounds != ((span[1],) * 2 if p.action == "undo" else span):
                return
        else:
            # An exact selection may touch either edge, including both.
            if not 0 <= bounds[0] < bounds[1] <= size:
                return
            span = bounds
        p.maskedSequence, p.maskedID, p.maskedRange, p.maskedSize = sequence, identity, span, size

    def _maskedReplacement(self, p, focus):
        """Compare protected endpoints only, in the direction of this command."""
        # Chromium can apply consecutive equivalent steps without raising
        # any event. Recheck the exact range once; a stale depth alone is
        # insufficient. Do not retry a failed silent read as a success.
        silent = getattr(p, "fixedRange", False) and p.budget.checks
        window = _replacementWindow(p, 4 * BrowserEdits.GAP)
        if (not (silent or getattr(p, "replacementCaret", False)) or not getattr(p, "protectedSent", False)
            or p.lastError or focus is not p.obj or p.generation != self._inputGeneration
            or monotonic() - p.browserSentAt > window
            or p.officeMouseTime != self._officeMouseTime() or not _protectedSource(focus)
            or not self._sameFocus(p, focus=focus)
            or controlTypes.State.READONLY in focus.states or getattr(focus, "sleepMode", False)):
            return False
        if p.action == "paste":
            if not getattr(p, "pasteSent", False) or not p.pasteIndependent or not clipboardHasText():
                return False
        elif not p.historySent:
            return False
        size = p.maskedSize
        span = p.maskedRange
        expected = span if p.action == "undo" else (span[1],) * 2
        if silent:
            p.fixedRange = False
        return bool(size and _editorRange(focus) == (size, expected) and self._live(p)
                    and focus is api.getFocusObject() and p.generation == self._inputGeneration
                    and p.maskedID == getattr(focus, "IA2UniqueID", None) and p.processID == focus.processID
                    and p.officeMouseTime == self._officeMouseTime()
                    and p.maskedSequence == _user32.GetClipboardSequenceNumber()
                    and monotonic() - p.browserSentAt <= window)

    def _focusedSelection(self, p):
        field = getattr(p, "protectedField", None)
        if field is None:
            field = _ProtectedField.capture(p.obj)
            if field is None:
                return False
            p.protectedField = field
        if api.getFocusObject() is not p.obj or not field.current() or not self._live(p):
            return False
        if hasattr(p, "touchIdentity"):
            return self._touchSelected(p)
        job = getattr(p, "protectedRequest", None)
        if job:
            if not job.result.done():
                return False
            p.protectedRequest = None
            result = None if job.result.cancelled() else job.result.result()
            if result is True:
                return True
            if isinstance(result, tuple) and result and hasattr(p, "touchBefore"):
                p.touchIdentity = result
                return self._touchSelected(p)
        if getattr(p, "protectedReads", 0) < 3 and (not job or p.attempt >= p.protectedReads):
            if self._nativeSelectReader is None:
                self._nativeSelectReader = clipboardUIA.Reader(clientFactory=None)
            job = self._nativeSelectReader.submit(field.selection)
            if job:
                p.protectedRequest = job
                p.protectedReads = getattr(p, "protectedReads", 0) + 1
                job.result.add_done_callback(lambda f: self._protectedReady(p, f))
        return False

    def _protectedReady(self, p, future):
        if not future.cancelled() and future.result() and self._live(p):
            callSoon(self._check, p, True)

    def _touchSelected(self, p):
        after = self._touchWake.result(p)
        if not after or p.generation != self._inputGeneration or p.officeMouseTime != self._officeMouseTime():
            return False
        target = id(p.obj), p.protectedField, p.touchIdentity, p.officeMouseTime, after
        # An empty field never raises the selection event. Repeating Ctrl+A
        # while the same selection is intact raises no new event either.
        previous = self._touchSelection
        if not self._touchWake.selected and not (
            previous and previous[0] == target and previous[1] in (p.generation - 1, p.generation)
            and after == p.touchBefore and monotonic() <= previous[2]
        ):
            return False
        self._touchSelection = target, p.generation, p.deadline
        return True

    def _protectedPublication(self, p):
        # No text, provider context, related PID or generic owner fallback.
        # EmptyClipboard can itself change the sequence and leave an owner.
        field = p.protectedField
        if (not field.current() or api.getFocusObject() is not p.obj or _clipboardInUse()
            or p.generation != self._inputGeneration or p.processID != field.process
            or p.action == "cut" and not p.protectedSent):
            return False
        sequence, owned, owner = clipboardState()
        if not sequence or sequence == p.sequence or not owned or owner != field.process:
            return False
        if not clipboardHasText() and not _formatIDs(sequence):
            return False
        if p.action == "cut":
            before = p.cutBounds
            removed = bool(before and before[0] and field.cutBounds(p.obj, False) == (False, before[1]))
            p.copyOnly = not removed and not (before is None and getattr(p, "removedAtDispatch", False))
            if p.copyOnly:
                # A Cut may copy without removing anything. A publication
                # proves Copy only; allow the posted removal to complete.
                if p.attempt < 2:
                    return False
        if (not self._live(p) or api.getFocusObject() is not p.obj or not field.current()
            or _clipboardInUse() or clipboardState() != (sequence, 1, field.process)):
            return False
        p.clipboardUpdated = True
        p.lastClipboardSequence = sequence
        return True

    def _newProtectedSize(self, p, focus, previous):
        try:
            if (focus is not p.obj or p.generation != self._inputGeneration or p.processID != focus.processID
                or p.dispatchSequence != _user32.GetClipboardSequenceNumber() or not _protectedSource(focus)
                or controlTypes.State.READONLY in focus.states or p.officeMouseTime != self._officeMouseTime()):
                return False
            size = _protectedSize(focus)
        except Exception:
            return False
        return bool(size is not None and size != previous and (p.action != "paste" or size)
                    and self._live(p) and api.getFocusObject() is focus and not _staleRenderer(focus)
                    and p.generation == self._inputGeneration and p.officeMouseTime == self._officeMouseTime()
                    and p.dispatchSequence == _user32.GetClipboardSequenceNumber() and monotonic() <= p.deadline
                    and not inputHelpActive() and not observationBlocked())
