# SPDX-License-Identifier: GPL-2.0-or-later
"""Repeated pastes, renderer targets and editable combo transitions."""

from sys import modules
from time import monotonic

import api
import controlTypes

from . import excelVerification
from . import officeVerification
from . import webVerification
from . import uiaVerification
from . import outlookVerification
from .clipboardUIA import readProvider
from .comWindows import DOCUMENT_LIMIT, SMTO_ERRORONEXIT, _windowClass, nativeMessage
from .webVerification import _cachedProperty as _cachedNVDAProperty
from .verificationPolicy import OFFICE_APPS, appName
from .scheduling import REPEAT_OBJECT, REPEAT_SEQUENCE, REPEAT_VIEW, PasteRepeats, callSoon
from .security import observationBlocked
from .officeNotifications import OFFICE_CONFIRMATION_WINDOW, OFFICE_BURST_GAP
from .editContext import (
    BROWSER_APPS, EDIT_ACTIONS, SAMPLE_SIZE, SUCCESS, _browserField, _clipboardInUse, _embeddedChromium,
    _nativeChromeField, _notepadEditor, _rendererFocused, _user32, clipboardHasText, clipboardState,
    inputHelpActive, winUser,
)
from .editHistory import FieldFingerprint
from .textVerification import (
    DocumentSnapshot, Snapshot, _ia2PasteProof, _readComboHistory, _readIA2, textChanged,
)


class RendererEdits:
    def _pasteSharedResult(self, previous, current):
        # The next paste already needs a fresh baseline. Reuse it as the prior
        # result when both snapshots describe the same fixed content scope.
        # Don't multiply one aggregate change by the number of queued keys.
        if not getattr(previous, "pasteSent", False) or getattr(previous, "pasteFailed", False) or hasattr(previous, "lateAt"):
            return False
        if (not getattr(previous, "pasteIndependent", False)
            and appName(previous.obj) in OFFICE_APPS):
            # Office completions can be delayed. A plain editor instead has
            # a new independent baseline after each unsuccessful attempt.
            return False
        before, after = previous.sample, current.sample
        if isinstance(before, outlookVerification.OutlookSnapshot) and isinstance(after, outlookVerification.OutlookSnapshot):
            if before.context.key != after.context.key:
                return False
            before, after = before.text, after.text
        changed = (
            previous.excelScope is not None and current.excelScope == previous.excelScope
            and excelVerification.pasteHistoryChanged(previous.excelBefore, current.excelBefore)
        )
        if isinstance(before, Snapshot) and isinstance(after, Snapshot):
            if before.deletionOnly(after.document):
                return False
            if before.scintilla is not None and (
                after.scintilla is None or before.scintilla[:2] != after.scintilla[:2]
            ):
                return False
            changed = changed or any(a is not None and b is not None and a.backend == b.backend and a != b
                for a, b in ((before.value, after.value), (before.alternate, after.alternate)))
            a, b = before.document, after.document
            if not changed and a is not None and b is not None and a.backend == b.backend:
                if a.backend != "ia2" or a.length != b.length or (a.digest is not None and b.digest is not None):
                    changed = bool(before.compareDocument(b))
                elif (a.digest is None and b.digest is None and before.local and after.local
                    and before.local[0] == after.local[0]):
                    endpoints = after.pasteSelection[1:] if after.pasteSelection else None
                    changed = bool(_ia2PasteProof(before, after.local, endpoints))
                else:
                    # Changed caret window or fallback mode: recheck the old
                    # scope before dispatch. Neither transition proves a paste.
                    try:
                        changed = textChanged(current.obj, before)
                    except Exception:
                        return False
            if not changed and before.scintilla is not None:
                changed = before.scintilla.moved(after.scintilla, "paste")
            if not changed and before.document is not None and before.document == after.document:
                selected = before.pasteSelection
                if before.document.backend == "native":
                    return False  # A later baseline may reflect only a folded selection.
                elif isinstance(selected, uiaVerification.PasteSelection):
                    # A collapsed second selection has no PasteSelection of
                    # its own. Check the FIRST range before the second key.
                    changed = (uiaVerification.identicalReplacement(current.obj, selected, DOCUMENT_LIMIT)
                               and (before.mode != "views" or current.obj is previous.obj and _nativeChromeField(current.obj)))
                elif selected == ("compound-all",):
                    changed = webVerification.collapsedAtEnd(current.obj)
        elif isinstance(before, excelVerification.ExcelSnapshot) and isinstance(after, excelVerification.ExcelSnapshot):
            changed = changed or excelVerification.sameSampleChanged(before, after)
        elif isinstance(before, officeVerification.OfficeSnapshot) and isinstance(after, officeVerification.OfficeSnapshot):
            if before.backend == after.backend == "word" and before.key == after.key and before.anchor[0] == after.anchor[0]:
                changed = bool(before.reading and after.reading and (before.reading[0] != after.reading[0]
                    or (before.anchor[:2] == after.anchor[:2] and before.reading != after.reading)))
        burst = self._officeBurst
        if (not changed or burst is None or burst.action != "paste" or previous.generation != self._inputGeneration
            or burst.mouseTime != self._officeMouseTime() or observationBlocked() or inputHelpActive()
            or not self._pasteSource(api.getFocusObject(), previous)):
            return False
        if (burst is not self._officeBurst or previous.generation != self._inputGeneration
            or burst.mouseTime != self._officeMouseTime() or observationBlocked() or inputHelpActive()):
            return False
        if (isinstance(before, Snapshot) and before.document and before.document.backend == "ia2"
            and self._inputInterrupted(previous)):
            return False
        previous.pasteProven = True
        previous.pasteExpires = monotonic() + OFFICE_CONFIRMATION_WINDOW
        if not previous.pasteAnnounced:
            try:
                previous.pasteAnnounced = self._announce(SUCCESS["paste"]) is True
            except Exception:
                pass  # Proof is still valid for the next baseline; feedback is not muted.
        return True

    def _stopRepeats(self):
        run, self._pasteRepeats = self._pasteRepeats, None
        if run is not None:
            run.stop()

    def _repeatTarget(self, obj):
        """Identity and publication of a repeat burst; see REPEAT_* in scheduling."""
        hwnd = _notepadEditor(obj)
        view = 0
        foreground = _user32.GetForegroundWindow()
        if not hwnd and (getattr(obj, "windowClassName", "") or "").lower() == "chrome_renderwidgethosthwnd":
            try:
                view = obj.windowHandle
                if not _rendererFocused(view, foreground):
                    return None
            except Exception:
                return None
        elif not hwnd and not _nativeChromeField(obj, addressOnly=True, cachedOnly=True):
            return None
        return (id(obj), self._inputGeneration, self._inputSession, self._officeMouseTime(), view, hwnd,
                foreground, _user32.GetClipboardSequenceNumber())

    def _allowRepeats(self, pending, history=None, *, initial=None):
        # Each page burst gets a fresh worker baseline. A collapsed selection
        # may let the NEXT repeat pass through, but never proves this paste.
        target = getattr(pending, "repeatTarget", None)
        baseline = history if history is not None else getattr(pending.sample, "resultLength", None)
        focus = api.getFocusObject()
        if not target or self._repeatTarget(self._comboFocus(focus) if target[REPEAT_VIEW] else focus) != target:
            return
        view, hwnd, foreground, sequence = target[-4:]
        run = PasteRepeats(target, baseline, pending.action)
        if view:
            priorSelection = None
            if getattr(pending, "insertOwner", 0):
                run.whole = FieldFingerprint.start(pending, sequence, pending.insertOwner)
                # Undo can empty the field between Copy and the first Paste.
                # Preserve only the prior whole-selection digest, never the
                # range or command. The worker must independently match it.
                saved = self._fieldFingerprint
                if (saved and saved.flatSelection and saved.value and saved.target == run.whole.target
                    and saved.sequence == sequence and saved.owner == pending.insertOwner
                    and pending.sample.document.length == 0 and monotonic() <= saved.expires):
                    priorSelection = saved.value, saved.expires
            run.flatAppend = bool(initial and getattr(pending, "flatAppend", False))
            page = webVerification.pageLengths(pending.obj, pending.sample.local, run)
            if page is None:
                return
        elif not baseline:
            return
        elif not hwnd:
            address = uiaVerification.workerReference(pending.obj.UIAElement)

        def read():
            if (_user32.GetForegroundWindow() != foreground or winUser.getGUIThreadInfo(0).hwndFocus != hwnd
                or _user32.GetClipboardSequenceNumber() != sequence):
                return None
            style = _user32.GetWindowLongW(hwnd, -16)
            if style and not style & 0x0820 and _windowClass(hwnd) == "richeditd2dpt":
                try:
                    # A layout pass can exceed a second. Keep one length
                    # request pending between edits, only on this worker.
                    return nativeMessage(hwnd, 0x000E, timeout=1750, flags=SMTO_ERRORONEXIT)
                except RuntimeError:
                    return run.baseline  # Busy layout: bounded retry, no receipt.

        def watch(check):
            if view:
                def current():
                    check()
                    if (_user32.GetForegroundWindow() != foreground or not _rendererFocused(view, foreground)
                        or _user32.GetClipboardSequenceNumber() != sequence):
                        raise TimeoutError
                length, run.baseline, run.leadingChange = page(current, run.wake, initial)
                if priorSelection and run.whole.value == priorSelection[0] and monotonic() <= priorSelection[1]:
                    run.whole.flatSelection = True
                run.awaitingAppend = False
                if run.baseline:
                    # Queue the leading comparison before the worker can
                    # deliver a later repeat. The main verifier still decides.
                    if run.leadingChange and (run.combo or run.flatAppend or getattr(run, "whole", None) and run.whole.value):
                        # An ordinary field still needs a fresh comparison.
                        callSoon(self._pageResult, run)
                    run.watch(current, length, self._repeatResult)
            elif hwnd:
                run.watch(check, read, self._repeatResult)
            else:
                uiaVerification.watchAddress(address, check, run, self._repeatResult)
        run.job = self._editorReader().submit(watch, timeout=4.0)
        if run.job is not None:
            if history is not None and (not run.started.wait(0.015)
                or self._repeatTarget(api.getFocusObject()) != target or not run.accept(dispatching=True)):
                run.stop()
                return
            self._pasteRepeats = run
            return run

    def _bindPasteTarget(self, pending, append, option):
        """Remember the owner of a potential repeat, never proof of a paste."""
        obj, sample = pending.obj, pending.sample
        pending.repeatTarget = self._repeatTarget(obj)
        if (append and sample.document and sample.document.backend == "ia2"
            and sample.document.length == append[0] and sample.pasteSelection == ("ia2", append[0], append[0])
            and sample.local == (((0, SAMPLE_SIZE),), append[1])):
            pending.flatAppend = True
        if (pending.repeatTarget and pending.repeatTarget[REPEAT_VIEW] and option is None
            and sample.wholePaste() and not _clipboardInUse()):
            current, _, owner = clipboardState()
            if current and owner and current == pending.repeatTarget[REPEAT_SEQUENCE]:
                pending.insertOwner = owner

    def _comboFocus(self, focus):
        # Candidate only. No COM calls on the input hook. The worker must
        # independently match the expanded field, active option and caret.
        saved = self._comboEditor
        if saved and saved[0] is not focus and saved[1] == self._officeMouseTime():
            editor = saved[0]
            if (_cachedNVDAProperty(focus, "IA2UniqueID") and _cachedNVDAProperty(focus, "IAccessibleChildID") == 0
                and getattr(focus, "windowHandle", 0) == editor.windowHandle
                and getattr(focus, "processID", 0) == editor.processID
                and _cachedNVDAProperty(focus, "role") in (None, controlTypes.Role.LISTITEM)
                and not getattr(focus, "sleepMode", False) and not _browserField(focus)):
                return editor
        return focus

    def _comboChanged(self, pending, option):
        verified = False
        before = pending.sample
        document = getattr(before, "document", None)
        if isinstance(before, Snapshot) and document is not None and document.backend == "ia2":
            if document.digest is None and before.local:
                length, local, _ = self._comboSample(pending.obj, option, before.local[0])
                verified = length != document.length or bool(_ia2PasteProof(before, local, None))
            elif pending.historySent and document.digest is not None:
                length, digest, _ = self._comboSample(pending.obj, option, document, _readComboHistory)
                verified = length != document.length or (digest is not None and digest != document.digest)
        return verified

    def _comboSample(self, editor, focus, span=None, reader=_readIA2):
        target = self._repeatTarget(editor)
        if not target or not target[REPEAT_VIEW] or self._comboFocus(focus) is not editor:
            raise ValueError("Combo window changed")
        result = readProvider(editor.IAccessibleObject, webVerification.comboSample, target[REPEAT_VIEW],
                              editor.IA2UniqueID, focus.IA2UniqueID, span, reader)
        if (api.getFocusObject() is not focus or self._comboFocus(focus) is not editor
            or self._repeatTarget(editor) != target):
            raise ValueError("Combo focus changed")
        return result

    def _passRepeat(self, repeats, gesture, action, editor, focus, repeatFocus):
        """Release a held key only after the original target accepts this repeat."""
        try:
            keyboard = modules.get("keyboardHandler")
            trapped = getattr(keyboard, "trappedKeys", None)
            key = {"paste": "v", "undo": "z", "redo": "y"}[repeats.action]
            prior = self._pending
            if (action == repeats.action and (editor is focus or (repeatFocus is not focus and gesture.script is None))
                and getattr(gesture, "vkCode", None) == ord(key.upper())
                and "kb:control+" + key in gesture.identifiers
                and (keyboard is None or isinstance(trapped, set))
                and (prior is None or getattr(prior, "pageRun", None) is repeats)
                and self._repeatTarget(repeatFocus) == repeats.target
                and repeats.accept()):
                if prior is not None and not repeats.awaitingAppend and not repeats.leadingChange and not prior.cancelled.is_set():
                    # No independent first change. Do not let
                    # this repeat's growth verify it as well.
                    prior.cancelled.set()
                    callSoon(self._cancelExpected, prior, "superseded-or-stopped")
                # The first scripted down traps the only key-up of a
                # held key. Windows needs the matching release
                # once a repeat passes through unbound.
                if trapped is not None:
                    trapped.discard((gesture.vkCode, getattr(gesture, "isExtended", False)))
                self._barHistory = None
                held = self._replacement
                self._replacement = (held.disarm(action, self._inputGeneration)
                                     if held and held.obj is focus and held.generation == self._inputGeneration
                                     and held.action in ("paste", "redo", "append") else None)
                if getattr(repeats, "whole", None) is self._fieldFingerprint:
                    self._fieldFingerprint = None
                return True
        except Exception:
            pass
        self._stopRepeats()
        return False

    def _repeatFocus(self, run, focus, *, candidate=False):
        # Input may precede gainFocus or the first role cache. A candidate
        # keeps the native key path only. Delivery needs exact IA2 identity
        # and a worker-verified change on the originally focused editor.
        if not run.combo or id(focus) == run.target[REPEAT_OBJECT]:
            return focus
        burst = self._officeBurst
        unique = _cachedNVDAProperty(focus, "IA2UniqueID")
        if (not unique or not burst or id(burst.obj) != run.target[REPEAT_OBJECT]
            or getattr(focus, "sleepMode", False) or _cachedNVDAProperty(focus, "IAccessibleChildID") != 0
            or getattr(focus, "windowHandle", 0) != run.target[REPEAT_VIEW] or getattr(focus, "processID", 0) != run.combo[0]):
            return focus
        if unique == run.combo[1] or unique in run.options:
            return burst.obj
        if (candidate and run.ready and monotonic() - run.last <= OFFICE_BURST_GAP
            and _cachedNVDAProperty(focus, "role") in (None, controlTypes.Role.LISTITEM) and not _browserField(focus)):
            return burst.obj
        return focus

    def _armPageRepeat(self, pending):
        try:
            sample = pending.sample
            if sample.collapsed or getattr(sample.local, "collapsed", False):
                pending.pageRun = self._allowRepeats(pending)
            elif isinstance(sample.local, tuple) and sample.document.digest is None:
                selected = sample.unconfirmedSelection or sample.pasteSelection
                if selected and selected[0] == "ia2":
                    end = selected[2] if selected[1] < selected[2] else None
                    pending.pageRun = self._allowRepeats(pending, initial=(sample.document.length, end, sample.local))
        except Exception:
            pending.pageRun = None

    def _pageResult(self, run):
        pending = self._pending
        if run is self._pasteRepeats and getattr(pending, "pageRun", None) is run:
            self._check(pending, fromEvent=True)

    def _repeatResult(self, run):
        if ((run is self._pasteRepeats or run.finishing) and not self._terminated and not observationBlocked()
            and not inputHelpActive() and self._repeatTarget(self._repeatFocus(run, api.getFocusObject())) == run.target):
            self._announce(SUCCESS[run.action])

    def _lateAppend(self, obj, run, held, completed=None):
        """One event-driven comparison after the burst reader missed a slow second copy."""
        if (run is not self._pasteRepeats or held is not self._replacement or held.obj is not obj
            or held.action != "append" or not held.source() or held.fingerprint is not self._fieldFingerprint
            or run.issued != 1 or run.observed or run.combo or run.baseline != held.source()[0]
            or self._pending is not None or self._terminated or observationBlocked() or inputHelpActive()
            or obj is not api.getFocusObject() or getattr(obj, "sleepMode", False)
            or held.fingerprint.target != (obj.processID, obj.windowHandle, obj.IA2UniqueID, self._officeMouseTime())
            or not run.job.finished.is_set() or run.job.cancelled.is_set()
            or monotonic() > min(held.expires, run.job.deadline) or self._repeatTarget(obj) != run.target
            or _clipboardInUse() or clipboardState() != (held.sequence, 1, held.owner)):
            return
        if completed is not None:
            if not completed.cancelled() and completed.result() is True:
                run.observed = 1
                self._repeatResult(run)
            return
        resolve = webVerification.workerReference(obj.IAccessibleObject)
        window, identity, source = obj.windowHandle, obj.IA2UniqueID, held.source()

        def read(check):
            field = resolve()
            check()
            if webVerification._fieldMismatch(field, window, identity):
                return False
            result, bounds = webVerification._wholeField(field, check, SAMPLE_SIZE, doubled=True)
            return result == source and bounds == (2 * source[0],) * 2

        job = self._editorReader().submit(read, timeout=0.020)
        if job is not None:
            run.appendCheck = True
            job.result.add_done_callback(lambda result: callSoon(self._lateAppend, obj, run, held, result))

    def _browserTarget(self, edit):
        """Dispatch identity, including native focus and clipboard generation."""
        # Only native identity and clipboard generation. Never replay a
        # deferred Paste in a different field or with another clipboard.
        try:
            focus = api.getFocusObject()
            if ((focus is not edit.focus and self._comboFocus(focus) is not edit.focus)
                or observationBlocked() or inputHelpActive()
                or getattr(focus, "sleepMode", False)):
                return None
            foreground = _user32.GetForegroundWindow()
            hwnd = getattr(focus, "windowHandle", 0)
            native = winUser.getGUIThreadInfo(0).hwndFocus
            if (not foreground or not hwnd or not native or _user32.GetAncestor(hwnd, 2) != foreground
                or _user32.GetAncestor(native, 2) != foreground):
                return None
            sequence = _user32.GetClipboardSequenceNumber() if edit.action == "paste" else 0
            return self._inputSession, foreground, hwnd, native, sequence
        except Exception:
            return None

    def _yieldTarget(self, edit):
        prior = self._pending
        if (prior and prior.action in EDIT_ACTIONS and prior.obj is edit.focus and self._live(prior)
            and not hasattr(prior, "lateAt")
            and self._inputGeneration == prior.generation == edit.generation
            and prior.folder is None and prior.officeMouseTime == self._officeMouseTime()
            and (prior.protected or getattr(prior, "browserPage", False)
                 or getattr(getattr(prior.sample, "document", None), "backend", None) in ("uia-direct", "value-uia")
                 or (prior.action == edit.action == "paste" and _notepadEditor(prior.obj)))):
            return self._browserTarget(edit)

    def _bindRenderer(self, pending, sample, obj, app, action, option, editor, mouseTime):
        # An editor can switch between IA2, MSAA and UIA in a burst.
        # Keep the renderer's ordering rule across provider changes.
        backend = getattr(getattr(sample, "document", None), "backend", None)
        pending.browserPage = (backend in ("ia2", "value-msaa", "accessible")
            or _embeddedChromium(obj, app) or (sample is None and action in ("undo", "redo")))
        if (option is None and editor is obj and isinstance(sample, Snapshot)
            and isinstance(sample.local, webVerification.LocalSample) and sample.local.emptyLine()
            and _embeddedChromium(obj, app)):
            identity = _cachedNVDAProperty(obj, "IA2UniqueID")
            origin = getattr(pending, "repeatTarget", None) or self._repeatTarget(obj)
            if identity and origin and origin[REPEAT_VIEW] and (action != "paste" or origin[REPEAT_SEQUENCE]):
                pending.emptyParagraph = identity, origin
        # IAccessible disables caching of the translated role. Its
        # underlying MSAA role was read by editableTarget above.
        if (option is None and editor is obj and backend == "ia2" and _embeddedChromium(obj, app)
            and (_cachedNVDAProperty(obj, "IAccessibleRole") == 46
                 or _cachedNVDAProperty(obj, "role") == controlTypes.Role.COMBOBOX)):
            self._comboEditor = obj, mouseTime

    def _comboBaseline(self, obj, option, action):
        if action == "paste" and not clipboardHasText():
            return
        length, local, selection = self._comboSample(obj, option)
        sample = Snapshot(DocumentSnapshot("ia2", length, None, False), local, mode=action)
        if action == "paste":
            if selection[0] < selection[1]:
                sample.unconfirmedSelection = ("ia2", *selection)
            else:
                sample.pasteSelection = ("ia2", *selection)
        return sample

    def _observeLateContent(self, obj):
        run, held = self._pasteRepeats, self._replacement
        if (run and held and run.target[REPEAT_VIEW] and run.issued == 1 and not run.observed
            and monotonic() - run.last > OFFICE_BURST_GAP and not hasattr(run, "appendCheck")
            and appName(obj) not in BROWSER_APPS):
            self._lateAppend(obj, run, held)

    def _wakeRendererCheck(self, pending, obj):
        # Renderer events can also follow a rejected edit with a redraw,
        # or arrive late for the previous key. Wake a fresh comparison.
        if (api.getFocusObject() is not pending.obj or getattr(pending.obj, "sleepMode", False)
            or pending.officeMouseTime != self._officeMouseTime()
            or getattr(obj, "processID", 0) != pending.processID):
            return
        if obj is not pending.obj:
            unique = _cachedNVDAProperty(obj, "IA2UniqueID")
            if (not unique or unique != _cachedNVDAProperty(pending.obj, "IA2UniqueID")
                or getattr(obj, "windowHandle", 0) != getattr(pending.obj, "windowHandle", 0)):
                return
        if not getattr(pending, "browserCheckPosted", False):
            pending.browserCheckPosted = True
            if self._eventTimer is not None:
                self._eventTimer.Stop()
            self._scheduleEventCheck(pending, 1)
