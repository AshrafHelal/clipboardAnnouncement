# SPDX-License-Identifier: GPL-2.0-or-later
"""Shortcut routing, target guards and single delivery of the original gesture."""

import ctypes
from time import monotonic
from weakref import ref

import api
import controlTypes
import core

from . import excelVerification
from .comWindows import _windowClass
from .webVerification import _cachedProperty as _cachedNVDAProperty
from .scriptDispatch import nextScript
from .verificationPolicy import OFFICE_APPS, Pending, appName
from .scheduling import REPEAT_VIEW, BrowserEdit, BrowserEdits, QueuedCall, callSoon
from .security import observationBlocked
from .officeNotifications import OFFICE_BURST_GAP, BURST_APPS
from .editContext import (
    CHROMIUM_BROWSERS, CONTENT_ACTIONS, EDITOR_EVENT_INTERVAL, EDIT_ACTIONS, NOTEPAD_COMMANDS, SUCCESS,
    _browserField, _edtbxHandle, _edtbxThreadChild, _embeddedChromium, _isTextEditor, _nativeChromeField,
    _nativeSelectForeground, _notepadEditor, _protectedSource, _staleRenderer, _textEditHandle, _user32,
    gestureAction, inputHelpActive, nativeEditorHandle, winUser,
)
from .nativeEdits import _NotepadWatch
from .protectedControls import _DeletionWake, _ProtectedField, _Removal
from .textVerification import Snapshot


class EditRouting:
    def _editOnMainThread(self, action, original, source, editor=None, cold=None, tail=None):
        session, generation = self._inputSession, self._inputGeneration
        mouse, front = self._officeMouseTime(), _user32.GetForegroundWindow()
        try:
            hwnd = winUser.getGUIThreadInfo(0).hwndFocus
        except Exception:
            hwnd = None
        rich = self._takeRichHistory(action, source, hwnd)
        queued = BrowserEdit(action, editor, generation) if editor is not None and action in EDIT_ACTIONS else None
        used = False

        def current():
            if (session != self._inputSession or front != _user32.GetForegroundWindow()
                or observationBlocked() or inputHelpActive()):
                return False
            if hwnd:
                try:
                    if hwnd != winUser.getGUIThreadInfo(0).hwndFocus:
                        return False
                except Exception:
                    return False
            if queued and queued.target:
                return queued.target == self._browserTarget(queued)
            focus = api.getFocusObject()
            # An earlier Ctrl+A can replace the cell with an ExcelSelection
            # while the next worksheet script is already queued.
            if (action == "selectAll" and focus is not source and hwnd
                and getattr(original, "__module__", None) == "NVDAObjects.window.excel"
                and hwnd == getattr(source, "windowHandle", None) == getattr(focus, "windowHandle", None)):
                return excelVerification.sameSheet(focus, source) and api.getFocusObject() is focus
            return (focus is source or editor is not None and self._comboFocus(focus) is editor
                    or bool(hwnd and nativeEditorHandle(focus) == hwnd == nativeEditorHandle(source)))

        def script_edit(gesture):
            # Intercepted script: NVDA uses the absence of a docstring.
            nonlocal used
            if used:
                return
            used = True
            gesture.script = original
            request = None
            edit = queued
            try:
                if not current():
                    return
                if (not self._terminated and generation == self._inputGeneration
                    and (mouse is None or mouse == self._officeMouseTime())
                    and not getattr(api.getFocusObject(), "sleepMode", False)):
                    try:
                        old = self._pending
                        if (action == "selectAll" and self._live(old) and old.obj is source
                            and old.action == action and isinstance(self._timer, QueuedCall)):
                            self._timer.run()
                        field = editor
                        if cold is not None and api.getFocusObject() is cold and not _staleRenderer(cold) and _isTextEditor(cold):
                            field = cold
                        if field is not None and not edit:
                            edit = BrowserEdit(action, field, generation)
                        if edit and not edit.target and action == "paste" and self._pending:
                            edit.target = self._browserTarget(edit)
                        request = self._run(action, gesture, observe=True, mouseTime=mouse, edit=edit, tail=tail)
                        if action == "paste" and isinstance(request, Pending) and self._live(request):
                            self._startNativeReplace(request)
                    except Exception:
                        burst = self._officeBurst
                        if burst and action == burst.action == "paste" and generation == burst.generation:
                            burst.pasteUncertain = burst.pasteContentUncertain = True
                if not current():
                    self._cancelExpected(request, "destination-changed-or-unmatched")
                    return
                self._deliver(request, action, gesture, original, edit, rich)
            finally:
                if isinstance(request, _Removal) and self._emptyPaste is request and not request.sent.is_set():
                    self._stopEmptyPaste()
                if rich and getattr(request, "richHistory", None) is not rich:
                    rich.stop()

        if queued:
            script_edit._gate = self._browserEdits
            script_edit._clipboardEdit = queued
        return script_edit

    def _deliver(self, request, action, gesture, original, edit, rich, *, direct=False):
        removal = request if isinstance(request, _Removal) and self._emptyPaste is request else None
        p = request if self._live(request) else None
        if p:
            if (edit or getattr(p, "maskedSequence", 0) or hasattr(p, "eventSource") or hasattr(p, "webCutSent")
                or (action == "cut" and p.protected)) and not nativeEditorHandle(p.obj):
                p.browserSentAt = monotonic()
            if hasattr(p, "pasteSent"):
                p.pasteSent = True
            if hasattr(p, "protectedSize"):
                p.dispatchSequence = _user32.GetClipboardSequenceNumber()
            if hasattr(p, "webCutSent"):
                p.webCutSent = True
            if action in ("undo", "redo"):
                p.historyDispatching = True
                history = getattr(p.sample, "nativeHistory", None)
                if rich and rich.ready.is_set() and history and history[1] and history[2]:
                    p.richHistory = rich
            if hasattr(p, "nativeReplace"):
                p.nativeReplace.active = ctypes.windll.kernel32.GetTickCount() & 0xFFFFFFFF
            if (p.protected and action in ("selectAll", "paste") and not direct
                and (original is None or action == "selectAll") and p.folder is None
                and self._touchWake.candidate(p.obj)):
                try:
                    field = _ProtectedField.capture(p.obj)
                    if field and _windowClass(field.focused) == "directuihwnd":
                        self._touchWake.arm(p, field)
                except Exception:
                    pass  # Optional observation must never prevent delivery.
        if removal:
            removal.dispatching = True
        try:
            if direct:
                self._forward(gesture)
            else:
                self._executeOriginal(action, original, gesture)
        except BaseException:
            self._cancelExpected(p, "paste-script-error" if action == "paste" else "script-error")
            raise
        finally:
            if p:
                p.historyDispatching = False
        if removal and self._emptyPaste is removal:
            removal.sent.set()
            removal.dispatching = False
            try:
                if removal.verify:
                    if removal.changed.is_set():
                        removal.verify()
                    if self._emptyPaste is removal:
                        core.callLater(198, self._stopEmptyPaste, ref(removal))
                elif removal.listen:
                    removal.listen()
            except Exception:
                self._stopEmptyPaste(ref(removal))
            return
        if not self._live(p):
            return
        if hasattr(p, "protectedSize"):
            p.inlineContent = getattr(p, "browserEventQueued", False)
        if hasattr(p, "nativeReplace"):
            p.nativeReplace.sent = monotonic()
        if p.excelScope is not None:
            p.excelSent = True
        if action in ("undo", "redo"):
            p.historySent = True
            if hasattr(p, "richHistory"):
                p.richHistory.sent.set()
            elif rich and history and history[0] == rich.hwnd and history[1] and history[2]:
                p.missedRichJob = rich.job
        sample = p.sample
        if (not p.protected and isinstance(sample, Snapshot) and sample.expectedBounds
            and hasattr(p, "browserSentAt")):
            try:
                _DeletionWake.trackCaret(p)
            except Exception:
                pass  # The regular comparison is independent of the optional clock.
        try:
            if p.protected and action in CONTENT_ACTIONS:
                p.protectedSent = True
                if getattr(p, "browserEventQueued", False):
                    self._observeContentChange(p.obj)
                    return
            if direct:
                if self._eventTimer is None:
                    self._check(p, fromEvent=True)
            elif hasattr(p, "nativeReplace") or (not p.protected and p.folder is None and isinstance(sample, Snapshot)
                    and (sample.document is not None or sample.expectedBounds) and sample.scintilla is None):
                doc = getattr(sample, "document", None)
                if (doc and doc.backend == "uia-direct" and hasattr(p, "browserSentAt") and sample.pasteSelection is None
                    and (doc.length is None or doc.length > 4096) and _nativeChromeField(p.obj, addressOnly=True)):
                    p.budget.nextReadAt = p.browserSentAt + EDITOR_EVENT_INTERVAL
                self._check(p, fromEvent=True)
                if p.historyEvent and self._live(p):
                    self._observeContentChange(p.obj)
        except Exception as error:
            p.lastError = type(error).__name__

    def _prepareInputHelp(self, gesture):
        """Input hook: capture identities, leave all editor reads to the main queue."""
        if observationBlocked():
            self._stopEditWatches()
            self._resetProof()
            self._inputVerification = self._webSelection = self._sheetsRepeatGeneration = None
            p = self._pending
            if p is not None:
                p.cancelled.set()
                callSoon(self._cancelExpected, p, "session-protected")
            return True
        if getattr(gesture, "isModifier", False):
            return True
        self._stopEmptyPaste()
        key = gestureAction(gesture)
        if self._noteWatch and key != "paste":
            self._stopNoteWatch()
        if self._richNext and key not in ("undo", "redo"):
            self._stopRichHistory()
        focus = api.getFocusObject()
        app = appName(focus)
        active = not self._terminated and not inputHelpActive() and not getattr(focus, "sleepMode", False)
        original = gesture.script
        report = (key is None and getattr(original, "__module__", None) == "globalCommands"
                  and getattr(original, "__name__", None) == "script_reportCurrentFocus")
        if report and active and ((self._replacement and self._replacement.obj is focus)
                                  or (self._barHistory and self._barHistory[0] is focus)):
            return True
        self._proofInput(key, focus, gesture, app)
        own = getattr(original, "__self__", None) is self
        bound = getattr(original, "__name__", "").removeprefix("script_") if own else None
        selection, self._webSelection = self._webSelection, None
        p = self._pending
        if (key == "selectAll" and active and selection == (id(focus), self._inputGeneration, self._officeMouseTime())
            and (self._selectionTimer is not None or self._live(p) and p.action == key)
            and (original is None or bound == key and self._nextScript(gesture) is None)):
            self._webSelection = selection
            gesture.script = self._editOnMainThread(key, None, focus, focus)
            return True
        # In Word this particular shortcut resets formatting.
        reset = app in ("winword", "outlook") and key == "redo" and any(
            (parts := item.lower().partition(":")[2].split("+"))[-1] == "z" and "shift" in parts
            for item in getattr(gesture, "identifiers", ())
        )
        if reset:
            key = None
        role = _cachedNVDAProperty(focus, "role")
        view = app == "explorer" and self._isFileView(focus, role)
        name = getattr(gesture, "mainKeyName", "").lower()
        if view and name in ("delete", "f2"):
            if name == "delete":
                key = None
            callSoon(self._files.invalidateHistory)
        if self._shellClosure and key != "paste":
            self._trackShellClosure(self._shellClosure, gesture, focus, view)
        self._claimFastInput(focus)
        at = monotonic()
        run = self._pasteRepeats
        field = self._repeatFocus(run, focus, candidate=True) if run and key == "paste" else focus
        if field is focus and key in EDIT_ACTIONS:
            field = self._comboFocus(focus)
        resolveCopy = bound == key == "copy" and active and not view
        copyScript = self._nextScript(gesture) if resolveCopy else original
        with self._stateLock:
            # Raw Copy does not edit the field. Let an already sent exact
            # replacement finish on the main queue before starting its check.
            overlap = (key == "copy" and active and not view and copyScript is None and self._live(p)
                       and p.obj is focus and p.generation == self._inputGeneration and not p.protected
                       and p.action == "paste" and getattr(p, "pasteSent", False) and p.pasteIndependent
                       and getattr(p.sample, "expectedBounds", None) and getattr(p, "replacement", None)
                       and p.officeMouseTime == self._officeMouseTime() and hasattr(p, "browserSentAt")
                       and at - p.browserSentAt < BrowserEdits.HANDOFF)
            repeated = overlap or self._advanceOfficeInput(None if view and key == "paste" else key, field, app)
            self._sheetsRepeatGeneration = None
        if run and (not repeated or key != run.action or not active):
            if repeated and run.target[REPEAT_VIEW] and run.issued and key in ("undo", "redo") and run.observed:
                run.finishing = True
                callSoon(setattr, run, "finishing", False)
            self._stopRepeats()
        if not repeated and self._officeConfirmation:
            callSoon(self._clearConfirmation)
        p = self._pending
        tail = self._interruptPending(p, repeated, gesture, key, name, focus, report) if p else None
        action = bound if own else key
        if own and (inputHelpActive() or active and action in SUCCESS):
            gesture.script = copyScript if resolveCopy else self._nextScript(gesture)
        if not active or action not in SUCCESS or (reset and action == "redo"):
            return True
        if action == "selectAll":
            return self._routeSelectAll(gesture, focus, app, key, at)
        if action == "copy" and not view:
            return self._routeCopy(gesture, focus, app, key)
        editor = cold = None
        if gesture.script is None and key == action:
            editor, cold = self._rawEditTarget(action, focus, field, app, role, run)
        if run and run is self._pasteRepeats and self._passRepeat(run, gesture, action, editor, focus, field):
            return True
        gesture.script = self._editOnMainThread(action, gesture.script, focus, editor, cold, tail)
        return True

    def _rawEditTarget(self, action, focus, field, app, role, run):
        """Return the known editor or a combo candidate to resolve on the main thread."""
        chromium = app in CHROMIUM_BROWSERS or (action in EDIT_ACTIONS and _embeddedChromium(focus, app))
        if action in EDIT_ACTIONS and field is not focus:
            return field, None
        if chromium and not _textEditHandle(focus) and (
            _browserField(focus) or run and run.target[REPEAT_VIEW] and run.target[:2] == (id(focus), self._inputGeneration)
        ):
            return focus, None
        if action == "paste" and app == "notepad" and _notepadEditor(focus):
            return focus, None
        if (chromium and action in EDIT_ACTIONS and role in (None, controlTypes.Role.COMBOBOX)
            and _embeddedChromium(focus, app)):
            return None, focus
        return None, None

    @staticmethod
    def _isFileView(focus, role):
        if nativeEditorHandle(focus):
            return False
        if role is None:
            return (getattr(focus, "windowClassName", "") or "").lower() in (
                "syslistview32", "uiitemsview", "directuihwnd", "workerw", "progman",
            )
        return role not in (controlTypes.Role.EDITABLETEXT, controlTypes.Role.DOCUMENT)

    def _interruptPending(self, p, repeated, gesture, key, name, focus, report):
        """Keep a comparison for the opposite edit only when both target this field."""
        interrupt = not repeated
        if p.folder is not None:
            interrupt = (key in SUCCESS or getattr(gesture, "isCharacter", False) and focus == p.obj or name in (
                "leftarrow", "rightarrow", "uparrow", "downarrow", "home", "end", "pageup", "pagedown",
                "tab", "escape", "backspace", "delete", "f2", "f4", "f5", "f6",
            ))
        if not interrupt or report and p.action == "paste" and p.fileProof is not None:
            return
        tail = None
        if (self._live(p) and p.obj is focus and getattr(p.sample, "expectedBounds", None)
            and (p.action, key) in (("paste", "undo"), ("undo", "paste"))):
            tail = p
        p.cancelled.set()
        callSoon(self._cancelExpected, p, "subsequent-input")
        return tail

    def _routeCopy(self, gesture, focus, app, key):
        if self._copyMessages.supports(gesture.script):
            source = focus if app not in OFFICE_APPS and app != "explorer" else None
            gesture.script = self._nativeCopyOnMainThread(gesture.script, source, self._officeMouseTime())
        else:
            sequence = _user32.GetClipboardSequenceNumber()
            receipt = None
            if (sequence and gesture.script is None and key == "copy" and app != "explorer"
                and (app not in OFFICE_APPS or app in BURST_APPS)):
                receipt = self._rememberFastInput(focus, "copy", sequence)
            callSoon(self._beginClipboard, focus, sequence, self._inputGeneration, self._officeMouseTime(), receipt)
        return True

    def _handoffEdit(self, action, obj, mouse, generation, observe, *, continuing=False):
        """Finish a previous proof before its successor can change the field."""
        old = self._pending
        same = (self._live(old) and old.obj is obj and generation == old.generation
                and getattr(old, "officeMouseTime", None) == mouse)
        if same and action == "paste":
            if hasattr(old, "touchBefore"):
                self._check(old, fromEvent=True)
            receipt = getattr(old, "nativeReplace", None)
            if receipt and (receipt.folded or isinstance(receipt, _NotepadWatch)):
                if receipt.job and receipt.active is not None and not isinstance(receipt, _NotepadWatch):
                    receipt.changed.wait(max(0, receipt.sent + 0.004 - monotonic()))
                if receipt.signalled():
                    self._check(old, fromEvent=True)
        if self._pending is not None and self._pending is not old:
            return
        self._settlePreviousEdit(action, obj)
        if same and self._live(old) and hasattr(old, "lateAt"):
            self._nextResult(old, final=True, handoff=continuing and action in EDIT_ACTIONS)
        if action == "undo":
            self._keepUndoRetry(self._pending)
        run = self._pasteRepeats
        if (run and run.action == "paste" and not run.issued
            and (action in ("undo", "redo") or action == "paste" and run.target[REPEAT_VIEW])):
            self._stopRepeats()
        if observationBlocked() or generation != self._inputGeneration:
            return
        p = self._pending
        if (observe and action == "cut" and getattr(p, "webCutSent", False) and self._live(p)
            and p.obj is obj and p.generation == generation and p.officeMouseTime == mouse
            and getattr(p.sample, "mode", "") == "cut" and p.sample.document and p.sample.document.length
            and p.sample.document.backend == "ia2" and monotonic() < getattr(p, "browserSentAt", 0) + OFFICE_BURST_GAP
            and _user32.GetClipboardSequenceNumber() in (p.sequence, p.lastClipboardSequence)):
            return
        return True

    def _nextScript(self, gesture):
        # Preserve application modules, browse-mode selection copy, and other
        # NVDA scripts instead of always injecting a raw key into the application.
        try:
            return nextScript(self, gesture)
        except Exception:
            return None

    def _executeOriginal(self, action, original, gesture):
        # Verification failure/unload must never drop or duplicate the command.
        if original is not None:
            pending = self._pending
            if (pending is not None and pending.action == action and action in EDIT_ACTIONS
                and pending.excelScope is not None and not pending.protected
                and isinstance(pending.sample, excelVerification.ExcelSnapshot)):
                try:
                    import wx
                    wx.CallAfter(self._excelAfterSend, ref(pending), gesture)
                except Exception:
                    pass  # The focus event and normal verification remain available.
            elif (action == "selectAll" and pending is not None and pending.action == action
                  and not pending.protected and getattr(original, "__module__", None) == "NVDAObjects.window.excel"):
                try:
                    if getattr(pending.obj, "excelRangeObject", None) is not None:
                        import wx
                        wx.CallAfter(self._excelRangeCheck, pending, gesture)
                except Exception:
                    pass
            gesture.executeScript(original)
            return
        posted = False
        if action == "paste" and not any(
            "shift" in identifier.lower().partition(":")[2].split("+")
            for identifier in getattr(gesture, "identifiers", ())
        ):
            try:
                # WM_PASTE cannot express the app's Ctrl+Shift+V command.
                # One WM_PASTE per gesture; never simulate Ctrl/V while held.
                hwnd = nativeEditorHandle(api.getFocusObject())
                posted = bool(hwnd and _user32.PostMessageW(hwnd, 0x0302, 0, 0))
            except Exception:
                pass
        elif action in NOTEPAD_COMMANDS:
            # Re-sending a released Ctrl can type a literal x/z/y in modern
            # Notepad. Post its exact RichEdit command once. Keep remaps,
            # Ctrl+Shift+Z, other editors and NVDA's own scripts untouched.
            try:
                hwnd = _notepadEditor(api.getFocusObject())
                key, message = NOTEPAD_COMMANDS[action]
                if hwnd and any(i.lower().startswith(("kb:", "kb(")) and i.lower().partition(":")[2] == key
                                for i in getattr(gesture, "identifiers", ())):
                    posted = bool(_user32.PostMessageW(hwnd, message, 0, 0))
            except Exception:
                pass
        if not posted:
            gesture.send()

    def _forward(self, gesture):
        handler = self._nextScript(gesture)
        if handler is not None:
            handler(gesture)
        else:
            gesture.send()

    def _inputInterrupted(self, pending, *, checking=False):
        if pending.folder is not None:
            return False
        if getattr(pending, "officeMouseTime", self._officeMouseTime()) != self._officeMouseTime():
            return True
        if pending.action == "selectAll":
            # Protected controls and Excel's EDTBX wrapper use synchronous
            # endpoints. Check their target before and after each sample.
            native = getattr(pending, "nativeSelectionWindow", None)
            if native and pending.protected:
                focus = api.getFocusObject()
                if checking and focus is pending.obj:
                    try:
                        if not winUser.getGUIThreadInfo(0).hwndFocus:
                            return None
                    except Exception:
                        return True
                return (nativeEditorHandle(pending.obj) != native
                        or not _nativeSelectForeground(focus, native, pending.processID))
            window = getattr(pending, "selectionWindow", None)
            if not native and not window:
                child = getattr(pending, "threadChild", 0)
                if child:
                    # Missing Windows focus must not suppress valid selection
                    # evidence from the wrapper's own accessibility provider.
                    try:
                        current = winUser.getGUIThreadInfo(0).hwndFocus
                    except Exception:
                        current = 0
                    current = current or _edtbxThreadChild(pending.obj)
                    return bool(current and current != child)
            if not native and window:
                receipt = pending.inputVerification
                try:
                    if receipt is None:
                        return (pending.obj.processID != pending.processID
                                or _edtbxHandle(pending.obj, requireFocused=True) != window)
                    return (winUser.getGUIThreadInfo(0).hwndFocus != window
                            or _user32.GetForegroundWindow() != receipt.foreground)
                except Exception:
                    return True
        if hasattr(pending, "nativeReplace"):
            try:
                return (api.getFocusObject() is not pending.obj or pending.obj.processID != pending.processID
                        or nativeEditorHandle(pending.obj) != pending.nativeReplace.hwnd
                        or _protectedSource(pending.obj) != pending.protected or not pending.nativeReplace.current())
            except Exception:
                return True
        if pending.action == "paste":
            if getattr(pending.sample, "mode", None) == "views":
                return not _nativeChromeField(pending.obj)
            window = getattr(pending, "pasteWindow", 0)
            if window and getattr(getattr(pending.sample, "document", None), "backend", None) == "ia2":
                # NVDA can retain focus while a closing window sheds its text
                # children. Retry a temporarily hidden editor, never a dead one.
                if not _user32.IsWindow(window):
                    return True
                if checking:
                    if _user32.IsWindowVisible(window):
                        pending.pasteWasVisible = True
                    elif getattr(pending, "pasteWasVisible", False):
                        return None
        if pending.action not in ("undo", "redo"):
            return False
        if getattr(pending.sample, "identical", False):
            # Focus can change during the worker's final range comparison.
            bar = self._barHistory
            return (not bar or bar[-1] is not pending.sample.pasteSelection
                    or pending.obj is not bar[0] or not _nativeChromeField(pending.obj))
        history = getattr(pending.sample, "nativeHistory", None)
        if history is None:
            return False
        if not history[1]:
            return True
        # Windows can move focus to a sibling before NVDA updates its object.
        # Recheck the original native history target after dispatch, including
        # event-driven completions and checks returning from a provider.
        try:
            return pending.historySent and winUser.getGUIThreadInfo(0).hwndFocus != history[0]
        except Exception:
            return True
