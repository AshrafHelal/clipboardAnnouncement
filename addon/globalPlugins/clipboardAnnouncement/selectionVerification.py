# SPDX-License-Identifier: GPL-2.0-or-later
"""Full-selection evidence for native, web, spreadsheet and folder controls."""

from sys import _getframe, modules
from time import monotonic
from weakref import ref

import api
import controlTypes
import core
import textInfos

from . import clipboardUIA
from . import excelVerification
from . import officeVerification
from . import sheetsVerification
from . import webVerification
from . import uiaVerification
from . import shellVerification
from .clipboardUIA import readProvider
from .comWindows import (
    NATIVE_SELECTION_FLAGS, NATIVE_SELECT_TIMEOUT, _windowClass, nativeMessage, nativeSelectionProof,
    selectionEndpoints,
)
from .webVerification import _cachedProperty as _cachedNVDAProperty
from .verificationPolicy import appName
from .scheduling import QueuedCall, callSoon
from .security import observationBlocked
from .applicationCommands import captureFolder, fileSelectionState
from .editContext import (
    BROWSER_APPS, CHROMIUM_BROWSERS, EDITOR_EVENT_LIMIT, NATIVE_SELECTION_DELAYS, NATIVE_SELECT_RETRY_DELAYS,
    NATIVE_SELECT_UIA_TIMEOUT, SELECTION_DELAYS, SHEETS_BEFORE_KEY, SUCCESS, _browserField, _edtbxHandle,
    _edtbxThreadChild, _embeddedChromium, _isTextEditor, _nativeSelectForeground, _protectedSource,
    _rendererFocused, _staleRenderer, _textEditHandle, _user32, canRead, inputHelpActive, nativeEditorHandle,
    winUser,
)
from .speechOrdering import (
    filter_speechSequence, pre_speech, pre_speechQueued, speakSelectionChange, speakTextSelected,
)


def _selectionFlags(length, endpoints, checkAll):
    start, end = endpoints
    return start == end, bool(checkAll and length > 0 and start == 0 and end == length)


def _windowSelection(hwnd, checkAll, protected=False):
    try:
        length = nativeMessage(hwnd, 0x000E)
        if protected and length == 0:
            return True, False
        if 0 <= length <= 0x7FFFFFFF:
            # EM_GETSEL returns -1 in its packed result beyond 16 bits.
            # Preserve the actual paragraph endpoint for the worker check.
            limit = length
            if checkAll and length >= 0xFFFF and _windowClass(hwnd).startswith(("richedit", "windowsforms10.richedit")):
                limit += 1
            endpoints = selectionEndpoints(hwnd, limit)
            if endpoints:
                start, end = sorted(endpoints)
                if 0 <= start <= end <= length:
                    return _selectionFlags(length, (start, end), checkAll)
    except Exception:
        pass


def _protectedSize(obj):
    """Endpoint metadata only, scoped to the pending command."""
    try:
        text = getattr(obj, "IAccessibleTextObject", None)
        if text is not None:
            return readProvider(text, lambda field, check: webVerification.ia2Length(field))
    except Exception:
        pass


def _overlapMetadata(text, check):
    length = webVerification.ia2Length(text)
    try:
        return length, webVerification.ia2Endpoints(text, check, length, reverse=True)
    except Exception:
        check()
        return length, None


def _editorRange(obj, *, overlap=False):
    """One metadata-only read, including in protected editors."""
    try:
        if overlap:
            return readProvider(obj.IAccessibleTextObject, _overlapMetadata)
        return readProvider(obj.IAccessibleTextObject, webVerification.ia2Selection, False, True)
    except Exception:
        return None, None


def _protectedSelectionState(obj, checkAll, *, pending=None):
    """Selection endpoints/length only; never reads protected text."""
    hwnd = _textEditHandle(obj)
    if hwnd:
        state = _windowSelection(hwnd, checkAll, protected=True)
        if state is not None:
            return state
    try:
        ia2 = getattr(obj, "IAccessibleTextObject", None)
        if ia2 is not None:
            length, endpoints = readProvider(ia2, webVerification.ia2Selection, False, True)
            if endpoints:
                if pending is not None and checkAll and length and endpoints == (0, length):
                    pending.maskedSize = length
                return _selectionFlags(length, endpoints, checkAll)
    except TimeoutError:
        return None
    except Exception:
        pass
    try:
        return uiaVerification.selectionState(obj, checkAll, protected=True)
    except Exception:
        pass
    return None


def selectionState(obj, checkAll=False):
    """Return collapsed/all-selected flags without reading selected text."""
    if observationBlocked():
        return None
    if _protectedSource(obj):
        return _protectedSelectionState(obj, checkAll)
    native = nativeEditorHandle(obj)
    if native:
        # Native edits answer from bounded window messages. Never read
        # role/states/editableTarget here: those provider calls block NVDA's
        # main thread and delayed every Select All retry in Notepad.
        proof = nativeSelectionProof(
            native, timeout=NATIVE_SELECT_TIMEOUT, flags=NATIVE_SELECTION_FLAGS,
        )
        if proof is None:
            return None
        return _selectionFlags(proof[0], proof[1:], checkAll)
    editor = _isTextEditor(obj)
    ia2State = None
    if editor:
        # A focused edit field owns its own IA2 selection. The virtual cursor
        # and file-list paths belong to the surrounding document.
        ia2 = getattr(obj, "IAccessibleTextObject", None)
        if ia2 is not None:
            try:
                probe = webVerification.browserSelection if checkAll and _embeddedChromium(obj) else webVerification.ia2Selection
                result = readProvider(ia2, probe, True)
                if result is False:  # A selected break in a single empty paragraph.
                    return True, False
                length, endpoints = result
                if endpoints and (length > 1 or getattr(obj, "firstChild", None) is None):
                    ia2State = _selectionFlags(length, endpoints, checkAll)
            except TimeoutError:
                return None
            except Exception:
                pass
        # A cheap IA2 range can lag or collapse while the field itself reports
        # the full selection through TextInfo (the same source NVDA speaks).
        # Only short-circuit when the cheap read already proves the result.
        if ia2State is not None and (not checkAll or ia2State[1]):
            return ia2State
    hwnd = _edtbxHandle(obj)  # Native Edit/RichEdit returned above.
    if not hwnd and not editor and getattr(obj, "role", None) != controlTypes.Role.EDITABLETEXT:
        virtual = webVerification.virtualSelectionState(obj, checkAll)
        if (checkAll and virtual != (False, True)
            and appName(obj) in BROWSER_APPS
            and webVerification.nativeDocumentSelected(obj)):
            return False, True
        if virtual is not None:
            return virtual
    try:
        files = fileSelectionState(obj)
        if files is not None:
            return files
    except Exception:
        pass
    try:
        excel = excelVerification.selectionState(obj) if not hwnd and getattr(obj, "role", None) != controlTypes.Role.EDITABLETEXT else None
        if excel is not None:
            return excel
        office = officeVerification.selectionState(obj)
        if office is not None:
            return office
        if not canRead(obj, forSelection=True):
            return None
        if hwnd:
            state = _windowSelection(hwnd, checkAll)
            if state is not None:
                return state
        fallback = None
        if getattr(obj, "UIAElement", None) is not None:
            try:
                fallback = uiaVerification.selectionState(obj, checkAll=checkAll)
                if fallback is not None and (not checkAll or fallback[1]):
                    return fallback
            except TimeoutError:
                return fallback
            except Exception:
                pass
        try:
            selected = obj.makeTextInfo(textInfos.POSITION_SELECTION)
        except Exception:
            return fallback
        collapsed = selected.isCollapsed
        if checkAll and not collapsed:
            document = obj.makeTextInfo(textInfos.POSITION_ALL)
            if webVerification.coversTextInfo(selected, document):
                return False, True
        return fallback if fallback is not None else (collapsed, False)
    except Exception:
        # Keep the bounded window fallback if the Office model failed.
        if hwnd and canRead(obj, forSelection=True) and _edtbxHandle(obj) == hwnd:
            return _windowSelection(hwnd, checkAll)
        return None


class SelectionVerification:
    def _resetSheets(self):
        self._sheetsWarmup = None
        self._sheetsAttempt = None  # (generation, focused object, deadline)
        self._sheetsUnresolvedUntil = 0.0
        self._sheetsRepeatGeneration = None

    def _warmSheetsSelection(self, focus):
        """One background Sheets Name-box baseline; never reads cell values."""
        app = appName(focus)
        # _takeSheetsSelection already excludes known text editors. Starting
        # UIA here can starve the first paragraph read after focus returns.
        if (app not in CHROMIUM_BROWSERS or _textEditHandle(focus)
            or _cachedNVDAProperty(focus, "role") == controlTypes.Role.EDITABLETEXT):
            self._sheetsWarmup = None
            return
        generation = self._inputGeneration
        mouseTime = self._officeMouseTime()
        previous = self._sheetsWarmup
        if (previous is not None and previous[0] is focus and previous[1] == generation
            and previous[2] == mouseTime):
            return
        hwnd = getattr(focus, "windowHandle", 0)
        foreground = _user32.GetForegroundWindow()
        process = getattr(focus, "processID", 0)
        if not hwnd or not foreground or not process or _user32.GetAncestor(hwnd, 2) != foreground:
            self._sheetsWarmup = None
            return
        if self._sheetsBaselineReader is None:
            try:
                self._sheetsBaselineReader = clipboardUIA.Reader()
            except Exception:
                return
        scope = clipboardUIA.Scope(hwnd, foreground, sheetsProcess=process)
        job = self._sheetsBaselineReader.submit(scope)
        if job is not None:
            self._sheetsWarmup = (focus, generation, mouseTime, scope, job)

    def _takeSheetsSelection(self, focus, generation):
        # Runs on the input hook: window metadata only. A live text-editor or
        # accessibility probe here is marshalled to the wrong thread and can
        # block the key. The Name-box warmup is created on the main thread at
        # gainFocus; when it is not ready this key uses the ordinary path.
        # Sheets discards its range baseline for a text field in _check.
        # A cached editor role establishes that case without a provider call.
        if _cachedNVDAProperty(focus, "role") == controlTypes.Role.EDITABLETEXT:
            return None
        warmup = self._sheetsWarmup
        mouseTime = self._officeMouseTime()
        if (warmup is not None and warmup[0] is focus and warmup[1] == generation - 1
            and warmup[2] == mouseTime and warmup[3].foreground == _user32.GetForegroundWindow()
            and warmup[3].window == getattr(focus, "windowHandle", 0)
            and warmup[3].sheetsProcess == getattr(focus, "processID", 0)
            and monotonic() - warmup[4].started <= SHEETS_BEFORE_KEY):
            # This Ctrl+A itself advanced the generation. Only a read begun
            # within this key's preflight window can cross that one boundary.
            warmup = (focus, generation, mouseTime, warmup[3], warmup[4])
        elif (warmup is None or warmup[0] is not focus or warmup[1] != generation
              or warmup[2] != mouseTime):
            # Metadata-only warmup: no provider/state read on the input hook.
            self._warmSheetsSelection(focus)
            warmup = self._sheetsWarmup
            if (warmup is None or warmup[0] is not focus or warmup[1] != generation
                or warmup[2] != mouseTime):
                return None
        if not warmup[4].result.done():
            warmup[4].beforeKey(monotonic() + SHEETS_BEFORE_KEY)
            if not warmup[4].result.done():
                return None
        self._sheetsWarmup = None
        before = warmup[4].result.result() if not warmup[4].result.cancelled() else None
        return (warmup[3], before, warmup[2]) if before is not None else None

    def _sheetsRangeChanged(self, pending):
        scope, before, mouseTime = pending.sheetsSelection
        if (getattr(api.getFocusObject(), "processID", 0) != pending.processID
            or pending.generation != self._inputGeneration or self._officeMouseTime() != mouseTime):
            return False
        job = pending.sheetsSelectionRequest
        if job is None:
            if self._sheetsReader is None:
                try:
                    self._sheetsReader = clipboardUIA.Reader()
                except Exception:
                    return False
            if pending.sheetsStatusSources:
                scope = scope._replace(sheetsStatusProof=(before.address, pending.sheetsStatusSources))
            job = pending.sheetsSelectionRequest = self._sheetsReader.submit(scope, selection=True)
            if job is not None and not job.result.done():
                job.result.add_done_callback(lambda result: callSoon(self._selectionReady, result))
        if job is None or not job.result.done():
            return False
        pending.sheetsSelectionRequest = None
        after = job.result.result() if not job.result.cancelled() else None
        return after is not None and (
            after.changed(before) or (
                after.freshStatus and after.confirmed and after.document == before.document
                and after.address == before.address and pending.generation == self._sheetsRepeatGeneration
                and self._officeMouseTime() == mouseTime and _user32.GetForegroundWindow() == scope.foreground
            )
        )

    @staticmethod
    def _sheetTextSelection(focus, before):
        if not _isTextEditor(focus):
            return False
        # A grid can keep its multiline input proxy fully selected while
        # Ctrl+A deselects the sheet. Verify the range, not that proxy.
        if before.address[0] == "rows" and focus.role == controlTypes.Role.EDITABLETEXT:
            states = focus.states
            if (controlTypes.State.MULTILINE in states and controlTypes.State.EDITABLE not in states
                and controlTypes.State.READONLY not in states and controlTypes.State.PROTECTED not in states):
                return False
        return True

    def _sheetsStatusReceived(self, generation, source, displayString):
        pending = self._pending
        if (pending is None or not self._live(pending) or pending.sheetsSelection is None
            or generation != pending.generation or generation != self._inputGeneration
            or generation != self._sheetsRepeatGeneration or observationBlocked() or inputHelpActive()):
            return
        scope, before, mouseTime = pending.sheetsSelection
        focus = api.getFocusObject()
        if (not before.repeatable or getattr(focus, "sleepMode", False) or self._sheetTextSelection(focus, before)
            or getattr(focus, "processID", 0) != scope.sheetsProcess or self._officeMouseTime() != mouseTime
            or _user32.GetForegroundWindow() != scope.foreground or monotonic() > pending.deadline):
            return
        identity = sheetsVerification.statusEventSource(source, displayString, before, scope.sheetsProcess)
        if (identity and identity not in pending.sheetsStatusSources
            and self._live(pending) and generation == self._inputGeneration
            and self._officeMouseTime() == mouseTime and _user32.GetForegroundWindow() == scope.foreground
            and api.getFocusObject() is focus):
            pending.sheetsStatusSources = (*pending.sheetsStatusSources[-3:], identity)
            self._observeCaret(focus)

    def _routeSelectAll(self, gesture, focus, app, physicalAction, inputAt):
        """Resolve a shortcut on the input hook; defer provider work to _beginSelectAll."""
        original = gesture.script
        if (getattr(original, "__module__", None) == "cursorManager"
            and getattr(original, "__name__", None) == "script_selectAll"
            and getattr(original, "__self__", None) is not None
            and original.__self__ is getattr(focus, "treeInterceptor", None)):
            gesture.script = self._browseSelectAllOnMainThread(original, focus, self._inputGeneration)
            return True
        if (app == "excel" and getattr(original, "__module__", None) == "NVDAObjects.window.excel"
            and getattr(original, "__name__", None) == "script_changeSelection"):
            # The input hook can beat both NVDA's cancellation and the
            # worksheet's send. Arm inside the intercepted script instead.
            gesture.script = self._editOnMainThread("selectAll", original, focus)
            return True
        # Ctrl+A requires only the final selection. Keep the real
        # key/original script untouched and defer every provider
        # read to NVDA's main thread (also Explorer folder capture).
        generation = self._inputGeneration
        # Keep the control already resolved for the Sheets exclusion.
        # The wrapper or its focused child may change before the queue runs.
        threadChild = 0
        selectionWindow = nativeEditorHandle(focus)
        if (physicalAction == "selectAll" and not selectionWindow and app != "explorer"
            and self._touchWake.candidate(focus)
            and _cachedNVDAProperty(focus, "role") in (None, controlTypes.Role.EDITABLETEXT)
            and (original is None or (getattr(original, "__module__", None) == "editableText"
                 and getattr(original, "__name__", None) == "script_caret_changeSelection"))):
            # This control can publish its only selection event before a
            # deferred raw-key observer runs. Arm just before forwarding.
            self._webSelection = id(focus), generation, self._officeMouseTime()
            gesture.script = self._editOnMainThread("selectAll", original, focus)
            return True
        if not selectionWindow and (getattr(focus, "windowClassName", "") or "").lower() == "edtbx":
            # Identity only. _edtbxHandle may still fall back to
            # the parent until the child process can be verified.
            try:
                selectionWindow = winUser.getGUIThreadInfo(0).hwndFocus
            except Exception:
                selectionWindow = 0
            if not selectionWindow:
                threadChild = _edtbxThreadChild(focus)
        sheetsSelection = None if selectionWindow else self._takeSheetsSelection(focus, generation)
        if sheetsSelection is not None:
            with self._stateLock:
                if generation != self._inputGeneration:
                    return True
                # An earlier unfinished attempt could still send a status.
                # Keep it separate so a text-field fallback can discard only its own attempt.
                if self._sheetsAttempt is not None:
                    self._sheetsUnresolvedUntil = self._sheetsAttempt[2]
                self._sheetsAttempt = (generation, focus, monotonic() + 4.0)
                if (inputAt >= self._sheetsUnresolvedUntil and sheetsSelection[1].repeatable
                    and original is None and physicalAction == "selectAll"):
                    self._sheetsRepeatGeneration = generation
        receipt = queuedEditor = None
        if original is None and sheetsSelection is None and physicalAction == "selectAll":
            receipt = self._rememberFastInput(focus, "selectAll")
            # gainFocus can already be queued while getFocusObject
            # still reports the page. Never query the new object here.
            queued = getattr(modules.get("eventHandler"), "lastQueuedFocusObject", None)
            if (queued is not None and queued is not focus and receipt is None
                and _embeddedChromium(focus, app) and not _browserField(focus)):
                queuedEditor = queued, _user32.GetForegroundWindow()
            if receipt is None and ((app in CHROMIUM_BROWSERS and not _textEditHandle(focus) and _browserField(focus))
                or controlTypes.State.PROTECTED in (_cachedNVDAProperty(focus, "states") or ())):
                self._webSelection = id(focus), generation, self._officeMouseTime()
        self._selectionTimer = callSoon(
            self._beginSelectAll, focus, generation, sheetsSelection, receipt, self._officeMouseTime(), queuedEditor,
            selectionWindow, threadChild,
        )
        return True

    def _beginSelectAll(self, originalFocus, generation=None, sheetsSelection=None, inputVerification=None, mouseTime=None,
                        queuedEditor=None, selectionWindow=None, threadChild=0):
        if self._terminated or observationBlocked() or inputHelpActive() or (
            generation is not None and generation != self._inputGeneration
        ):
            return
        self._selectionTimer = None
        try:
            focus = api.getFocusObject()
            if getattr(focus, "sleepMode", False):
                return
            native = nativeEditorHandle(originalFocus)
            # Only the exact editor queued before the raw key may take over
            # from the page. The usual full-selection proof is still required.
            if (queuedEditor and focus is queuedEditor[0] and not native
                and focus is getattr(modules.get("eventHandler"), "lastQueuedFocusObject", None)
                and focus.processID == originalFocus.processID and focus.windowHandle == originalFocus.windowHandle
                and queuedEditor[1] == _user32.GetForegroundWindow() and _rendererFocused(focus.windowHandle, queuedEditor[1])
                and _embeddedChromium(focus) and _browserField(focus) and focus.IA2UniqueID):
                states = focus.states
                if (controlTypes.State.FOCUSED in states and controlTypes.State.PROTECTED not in states
                    and mouseTime == self._officeMouseTime() and api.getFocusObject() is focus):
                    originalFocus = focus
            if (focus != originalFocus and not native
                and not webVerification.sameEditableTarget(focus, originalFocus)
                and not excelVerification.sameSheet(focus, originalFocus)):
                old = captureFolder(originalFocus, includeSelection=False)
                current = captureFolder(focus, includeSelection=False)
                if old is None or current is None or old.key != current.key or getattr(focus, "processID", 0) != getattr(originalFocus, "processID", 0):
                    return
            self._run(
                "selectAll", None, observe=True, sheetsSelection=sheetsSelection, inputVerification=inputVerification,
                originalFocus=originalFocus if native else None, mouseTime=mouseTime, selectionWindow=selectionWindow, threadChild=threadChild,
            )
        except Exception:
            pass

    def _excelRangeCheck(self, pending, gesture):
        # A whole sheet can exceed Excel's 32-bit Count. NVDA may keep
        # waiting for a new selection even after CountLarge is conclusive.
        ticket = self._timer
        try:
            if (not isinstance(ticket, QueuedCall) or not self._live(pending)
                or pending.generation != self._inputGeneration or self._inputInterrupted(pending)
                or observationBlocked() or inputHelpActive() or getattr(pending.obj, "sleepMode", False)
                or not self._excelReport(pending, pending.obj, gesture)):
                return
            selected = pending.obj.excelWindowObject.Selection
            if selected.CountLarge != selected.Worksheet.Cells.CountLarge:
                return
            import eventHandler
            import scriptHandler
            if (self._live(pending) and pending.generation == self._inputGeneration
                and api.getFocusObject() is pending.obj and winUser.getGUIThreadInfo(0).hwndFocus == pending.obj.windowHandle
                and not scriptHandler.isScriptWaiting() and not eventHandler.isPendingEvents("gainFocus")):
                ticket.run()  # The ordinary check still verifies the sheet and full selection.
        except Exception:
            pass  # A busy provider leaves the queued check intact.

    def _bindSelectionWindow(self, pending, selectionWindow, threadChild):
        """Match the raw key to its editor, including Excel's windowless wrapper."""
        obj, inputVerification = pending.obj, pending.inputVerification
        # Native controls use their own worker and retry schedule.
        pending.nativeSelectionWindow = nativeEditorHandle(obj)
        if inputVerification is not None:
            if (pending.processID != inputVerification.processID
                or selectionWindow and selectionWindow != inputVerification.window):
                return False
            selectionWindow = inputVerification.window
        if selectionWindow and pending.nativeSelectionWindow and selectionWindow != pending.nativeSelectionWindow:
            return False  # The raw key went to another control.
        if threadChild:
            known = selectionWindow or pending.nativeSelectionWindow
            if known and known != threadChild:
                return False
            pending.threadChild = threadChild
        pending.selectionWindow = selectionWindow
        pending.delays = NATIVE_SELECTION_DELAYS if pending.nativeSelectionWindow else SELECTION_DELAYS
        return True

    def _requestNativeSelectAll(self, pending, hwnd, *, wrapped=False):
        """One bounded worker read. Expire independently of the provider."""
        if self._terminated or pending.nativeSelectionRequest is not None:
            return
        focus = api.getFocusObject()
        foreground = _nativeSelectForeground(focus, hwnd, pending.processID)
        target = pending.selectionWindow if wrapped else pending.nativeSelectionWindow
        if (not foreground or hwnd != target or getattr(focus, "sleepMode", False)
            or observationBlocked() or inputHelpActive()
            or pending.generation != self._inputGeneration):
            if not wrapped:
                self._cancelExpected(pending, "destination-changed-or-unmatched")
            return
        try:
            if not wrapped and not pending.nativeSelectionRetries:
                self._armCheckExpiry(pending)
            if self._nativeSelectReader is None:
                self._nativeSelectReader = clipboardUIA.Reader(clientFactory=None)
            scope = clipboardUIA.Scope(
                hwnd, foreground, nativeSelectProcess=pending.processID,
                nativeOnly=wrapped or getattr(pending, "nativeSelectionEventOnly", False),
            )
            job = self._nativeSelectReader.submit(scope, timeout=NATIVE_SELECT_UIA_TIMEOUT)
            if job is None and wrapped:
                return  # The regular wrapper checks still own all retries.
            if job is None:
                # A cancelled COM call can outlive its request. One reusable
                # Win32-only reader keeps later selections working without
                # starting another UIA call or accumulating blocked threads.
                if self._nativeFallbackReader is None:
                    self._nativeFallbackReader = clipboardUIA.Reader(clientFactory=None)
                job = self._nativeFallbackReader.submit(scope._replace(nativeOnly=True))
            if job is None:
                self._scheduleNativeSelectRetry(pending)
                return
            pending.nativeSelectionRequest = job
            pluginRef, pendingRef = ref(self), ref(pending)

            def ready(_result):
                plugin, current = pluginRef(), pendingRef()
                if plugin is not None and current is not None and not current.cancelled.is_set():
                    callSoon(plugin._nativeSelectResult, current, job, hwnd)

            job.result.add_done_callback(ready)
        except Exception:
            if not wrapped:
                self._scheduleNativeSelectRetry(pending)

    def _scheduleNativeSelectRetry(self, pending):
        if pending.nativeSelectionRetry is not None:
            return  # An event-triggered read must not consume another retry.
        attempt = pending.nativeSelectionRetries
        if attempt >= len(NATIVE_SELECT_RETRY_DELAYS):
            self._cancelExpected(pending, "unverified")
            return
        pending.nativeSelectionRetries += 1
        try:
            pending.nativeSelectionRetry = core.callLater(
                NATIVE_SELECT_RETRY_DELAYS[attempt], self._retryNativeSelectAll, pending,
            )
        except Exception:
            self._cancelExpected(pending, "unverified")

    def _retryNativeSelectAll(self, pending):
        pending.nativeSelectionRetry = None
        if not self._live(pending) or self._terminated:
            return
        if pending.deadline and monotonic() > pending.deadline:
            self._cancelExpected(pending, "unverified")
            return
        if pending.nativeSelectionRequest is not None:
            # An event read started BEFORE the due time. It cannot replace
            # this scheduled sample if its answer is stale or unavailable.
            pending.nativeSelectionRetryDue = True
            return
        self._requestNativeSelectAll(pending, nativeEditorHandle(pending.obj))

    def _nativeSelectResult(self, pending, job, hwnd, *, beforeSpeech=False):
        if pending.nativeSelectionRequest is not job:
            return
        try:
            result = job.result.result()
        except Exception:
            result = None
        if beforeSpeech and result is not True:
            return  # The queued completion owns retries.
        pending.nativeSelectionRequest = None
        if not self._live(pending) or self._terminated:
            return
        focus = api.getFocusObject()
        if (getattr(focus, "sleepMode", False)
            or not _nativeSelectForeground(focus, hwnd, pending.processID)
            or pending.generation != self._inputGeneration
            or (pending.deadline and monotonic() > pending.deadline)
            or observationBlocked() or inputHelpActive()):
            self._cancelExpected(pending, "unverified")
            return
        if result is not True:
            if not pending.nativeSelectionWindow:
                return
            if pending.nativeSelectionRetryDue:
                pending.nativeSelectionRetryDue = False
                self._requestNativeSelectAll(pending, hwnd)
            elif (pending.nativeSelectionRetries == len(NATIVE_SELECT_RETRY_DELAYS)
                  and pending.nativeSelectionRetry is None and self._timer is not None
                  and pending.eventChecks < EDITOR_EVENT_LIMIT and getattr(job, "largeSelectionTarget", False)):
                # A large control can still be applying Ctrl+A. Stop polling;
                # allow one event-driven Win32 proof within the original deadline.
                pending.nativeSelectionEventOnly = True
            else:
                self._scheduleNativeSelectRetry(pending)
            return
        self._finish(SUCCESS["selectAll"], verified=True, expected=pending)

    def _selectionReady(self, future):
        """Wake the usual check for positive background results, not stale polls."""
        pending = self._pending
        if pending is None or not self._live(pending) or future.cancelled():
            return
        job = pending.folderSelectionRequest or pending.sheetsSelectionRequest
        if job is None or job.result is not future or future.exception() is not None:
            return
        result = future.result()
        if pending.folderSelectionRequest is job:
            if not result or result[0] != result[1] or not result[0]:
                return
        elif result is None or not result.confirmed:
            return
        if self._eventTimer is not None:
            self._eventTimer.Stop()
        self._check(pending, fromEvent=True)

    def _selectionRequiresRange(self, pending):
        # Use the same provider as a normal check. The notice is a wake-up,
        # never an override of an empty text selection or an incomplete range.
        obj = pending.obj
        try:
            return (pending.protected or pending.folder is not None
                    or bool(getattr(pending, "nativeSelectionWindow", None))
                    or getattr(obj, "role", None) in (controlTypes.Role.EDITABLETEXT, controlTypes.Role.DOCUMENT)
                    or excelVerification.isCell(obj)
                    or (appName(obj) == "powerpnt" and (
                        getattr(obj, "documentWindow", None) is not None or getattr(obj, "ppObjectModel", None) is not None)))
        except Exception:
            return True

    def _selectionChanged(self, pending, state, initial, fromEvent):
        """Verify the resulting selection, including a repeated Select All."""
        verified = False
        focus = api.getFocusObject()
        if pending.sheetsSelection is not None and self._sheetTextSelection(focus, pending.sheetsSelection[1]):
            # This was a text selection, not a Sheets range selection.
            pending.sheetsSelection = None
            with self._stateLock:
                attempt = self._sheetsAttempt
                if attempt is not None and attempt[0] == pending.generation and attempt[1] is focus:
                    self._sheetsAttempt = None
                if self._sheetsRepeatGeneration == pending.generation:
                    self._sheetsRepeatGeneration = None
        if pending.sheetsSelection is not None:
            verified = self._sheetsRangeChanged(pending)
        elif pending.folder is not None and (
            state.selected is not None or pending.folderSelectionRequest is not None
            or (state.key[0] == "uia" and appName(focus) == "explorer")
        ):
            # Virtual folders may expose only the total. The active Shell
            # view can still verify the selection without a filesystem path.
            verified = self._verifyExplorerSelection(pending, focus, state)
        else:
            # An event can occur even in an empty password field. Use
            # only selection metadata from the frozen protected field.
            state = (_protectedSelectionState(pending.obj, checkAll=True)
                     if pending.protected else selectionState(focus, checkAll=True))
            if state is not None:
                # Verify the RESULT, including repeated Ctrl+A and a
                # view whose initial selection count was unavailable.
                verified = state[1]
            # A wrapped RichEdit can include its final paragraph mark
            # or expose CR rather than CRLF offsets. Let the existing
            # worker compare line bounds without blocking the queue.
            # Reuse the scheduled 30 ms check for a delayed selection.
            if (not verified and pending.selectionWindow and not pending.nativeSelectionWindow
                and (initial or (not fromEvent and pending.attempt == 2))
                and state != (True, False) and self._live(pending)
                and _windowClass(pending.selectionWindow).startswith(("richedit", "windowsforms10.richedit"))):
                self._requestNativeSelectAll(pending, pending.selectionWindow, wrapped=True)
        return verified

    def _verifyExplorerSelection(self, pending, focus, state):
        if pending.generation != self._inputGeneration or self._officeMouseTime() != pending.folderMouseTime:
            return False
        job = pending.folderSelectionRequest
        if job is None and state.selected == state.total:
            return state.total > 0
        if (not state.total or state.key[0] != "uia" or winUser is None
            or appName(focus) != "explorer"):
            return False
        foreground = _user32.GetForegroundWindow()
        hwnd = winUser.getGUIThreadInfo(0).hwndFocus
        if not hwnd or foreground != state.key[1][1] or shellVerification.rootWindow(hwnd) != foreground:
            return False
        if job is not None:
            if not job.result.done():
                return False
            pending.folderSelectionRequest = None
            if job.result.cancelled() or job.scope.window != hwnd:
                return False
            counts = job.result.result()
            return counts == (state.total, state.total)
        # UIA's selection can be limited to realized (on-screen) items.
        # Ask the active Shell view for scalar counts without waiting on COM.
        if self._folderSelectReader is None:
            self._folderSelectReader = clipboardUIA.Reader(clipboardUIA.shellClient)
        scope = clipboardUIA.Scope(hwnd, foreground, folderSelection=True)
        job = pending.folderSelectionRequest = self._folderSelectReader.submit(scope)
        if job is not None:
            job.result.add_done_callback(lambda result: callSoon(self._selectionReady, result))
        return False

    def _browseSelectAllOnMainThread(self, original, source, generation):
        interceptor = original.__self__
        foreground = _user32.GetForegroundWindow()
        mouseTime = self._officeMouseTime()

        def script_deferredBrowseSelectAll(gesture):
            gesture.script = original
            if observationBlocked() or inputHelpActive():
                return
            # Later keys can already be queued. Verify just this script's
            # result, on the same buffer, before the next script executes.
            dispatchedGeneration = self._inputGeneration

            def current():
                return (
                    not self._terminated and dispatchedGeneration == self._inputGeneration
                    and foreground and _user32.GetForegroundWindow() == foreground
                    and not _staleRenderer(source)
                    and mouseTime == self._officeMouseTime() and not observationBlocked() and not inputHelpActive()
                )

            root = None
            browseFocus = api.getFocusObject()
            try:
                if current() and getattr(browseFocus, "treeInterceptor", None) is interceptor:
                    root = interceptor.rootNVDAObject
            except Exception:
                pass
            announced = False
            helper = getattr(interceptor, "_selectionMovementScriptHelper", None)
            if (root is not None and speakSelectionChange is not None
                and (appName(browseFocus) in BROWSER_APPS or _embeddedChromium(browseFocus))
                and getattr(getattr(helper, "__code__", None), "co_qualname", None)
                == "CursorManager._selectionMovementScriptHelper"
                and getattr(getattr(original, "__code__", None), "co_qualname", None) == "CursorManager.script_selectAll"):
                def beforeSelectionSpeech(**_kwargs):
                    nonlocal announced
                    if (announced or not current() or api.getFocusObject() is not browseFocus
                        or interceptor.rootNVDAObject is not root):
                        return
                    # Attribute only the stock CursorManager's own nonempty
                    # selection speech, after its POSITION_ALL setter returned.
                    frame = _getframe(1)
                    while frame is not None and frame.f_code is not speakTextSelected.__code__:
                        frame = frame.f_back
                    report = frame.f_back if frame is not None else None
                    if report is None or report.f_code is not speakSelectionChange.__code__:
                        return
                    move = report.f_back
                    if (move is None or move.f_code is not helper.__code__
                        or move.f_locals.get("toPosition") != textInfos.POSITION_ALL):
                        return
                    command = move.f_back
                    if (command is not None and command.f_code is original.__code__
                        and command.f_locals.get("self") is interceptor):
                        announced = True  # Ignore the nested notification for our own message.
                        announced = self._announce(SUCCESS["selectAll"])

                # A queue listener (including Remote) can forward the native
                # report before a later listener gets to announce Select All.
                # Run before the viewer and queue, leaving the report intact.
                def orderSelection(sequence):
                    if sequence:
                        beforeSelectionSpeech()
                    return sequence

                if filter_speechSequence is not None:
                    point, handler = filter_speechSequence, orderSelection
                else:
                    point = pre_speech if pre_speech is not None else pre_speechQueued
                    handler = beforeSelectionSpeech
                point.register(handler)
                try:
                    gesture.executeScript(original)
                finally:
                    point.unregister(handler)
            else:
                gesture.executeScript(original)
            if announced:
                return
            try:
                if root is not None and current() and interceptor.rootNVDAObject is root:
                    focus = api.getFocusObject()
                    if not getattr(focus, "sleepMode", False):
                        state = webVerification.virtualSelectionState(focus, checkAll=True, expectedInterceptor=interceptor)
                        if (state != (False, True)
                            and appName(focus) in BROWSER_APPS
                            and webVerification.nativeDocumentSelected(focus, expectedRoot=root)):
                            state = False, True
                        if (current() and api.getFocusObject() is focus and interceptor.rootNVDAObject is root
                            and getattr(focus, "treeInterceptor", None) is interceptor):
                            if state == (False, True):
                                self._announce(SUCCESS["selectAll"])
                            else:
                                self._beginSelectAll(source, generation)
            except Exception:
                pass

        return script_deferredBrowseSelectAll
