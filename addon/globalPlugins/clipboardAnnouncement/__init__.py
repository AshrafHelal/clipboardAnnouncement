# SPDX-License-Identifier: GPL-2.0-or-later
"""On-demand, bounded verification of common editing shortcuts."""

from collections import deque
from threading import RLock

import api
import globalPluginHandler
import inputCore
from scriptHandler import script

from . import clipboardUIA
from . import excelVerification
from . import webVerification
from . import outlookVerification
from . import shellVerification
from . import fileOperations
from .comWindows import _windowClass
from .nativeCopyNotifications import NativeCopyNotifications
from .verificationPolicy import providerHints
from .scheduling import REPEAT_OBJECT, BrowserEdits
from .clipboardMonitor import ClipboardWindow, ClipboardFormats, FormatWorker
from .security import observationBlocked
from .translation import _
from .officeNotifications import OfficeNotifications
from .applicationCommands import ApplicationCommands
from .clipboardPublications import ClipboardPublications
from .editChecks import EditChecks
from .editContext import EDIT_ACTIONS, SUCCESS, _user32, clipboardState, inputHelpActive, nativeEditorHandle
from .editEvents import EditEvents
from .editHistory import EditVerification
from .editRouting import EditRouting
from .nativeEdits import NativeEdits
from .protectedControls import ProtectedControls, _DeletionWake, _TouchEditWake
from .rendererEdits import RendererEdits
from .selectionVerification import SelectionVerification
from .speechOrdering import (
    SpeechOrdering, filter_speechSequence, pre_speech, pre_speechCanceled, speakSelectionChange,
)

# Preserve the package-level API used by existing integrations and type hints.
from .applicationCommands import (
    FolderSnapshot, ShellClosure, captureFolder, fileListState, fileSelectionState, folderKey,
)
from .editContext import (
    BROWSER_APPS, CHROMIUM_BROWSERS, CLIPBOARD_UPDATE_ACTIONS, CONTENT_ACTIONS, EDITOR_DELAYS,
    EDITOR_EVENT_INTERVAL, EDITOR_EVENT_LIMIT, FOLDER_DELAYS, FOLDER_EVENT_INTERVAL, FOLDER_EVENT_LIMIT,
    NATIVE_SELECTION_DELAYS, NATIVE_SELECT_RETRY_DELAYS, NATIVE_SELECT_UIA_TIMEOUT, NATIVE_TEXT_TIMEOUT,
    NOTEPAD_COMMANDS, SAMPLE_SIZE, SELECTION_DELAYS, SHEETS_BEFORE_KEY, TYPED_SUCCESS, canRead,
    clipboardHasText, clipboardSourcePIDs, gestureAction,
)
from .editHistory import FieldFingerprint, Replacement
from .nativeEdits import _RichHistory
from .selectionVerification import selectionState
from .textVerification import (
    DocumentSnapshot, ScintillaHistory, Snapshot, capture, documentSnapshot, ia2CheapSnapshot,
    nativeSelection, nativeSnapshot, textChanged, textSample, valueSnapshot,
)


class GlobalPlugin(
    EditVerification,
    SpeechOrdering,
    ApplicationCommands,
    SelectionVerification,
    ProtectedControls,
    NativeEdits,
    RendererEdits,
    ClipboardPublications,
    EditRouting,
    EditChecks,
    EditEvents,
    OfficeNotifications,
    globalPluginHandler.GlobalPlugin,
):
    """One active verification. The application always owns the actual edit."""

    scriptCategory = _("Clipboard Announcement")
    _winapi = _user32
    _successMessages = SUCCESS
    _inputHelpActive = staticmethod(inputHelpActive)
    _clipboardMetadata = staticmethod(clipboardState)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        from utils.security import post_sessionLockStateChanged

        self._stateLock = RLock()
        self._terminated = False
        self._inputSession = self._inputGeneration = 0
        self._claim = self._pending = self._timer = self._eventTimer = None
        self._inputVerification = self._announcedFastCopy = None
        self._nativeCopyReceipts = deque(maxlen=8)
        self._officeBurst = self._officeConfirmation = self._confirmationTimer = None
        self._selectionTimer = self._webSelection = self._comboEditor = None
        self._selectionReport = None
        self._clipboardWindow = self._clipboardFormats = None
        self._richListenerStarted = False
        self._noteWatch = None
        self._pasteRepeats = self._repeatReader = self._copyReader = self._richReader = self._richNext = None
        self._attachmentReader = None
        self._nativeSelectReader = self._nativeFallbackReader = self._folderSelectReader = None
        self._sheetsReader = self._sheetsBaselineReader = None
        self._excelReader = self._excelBaselineReader = None
        self._excelHistoryReader = self._excelHistoryBaselineReader = None
        self._emptyPaste = self._shellClosure = None
        self._resetSheets()
        self._resetProof()
        self._files = fileOperations.Tracker()
        self._deletionWake = _DeletionWake()
        self._touchWake = _TouchEditWake()
        self._browserEdits = BrowserEdits(self)
        self._copyMessages = NativeCopyNotifications(self)
        if not observationBlocked():
            try:
                self._clipboardFormats = FormatWorker(ClipboardFormats(_user32))
            except Exception:
                pass  # A verified publication may still use a generic label.
            try:
                self._clipboardWindow = ClipboardWindow(self._clipboardSignal, _user32)
            except Exception:
                pass  # Bounded verification also works without a listener.
        post_sessionLockStateChanged.register(self._sessionLockStateChanged)
        self._sessionTrackingRegistered = True
        inputCore.decide_executeGesture.register(self._prepareInputHelp)
        if filter_speechSequence is not None and speakSelectionChange is not None:
            filter_speechSequence.register(self._orderSpeech)
            pre_speechCanceled.register(self._discardReport)
        elif pre_speech is not None and speakSelectionChange is not None:
            pre_speech.register(self._beforeSelectionSpeech)

    def _stopInputTimers(self):
        if self._selectionTimer is not None:
            self._selectionTimer.Stop()
            self._selectionTimer = None

    # Session and input

    def getScript(self, gesture):
        if observationBlocked() or inputHelpActive():
            return None
        return super().getScript(gesture)

    def _stopEditWatches(self):
        self._stopNoteWatch()
        self._stopRichHistory()
        self._stopRepeats()

    def _clearInputState(self):
        self._stopEditWatches()
        self._shellClosure = None
        self._stopEmptyPaste()
        self._resetProof()
        self._comboEditor = None
        self._browserEdits.flush()
        self._webSelection = None
        self._inputVerification = None
        self._nativeCopyReceipts.clear()
        self._announcedFastCopy = None
        self._officeBurst = None

    def _closeReaders(self):
        for reader in (self._sheetsReader, self._sheetsBaselineReader, self._excelReader, self._excelBaselineReader,
                        self._excelHistoryReader, self._excelHistoryBaselineReader, self._nativeSelectReader,
                        self._nativeFallbackReader, self._folderSelectReader, self._repeatReader, self._copyReader,
                        self._attachmentReader, self._richReader):
            if reader is not None:
                reader.close()

    def _clearProviderCaches(self):
        providerHints.clear()
        outlookVerification.clear()
        shellVerification.views.clear()

    def terminate(self):
        if self._terminated:
            return
        self._terminated = True
        self._discardReport()
        if filter_speechSequence is not None and speakSelectionChange is not None:
            filter_speechSequence.unregister(self._orderSpeech)
            pre_speechCanceled.unregister(self._discardReport)
        elif pre_speech is not None and speakSelectionChange is not None:
            pre_speech.unregister(self._beforeSelectionSpeech)
        self._clearInputState()
        self._deletionWake.close()
        self._sheetsWarmup = None
        self._copyMessages.close()
        self._files.close()
        if self._clipboardFormats is not None:
            self._clipboardFormats.close()
        self._clipboardFormats = None
        clipboardUIA.closeTextReader()
        self._clearProviderCaches()
        self._clearConfirmation()
        if getattr(self, "_sessionTrackingRegistered", False):
            from utils.security import post_sessionLockStateChanged
            post_sessionLockStateChanged.unregister(self._sessionLockStateChanged)
            self._sessionTrackingRegistered = False
        self._stopInputTimers()
        if self._clipboardWindow is not None:
            self._clipboardWindow.destroy()
            self._clipboardWindow = None
        self._closeReaders()
        inputCore.decide_executeGesture.unregister(self._prepareInputHelp)
        self._cancel()
        super().terminate()

    def _sessionLockStateChanged(self, isNowLocked):
        if not isNowLocked or self._terminated:
            return
        self._discardReport()
        with self._stateLock:
            self._inputGeneration += 1
            self._resetSheets()
        self._inputSession += 1
        self._clearInputState()
        self._cancel("session-locked")
        self._clearConfirmation()
        self._files.clear()
        self._clearProviderCaches()
        self._stopInputTimers()

    # NVDA events and destination identity

    def event_UIA_notification(self, obj, nextHandler, displayString=None, **kwargs):
        if self._copyMessages.webNotification(obj, displayString, aborted=kwargs.get("notificationKind") == 3):
            return
        super().event_UIA_notification(obj, nextHandler, displayString=displayString, **kwargs)

    def event_liveRegionChange(self, obj, nextHandler):
        confirmation = self._officeConfirmation
        pending = self._pending or (confirmation[0] if confirmation is not None else None)
        if pending is not None and hasattr(pending, "webMouseTime"):
            try:
                if webVerification.matchesClipboardSource(self, pending, obj) and self._copyMessages.webNotification(obj, obj.name):
                    return
            except Exception:
                pass
        nextHandler()

    def event_textRemove(self, obj, nextHandler):
        p = self._pending
        if (self._live(p) and p.protected and p.action == "cut" and obj is p.obj
            and getattr(p, "browserEventQueued", False) and self._copyMessages.contentBelongsTo(p)):
            p.removedAtDispatch = True
        self.event_valueChange(obj, nextHandler)

    def event_caret(self, obj, nextHandler):
        try:
            # The reader may have finished ahead of its queued callback. Consume
            # that exact result before NVDA reports the selection; never wait.
            pending = self._pending
            if pending is not None and pending.nativeSelectionRequest is not None:
                job = pending.nativeSelectionRequest
                hwnd = getattr(pending, "nativeSelectionWindow", None)
                if hwnd is None:
                    hwnd = nativeEditorHandle(pending.obj)
                if hwnd and nativeEditorHandle(obj) == hwnd and job.result.done():
                    self._nativeSelectResult(pending, job, hwnd)
            self._observeCaret(obj)
        except Exception:
            # Observation errors must never suppress native event processing.
            pass
        finally:
            nextHandler()

    def event_valueChange(self, obj, nextHandler):
        try:
            watching = self._emptyPaste
            if (watching and watching.obj is obj and obj is api.getFocusObject()
                and watching.sent.is_set() and self._copyMessages.contentBelongsTo(watching)):
                watching.changed.set()
                if watching.verify:
                    watching.verify()
            self._observeContentChange(obj)
        except Exception:
            pass
        self.event_caret(obj, nextHandler)

    def event_reorder(self, obj, nextHandler):
        try:
            self._observeCaret(obj, immediateFolder=True)
        except Exception:
            pass
        finally:
            nextHandler()

    def event_gainFocus(self, obj, nextHandler):
        self._stopNoteWatch()
        self._touchSelection = None
        pending = self._pending
        if hasattr(pending, "protectedField") and obj is not pending.obj:
            self._cancelExpected(pending, "protected-focus-changed")
        rich = self._richNext
        if rich and nativeEditorHandle(obj) != rich.hwnd:
            self._stopRichHistory()
        self._stopEmptyPaste()
        if self._replacement and self._replacement.obj is not obj:
            self._replacement = None
        if self._comboEditor and self._comboFocus(obj) is obj and self._comboEditor[0] is not obj:
            self._comboEditor = None
        run = self._pasteRepeats
        if run is not None and run.target[REPEAT_OBJECT] != id(self._repeatFocus(run, obj, candidate=True)):
            self._stopRepeats()
        history = self._barHistory
        if history and history[0] is not obj:
            self._barHistory = None
        try:
            # The native worksheet reports focus after sending the gesture.
            # Start the usual history request while NVDA prepares its report;
            # a moved selection can only be confirmed by this worker.
            pending = self._pending
            if (pending is not None and pending.excelScope is not None and not pending.excelSent
                and pending.action in EDIT_ACTIONS and not pending.protected
                and isinstance(pending.sample, excelVerification.ExcelSnapshot)
                and self._excelReport(pending, obj) and not self._inputInterrupted(pending)):
                pending.excelSent = True
                self._requestExcelCommand(pending)
            self._warmSheetsSelection(obj)
            if (self._pending is None and not self._terminated and not inputHelpActive()
                and not getattr(obj, "sleepMode", False)
                and getattr(getattr(obj, "appModule", None), "appName", "") == "explorer"):
                root = _user32.GetForegroundWindow()
                if (_windowClass(root) == "cabinetwclass"
                    and _user32.GetAncestor(getattr(obj, "windowHandle", 0), 2) == root):
                    shellVerification.views.warm(root)
        except Exception:
            pass
        # Excel can replace a single-cell focus object with a selection object
        # after pasting. Keep verification only at the original destination.
        if self._pending is not None:
            self.event_caret(obj, nextHandler)
        else:
            nextHandler()

    # Gesture descriptions

    @script(description=_("Copy and verify clipboard update"), gesture="kb:control+c")
    def script_copy(self, gesture):
        self._run("copy", gesture)

    @script(description=_("Cut and verify clipboard update"), gesture="kb:control+x")
    def script_cut(self, gesture):
        self._run("cut", gesture)

    @script(description=_("Paste and verify content change"), gesture="kb:control+v")
    def script_paste(self, gesture):
        self._run("paste", gesture)

    @script(description=_("Undo and verify content change"), gesture="kb:control+z")
    def script_undo(self, gesture):
        self._run("undo", gesture)

    @script(description=_("Redo and verify content change"), gestures=("kb:control+y", "kb:control+shift+z"))
    def script_redo(self, gesture):
        self._run("redo", gesture)

    @script(description=_("Select all and verify selection"), gesture="kb:control+a")
    def script_selectAll(self, gesture):
        self._run("selectAll", gesture)

    event_stateChange = event_nameChange = event_UIA_elementSelected = event_caret
    event_selection = event_selectionAdd = event_selectionRemove = event_selectionWithIn = event_caret
    event_UIA_layoutInvalidated = event_caret
    event_textChange = event_textInsert = event_valueChange
