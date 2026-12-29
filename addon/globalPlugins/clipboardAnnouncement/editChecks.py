# SPDX-License-Identifier: GPL-2.0-or-later
"""Command capture, bounded retries, comparison and single-result commit."""

from time import monotonic

import api
import controlTypes
import core

from . import excelVerification
from . import officeVerification
from . import webVerification
from . import outlookVerification
from .webVerification import _cachedProperty as _cachedNVDAProperty
from .verificationPolicy import OFFICE_APPS, Pending, appName, cancelPendingWork, providerHints
from .scheduling import REPEAT_SEQUENCE, REPEAT_VIEW, BrowserEdits, callSoon
from .security import observationBlocked
from .officeNotifications import WORD_COPY_WINDOW
from .applicationCommands import FolderSnapshot, _fileViewBaseline, captureFolder
from .editContext import (
    BROWSER_APPS, CLIPBOARD_UPDATE_ACTIONS, CONTENT_ACTIONS, EDITOR_DELAYS, EDITOR_EVENT_LIMIT, EDIT_ACTIONS,
    FOLDER_DELAYS, SUCCESS, _browserField, _embeddedChromium, _nativeChromeField, _notepadHistory,
    _protectedSource, _staleRenderer, _textEditHandle, _user32, canRead, clipboardHasText, inputHelpActive,
    nativeEditorHandle,
)
from .editHistory import Replacement, _IA2History, _replacementReady
from .protectedControls import _ProtectedField, _Removal
from .selectionVerification import _protectedSelectionState, _protectedSize
from .textVerification import Snapshot, capture, textChanged


class EditChecks:
    def _live(self, p):
        return p is not None and p is self._pending and not self._terminated and not p.cancelled.is_set()

    def _cancelExpected(self, pending, reason):
        if pending is None or self._pending is not pending:
            return
        if reason == "subsequent-input":
            self._keepUndoRetry(pending)
        elif reason in ("native-copy-failed", "native-copy-script-error"):
            if self._officeBurst and self._officeBurst.reference is pending:
                self._officeBurst = None
                self._clearConfirmation()
        if self._pending is pending:
            self._cancel(reason)

    def _cancel(self, reason="superseded-or-stopped"):
        # Detach before calling anything that might complete a future inline.
        with self._stateLock:
            p, self._pending = self._pending, None
            tickets = self._timer, self._eventTimer
            self._timer = self._eventTimer = None
            if p is not None:
                p.cancelled.set()
                burst = self._officeBurst
                if burst and reason != "verified":
                    if burst.reference is p and not burst.announced:
                        burst.reference = None
                    if p.action == burst.action == "paste" and reason != "superseded-or-stopped":
                        self._officeBurst = None
        for ticket in tickets:
            if ticket is not None:
                ticket.Stop()
        if p is None:
            return
        if p.action in EDIT_ACTIONS:
            self._browserEdits.retire(p, reason)
        if hasattr(p, "nativeReplace"):
            p.nativeReplace.stop()
        if hasattr(p, "caretClock"):
            p.caretClock.close(p.cancelled)
        if hasattr(p, "touchBefore"):
            self._touchWake.close(p.cancelled)
        if getattr(p, "protectedRequest", None):
            p.protectedRequest.cancel()
        cancelPendingWork(p, reason)

    def _run(self, action, gesture, observe=False, originalFocus=None, clipboardSequence=None, mouseTime=None,
             sheetsSelection=None, inputVerification=None, edit=None, tail=None, selectionWindow=None, threadChild=0):
        """Raw and intercepted commands share one capture and verification path."""
        if self._terminated or inputHelpActive() or observationBlocked():
            self._cancel()
            self._clearConfirmation()
            return
        # More than one script can run in the same input generation. A provider
        # can pump a second script even before the first baseline is complete.
        claim = self._claim = object()
        generation = self._inputGeneration
        result = None
        try:
            obj = api.getFocusObject() if originalFocus is None else originalFocus
            result = self._captureCommand(
                claim, generation, action, obj, gesture, observe, edit, tail, mouseTime,
                clipboardSequence, inputVerification, sheetsSelection, selectionWindow, threadChild,
            )
        except Exception:
            pass
        if isinstance(result, _Removal):
            return result
        if not observe and not observationBlocked() and not inputHelpActive():
            if result is not None and self._live(result):
                self._deliver(result, action, gesture, None, None, None, direct=True)
            else:
                self._forward(gesture)
        if not self._live(result):
            return
        if self._timer is None:
            if observe:
                self._timer = callSoon(self._check, result, initial=True)
            else:
                self._timer = core.callLater(result.delays[0], self._check, result)
        return result

    def _captureCommand(self, claim, generation, action, obj, gesture, observe, edit, tail, mouse,
                        sequence, receipt, sheets, window, child):
        """Hand off the prior edit, capture one baseline, then publish it under the original claim."""
        editor = edit.focus if edit else None
        option = None
        if editor is not None and action in EDIT_ACTIONS and obj is not editor and self._comboFocus(obj) is editor:
            option, obj = obj, editor
        if _staleRenderer(obj):
            return
        private = action in CLIPBOARD_UPDATE_ACTIONS and _protectedSource(obj)
        prior = previous = None
        unproved, uncertain = (), False
        if action in CONTENT_ACTIONS:
            if not self._handoffEdit(action, obj, mouse, generation, observe, continuing=editor is obj):
                return
            prior = self._pending
            if action == "paste":
                previous, unproved, uncertain = self._pastePrevious(obj)
        if claim is not self._claim or generation != self._inputGeneration:
            return
        held, selected, emptyCut = self._takeProof(action, obj, editor, generation, private)
        fresh = self._pending is None and not self._barHistory
        if claim is not self._claim:
            return
        self._cancel()
        self._clearConfirmation()
        held, late = self._beginProof(
            held, action, obj, None if option is not None else editor, generation, mouse, prior or tail, tail,
        )
        start = monotonic()
        if not private and action != "copy" and option is None and not nativeEditorHandle(obj):
            obj = webVerification.editableTarget(obj)
        app = appName(obj)
        protected = private or (option is None and _protectedSource(obj))
        if self._replacement and (protected or api.getFocusObject() is not obj):
            self._replacement = None
        local = app not in OFFICE_APPS and app != "explorer"
        if action == "paste" and (local or protected) and not clipboardHasText():
            seq = _user32.GetClipboardSequenceNumber()
            if self._clipboardKind(seq) == "empty":
                if (local and observe and option is None and not unproved and not uncertain
                    and api.getFocusObject() is obj and claim is self._claim):
                    return self._captureRemoval(obj, app, editor, edit, seq, protected, claim)
                return
            if protected:
                return

        p, view = self._commandTarget(action, obj, app, generation, protected, option, sequence, receipt)
        if p is None:
            return
        if action == "selectAll":
            if not self._prepareSelection(p, selected, mouse, sheets, window, child):
                return
        else:
            p.delays = FOLDER_DELAYS if p.folder is not None and action in EDIT_ACTIONS else EDITOR_DELAYS
        if p.folder is not None:
            p.folderMouseTime = self._officeMouseTime() if mouse is None else mouse
        excel = self._startExcelCommand(obj, action) if app == "excel" and action in CONTENT_ACTIONS and not protected else None
        held, append, source = self._resolveEditSources(p, held, editor, option, app, mouse, start)
        if not self._captureBaseline(p, app, mouse, append, source, option, view):
            return
        if claim is not self._claim or generation != self._inputGeneration:
            return

        isolated = not prior and not uncertain and not unproved
        sample = p.sample
        if action == "paste":
            if editor is None:
                self._bindPasteOrigin(p, app, mouse, emptyCut, isolated and local and not protected)
            if sample is None and not protected and nativeEditorHandle(obj):
                return
        self._bindProof(p, held, source, generation, editor, mouse)
        if excel is not None:
            sample = self._bindExcelBaseline(p, excel)
        if protected:
            self._prepareMaskedEdit(p, app, local, editor, selected, mouse, isolated)
        elif editor is not None and action in EDIT_ACTIONS:
            if not self._prepareRendererEdit(p, app, editor, option, gesture, mouse, fresh, append):
                return
        if not self._bindCommandScope(p, app, local, view, mouse, start):
            return

        reflected = previous is not None and self._pasteSharedResult(previous, p)
        priorResult = None
        if not reflected and edit and editor is obj and action in EDIT_ACTIONS and prior:
            priorResult = self._bindOverlap(p, prior, mouse, start)
        independent = not uncertain and (not unproved or (len(unproved) == 1 and unproved[0] is previous and reflected))
        if not self._activateCommand(p, claim, mouse, independent):
            return
        if (priorResult and self._live(p) and api.getFocusObject() is obj and not _staleRenderer(obj)
            and generation == self._inputGeneration and mouse == self._officeMouseTime()
            and p.lateSequence == _user32.GetClipboardSequenceNumber()):
            self._announce(SUCCESS[priorResult])
        if (late and source and getattr(p, "replacement", None) and sample.expectedBounds
            and tail.sample.expectedBounds == ((source[0],) * 2 if action == "undo" else (0, source[0]))
            and obj is api.getFocusObject() and p.officeMouseTime == self._officeMouseTime()
            and held.confirms(p) and self._live(p) and generation == self._inputGeneration):
            self._announce(SUCCESS[tail.action])
        return p

    def _captureRemoval(self, obj, app, editor, edit, sequence, protected, claim):
        if editor is obj and _embeddedChromium(obj, app):
            return self._watchEmptyPaste(edit, sequence, protected)
        removal = self._localRemoval(obj, sequence, protected)
        if removal and self._emptyPaste is None and claim is self._claim:
            self._emptyPaste = removal
            return removal

    def _commandTarget(self, action, obj, app, generation, protected, option, sequence, receipt):
        """A protected publication must never pass through the file-view reader."""
        publication = action in CLIPBOARD_UPDATE_ACTIONS
        field = None
        if publication and protected:
            field = _ProtectedField.capture(obj)
            if not field or option is not None:
                return None, False
            view, folder, shell = False, None, None
            if action == "cut":
                bounds = field.cutBounds(obj, True)
        else:
            view, folder, shell = _fileViewBaseline(obj, app, action)
        if publication and sequence is None:
            sequence = _user32.GetClipboardSequenceNumber()
        p = Pending(action, obj, sequence if publication else 0, None, getattr(obj, "processID", 0),
                    folder=folder, shell=shell, generation=generation, protected=protected, inputVerification=receipt)
        if field:
            if not sequence or not field.current() or api.getFocusObject() is not obj:
                return None, False
            p.protectedField = field
            if action == "cut":
                p.cutBounds = bounds
        return p, view

    def _bindPasteOrigin(self, p, app, mouse, emptyCut, allowRefill):
        """Identify the original IA2 field before an unwrapped Paste."""
        obj, sample = p.obj, p.sample
        doc = getattr(sample, "document", None)
        if (emptyCut and sample is None and allowRefill and obj is api.getFocusObject()
            and not nativeEditorHandle(obj) and not hasattr(p, "eventSource")):
            target, step, pointer, expires, origin, sequence = emptyCut
            if (target == id(obj) and step in (p.generation - 1, p.generation) and pointer == mouse
                and monotonic() < expires and sequence == _user32.GetClipboardSequenceNumber()
                and clipboardHasText() and webVerification._sourceKey(obj) == origin):
                p.eventSource = origin[3], origin[1], sequence
                p.refillAfterCut = True
        if (isinstance(sample, Snapshot) and sample.mode == "paste"
            and doc and doc.backend == "ia2" and isinstance(sample.pasteSelection, tuple)
            and len(sample.pasteSelection) == 3 and sample.pasteSelection[1] < sample.pasteSelection[2]
            and not _embeddedChromium(obj, app)):
            target = p.processID, getattr(obj, "windowHandle", 0), _cachedNVDAProperty(obj, "IA2UniqueID")
            p.ia2Origin = target, _user32.GetClipboardSequenceNumber()

    def _prepareMaskedEdit(self, p, app, local, editor, selected, mouse, isolated):
        obj, action = p.obj, p.action
        p.webMouseTime = self._officeMouseTime()
        if action not in EDIT_ACTIONS:
            return
        if _embeddedChromium(obj, app):
            self._bindMaskedRange(p, selected, obj, mouse, editor is obj and isolated)
        elif (local and editor is None and isolated
              and (action == "paste" or selected and selected.action != "selectAll") and not nativeEditorHandle(obj)
              and _browserField(obj) and getattr(obj, "IA2UniqueID", None)):
            # An IA2 editor can report just the restored selection when
            # a same-length protected edit leaves the mask unchanged.
            self._bindMaskedRange(p, selected, obj, mouse, True, endpointsOnly=True)

    def _prepareRendererEdit(self, p, app, editor, option, gesture, mouse, fresh, append):
        """Return False when a repeat observer takes over the command."""
        obj, action, sample = p.obj, p.action, p.sample
        if editor is obj and isinstance(sample, Snapshot):
            doc = sample.document
            if (fresh and action in ("undo", "redo") and doc and doc.backend == "uia-direct"
                and doc.complete and doc.length > 4096 and _nativeChromeField(obj, addressOnly=True)
                and mouse == self._officeMouseTime() and p.generation == self._inputGeneration
                and not observationBlocked() and not inputHelpActive()):
                try:
                    p.repeatTarget = self._repeatTarget(obj)
                    if self._allowRepeats(p, doc.digest):
                        return False
                except Exception:
                    self._stopRepeats()
            if (action == "paste" and getattr(gesture, "vkCode", None) == 86
                and "kb:control+v" in gesture.identifiers and clipboardHasText()
                and (sample.expectedBounds or getattr(doc, "backend", None) in ("native", "uia-direct")
                     or (doc and doc.backend == "ia2" and sample.local is not None
                         and (doc.digest is None or isinstance(sample.local, webVerification.LocalSample))
                         and _embeddedChromium(obj, app)))):
                self._bindPasteTarget(p, append, option)
        self._bindRenderer(p, sample, obj, app, action, option, editor, mouse)
        return True

    def _bindCommandScope(self, p, app, local, view, mouse, start):
        """Bind publication and file evidence before starting the verification clock."""
        obj, action = p.obj, p.action
        if action in CLIPBOARD_UPDATE_ACTIONS and not p.protected and local and not _textEditHandle(obj) and (
            app in BROWSER_APPS or getattr(obj, "treeInterceptor", None) is not None
        ):
            webVerification.trackClipboard(p, self._officeMouseTime() if mouse is None else mouse)
        if (local and not p.protected and p.folder is None and p.sample is None and action in ("cut", "paste")
            and not hasattr(p, "eventSource") and not (action == "cut" and hasattr(p, "webCutSent"))):
            return False
        if p.shell is not None:
            self._bindShellProof(p, p.shell, action, p.generation)
        if app == "winword" and action == "copy" and p.sequence:
            hwnd, front = getattr(obj, "windowHandle", 0), _user32.GetForegroundWindow()
            if hwnd and front and _user32.GetAncestor(hwnd, 2) == front:
                p.wordCopyWindow, p.wordCopyDeadline = front, start + WORD_COPY_WINDOW
        p.notificationOnly = action in EDIT_ACTIONS and view and p.fileProof is None
        p.budget.total = monotonic() - start
        if action == "paste" and app == "excel" and (p.excelScope is not None or isinstance(p.sample, excelVerification.ExcelSnapshot)):
            p.excelPaste = True
            p.deadline = monotonic() + 20.0  # Large cross-sheet pastes can keep Excel busy for 10-15 seconds.
        else:
            p.deadline = monotonic() + (60.0 if p.folder is not None and action in EDIT_ACTIONS else BrowserEdits.OWNERSHIP)
        return True

    def _bindOverlap(self, p, prior, mouse, start):
        """Return the prior action only when this pre-key baseline already proves its result."""
        if (prior.obj is p.obj and prior.generation == p.generation and getattr(prior, "officeMouseTime", None) == mouse
            and prior.protected == p.protected and (prior.historySent or getattr(prior, "pasteSent", False))
            and hasattr(prior, "browserSentAt") and not prior.lastError
            and (hasattr(p, "protectedSize") or getattr(p, "browserPage", False))
            and start - prior.browserSentAt <= BrowserEdits.HANDOFF + BrowserEdits.GAP):
            # Remember only the last two dispatched actions, never their
            # documents, callbacks or cancelled command objects.
            p.overlap = (*getattr(prior, "overlap", ())[-1:], prior.action)
            p.lateSequence = _user32.GetClipboardSequenceNumber()
            priorSize = getattr(prior, "lateSize", getattr(prior, "protectedSize", None))
            if (p.protected and p.protectedSize is not None and priorSize is not None
                and priorSize != p.protectedSize and (prior.action != "paste" or p.protectedSize)
                and p.lateSequence and p.lateSequence == getattr(prior, "dispatchSequence", None)
                and p.processID == prior.processID):
                # The new baseline was captured before this key. A provider
                # can coalesce the earlier event, but this size change cannot
                # belong to the new key. Consume it exactly once.
                priorResult, p.overlap = p.overlap[0], p.overlap[1:]
                p.checkMergedSize = True
                return priorResult

    def _prepareSelection(self, p, selected, mouse, sheets, window, child):
        p.sheetsSelection = sheets
        if (p.protected and selected and selected.history[0] and selected.target == id(p.obj)
            and selected.generation == p.generation - 1 and selected.mouse == mouse
            and selected.sequence == _user32.GetClipboardSequenceNumber()
            and selected.identity == getattr(p.obj, "IA2UniqueID", None) and monotonic() <= selected.deadline):
            p.maskedHistory = selected.history
        return self._bindSelectionWindow(p, window, child)

    def _resolveEditSources(self, p, held, editor, option, app, mouse, start):
        # Copy without publication, focus navigation and the short command
        # timeout can all retire the chain without changing the edit history.
        # Reopen only the inverse comparison, never the previous result.
        obj, action = p.obj, p.action
        saved = self._fieldFingerprint
        if ((not held or held.action in ("filled", "retry", "restored") and held.fingerprint is saved)
            and saved and saved.lastReplacement and saved.value
            and not p.protected and option is None
            and editor is obj is api.getFocusObject() and _embeddedChromium(obj, app)
            and (action == "undo" and saved.lastReplacement in ("paste", "redo")
                 or action in ("paste", "redo") and saved.lastReplacement == "undo")
            and saved.target == (p.processID, obj.windowHandle, getattr(obj, "IA2UniqueID", None), mouse)
            and saved.target[2] and monotonic() <= saved.expires
            and saved.sequence == _user32.GetClipboardSequenceNumber()):
            held = Replacement(obj, p.generation, mouse, min(saved.expires, start + BrowserEdits.OWNERSHIP),
                               saved.lastReplacement, saved.sequence, owner=saved.owner, fingerprint=saved)
        return self._replacementSources(held, action, obj, editor, option, p.protected, mouse)

    def _captureBaseline(self, p, app, mouse, append, source, option, view):
        """Select one reader. A combo option requires its own baseline; other paths can use events."""
        if option is not None:
            p.sample = self._comboBaseline(p.obj, option, p.action)
            return p.sample is not None
        if p.folder is not None and p.action != "selectAll":
            p.sample = p.folder
        elif p.action in CONTENT_ACTIONS and not view and not p.protected:
            self._captureEditorSample(p, app, mouse, append, source)
        return True

    def _captureEditorSample(self, p, app, mouse, append, source):
        obj, action = p.obj, p.action
        try:
            if isinstance(self._barHistory, _IA2History):
                p.sample = self._barHistory.baseline(p, mouse)
            if p.sample is None:
                if append:
                    p.sample = capture(obj, forPaste=True, action=action, append=append)
                else:
                    p.sample = capture(obj, forPaste=action == "paste", action=action, replacement=source or None)
        except TimeoutError:
            if not _embeddedChromium(obj, app):
                raise
        # A busy worker can leave only an embedded-object marker, or
        # no baseline at all. Never wait for another read before sending.
        doc = getattr(p.sample, "document", None)
        if ((p.sample is None or isinstance(p.sample, Snapshot) and doc and doc.backend == "ia2"
             and doc.length == 1 and not doc.complete and p.sample.local is None)
            and _embeddedChromium(obj, app) and _browserField(obj) and obj is api.getFocusObject()
            and (action != "paste" or clipboardHasText())):
            identity = _cachedNVDAProperty(obj, "IA2UniqueID")
            if identity:
                p.eventSource = identity, obj.windowHandle, _user32.GetClipboardSequenceNumber()

    def _activateCommand(self, p, claim, mouse, independent):
        """Publish the baseline only if no newer command took its place during capture."""
        with self._stateLock:
            if (self._terminated or self._claim is not claim or self._pending is not None
                or p.generation != self._inputGeneration or inputHelpActive() or observationBlocked()):
                return False
            self._pending = p
            burst = self._officeBurst
            if burst and burst.generation == p.generation and burst.action == p.action:
                burst.reference, burst.obj, burst.validated, burst.announced = p, p.obj, True, False
                p.officeMouseTime = burst.mouseTime
            elif p.folder is None:
                p.officeMouseTime = self._officeMouseTime() if mouse is None else mouse
            self._trackPaste(p, independent)
        return True

    def _armCheckExpiry(self, pending, *, wordCopy=False):
        """Replace polling with one deadline. Native selection still accepts event wakes."""
        if self._timer is not None:
            self._timer.Stop()
        if wordCopy and self._eventTimer is not None:
            self._eventTimer.Stop()
            self._eventTimer = None
        deadline = pending.wordCopyDeadline if wordCopy else pending.deadline
        remaining = max(1, int((deadline - monotonic()) * 1000) + 1)
        self._timer = core.callLater(remaining, self._cancelExpected, pending, "unverified")

    def _check(self, pending, fromEvent=False, initial=False):
        """A wake may request a comparison, never supply its result."""
        p = pending
        if not self._live(p) or p.wordCopyWaiting or hasattr(p, "lateAt"):
            return
        stop = (inputHelpActive() or observationBlocked() or getattr(api.getFocusObject(), "sleepMode", False)
                or self._inputInterrupted(p, checking=True))
        if stop or _staleRenderer(p.obj):
            self._cancelExpected(p, "destination-changed-or-unmatched")
            return
        if not self._live(p):
            return
        if fromEvent:
            if self._eventTimer is not None:
                self._eventTimer.Stop()
            self._eventTimer = None
        else:
            self._timer = None
        now = monotonic()
        if p.deadline and now > p.deadline:
            if not self._waitForWordCopy(p):
                self._cancelExpected(p, "unverified")
            return
        retry = p.budget.nextReadAt
        if p.action == "paste" and hasattr(p, "pasteSent"):
            focus = api.getFocusObject()
            window = getattr(focus, "windowHandle", 0)
            if (getattr(focus, "processID", 0) != p.processID or p.pasteWindow and window and window != p.pasteWindow):
                self._cancelExpected(p, "destination-window-changed")
                return
            if not p.pasteSent:
                return
            run = getattr(p, "pageRun", None)
            if (run and run is self._pasteRepeats and run.combo and run.ready and run.leadingChange
                and self._repeatFocus(run, focus) is p.obj and self._repeatTarget(p.obj) == run.target):
                self._finish(SUCCESS["paste"], verified=True, expected=p)
                return
            if not p.pasteIndependent and appName(p.obj) in OFFICE_APPS:
                retry = p.deadline
        if not self._live(p):
            return
        if p.excelScope is not None:
            self._requestExcelCommand(p)
        if retry > now:
            if not fromEvent and self._live(p):
                self._timer = core.callLater(int((retry - now) * 1000) + 1, self._check, p, initial=initial)
            return
        folder = p.folder is not None
        if fromEvent:
            if folder:
                if not self._folderEventsAvailable(p):
                    return
                p.folderWindowChecks += 1
            elif p.eventChecks >= EDITOR_EVENT_LIMIT:
                return
            else:
                p.eventChecks += 1
        p.lastCheck = monotonic()
        if folder:
            p.lastFolderCheck = p.lastCheck
        try:
            # None transfers scheduling to a worker. False keeps the regular
            # retry budget, including a transient loss of Windows focus.
            verified = False if stop is None else self._compare(p, fromEvent, initial)
        except Exception as error:
            p.lastError = type(error).__name__
            verified = False
        if verified is None or not self._live(p):
            return
        if inputHelpActive() or observationBlocked():
            self._cancelExpected(p, "protected-during-check")
            return
        p.budget.record(monotonic() - p.lastCheck, folder=folder)
        if verified:
            self._finish(SUCCESS[p.action], verified=True, expected=p)
            if not self._live(p) or p.action not in CLIPBOARD_UPDATE_ACTIONS or p.clipboardUpdated:
                return
        elif (not hasattr(p, "pageRun") and getattr(p, "repeatTarget", None)
              and p.repeatTarget[REPEAT_VIEW] and getattr(p, "pasteIndependent", False)):
            self._armPageRepeat(p)
        if not self._live(p):
            return
        if p.budget.exhausted(folder=folder) and not getattr(p, "excelPaste", False):
            if not self._waitForWordCopy(p):
                self._cancelExpected(p, "read-budget")
            return
        if not fromEvent:
            self._scheduleRetry(p, initial)

    def _scheduleRetry(self, p, initial):
        """Only the regular timer advances the attempt count, never an event wake."""
        if (p.historySent and not p.lastError and (hasattr(p, "richHistory") or hasattr(p, "missedRichJob"))
            and self._richNext is None and not getattr(p, "richRetried", False)
            and p.generation == self._inputGeneration and api.getFocusObject() is p.obj):
            self._retryRichHistory(p)
        if not self._live(p):
            return
        p.attempt += int(not initial)
        if p.attempt >= len(p.delays):
            if getattr(p, "excelPaste", False):
                if p.excelScope is None:
                    self._armCheckExpiry(p)  # Only a verified Office completion can still confirm it.
                elif self._excelCommandCurrent(p):
                    self._timer = core.callLater(250, self._check, p)
                else:
                    self._cancelExpected(p, "destination-changed-or-unmatched")
            elif not self._waitForWordCopy(p):
                self._cancelExpected(p, "unverified")
            return
        delay = p.delays[p.attempt]
        now = monotonic()
        if (getattr(p, "selectedAtTurn", False) and now - p.browserSentAt < 3 * BrowserEdits.HANDOFF
            and delay > 1000 * BrowserEdits.HANDOFF):
            # Shorten the first long gap without consuming a later check.
            delay = min(delay, max(round(BrowserEdits.GAP * 1000),
                                   round((p.browserSentAt + 5 * BrowserEdits.GAP - now) * 1000)))
        delay = max(delay, int((p.budget.nextReadAt - now) * 1000) + 1)
        self._timer = core.callLater(delay, self._check, p)

    def _compare(self, p, event, initial):
        action, sample = p.action, p.sample
        focus = api.getFocusObject()
        option = state = None
        if p.fileProof is not None:
            return self._compareFile(p, event)
        if getattr(p, "excelPaste", False) and (p.attempt >= len(p.delays) or p.budget.exhausted()):
            # Only the background history check and Office completions remain.
            # Never extend synchronous reads or credit unrelated recalculations.
            return False
        if p.folder is not None and not p.notificationOnly:
            if getattr(focus, "processID", 0) != p.processID:
                self._cancelExpected(p, "destination-process-changed")
                return
            if action in CLIPBOARD_UPDATE_ACTIONS and focus == p.obj:
                state = p.folder
            else:
                selected = action == "selectAll" and p.folderSelectionRequest is None
                state = captureFolder(focus, selectionFallback=selected, includeSelection=selected,
                                      includeShell=p.folder.key[0] == "shell")
            if state is None:
                return False
            if state.key != p.folder.key:
                self._cancelExpected(p, "destination-changed-or-unmatched")
                return
        elif not p.notificationOnly:
            if focus is not p.obj and getattr(p, "browserPage", False) and self._comboFocus(focus) is p.obj:
                option = focus
            match = option is not None or self._sameFocus(p)
            if match is None:
                return False
            if not match:
                waiting = (isinstance(sample, excelVerification.ExcelSnapshot) and api.getFocusObject() is p.obj
                           and (action == "paste" or action == "cut" and not sample.targets))
                if p.excelScope and (p.excelScope.excelHistoryAction is not None or waiting) and self._excelCommandCurrent(p):
                    return False
                self._cancelExpected(p, "destination-changed-or-unmatched")
                return
        if not self._live(p):
            return
        if hasattr(p, "eventSource") and getattr(p, "browserEventQueued", False):
            identity, window, sequence = p.eventSource
            states = _cachedNVDAProperty(focus, "states") or ()
            if (focus is not p.obj or p.generation != self._inputGeneration or p.processID != focus.processID
                or window != focus.windowHandle or identity != _cachedNVDAProperty(focus, "IA2UniqueID")
                or controlTypes.State.READONLY in states or controlTypes.State.PROTECTED in states):
                return False
            if action == "cut":
                return self._ownedPublication(p)
            if action == "paste":
                if getattr(p, "refillAfterCut", False):
                    # Never credit the old Cut, an echo or a caret event.
                    # Require this dispatch's content event AND fresh growth.
                    if (not getattr(p, "pasteSent", False) or not p.pasteIndependent or p.lastError
                        or p.officeMouseTime != self._officeMouseTime() or not canRead(focus)
                        or not (_protectedSize(focus) or 0) or api.getFocusObject() is not focus):
                        return False
                return bool(sequence and sequence == _user32.GetClipboardSequenceNumber() and clipboardHasText())
            return p.historySent
        if action in CLIPBOARD_UPDATE_ACTIONS:
            if p.protected:
                return self._protectedPublication(p)
            return bool(self._publicationVerified(p))
        if action == "paste" and hasattr(p, "touchBefore"):
            return bool(self._touchWake.result(p))
        if action == "selectAll":
            return self._compareSelection(p, state, initial, event)
        if isinstance(sample, FolderSnapshot):
            return False
        return self._compareEditor(p, action, sample, focus, option, event)

    def _compareFile(self, p, event):
        focus = self._fileFocus(p)
        if focus is None:
            if not event and self._live(p):
                self._timer = core.callLater(180, self._check, p)
            return
        if getattr(focus, "processID", 0) != p.processID:
            self._cancelExpected(p, "destination-process-changed")
            return
        proof = self._files.job(p.fileProof, p.shell)
        if proof is not None and self._live(p):
            self._files.check(proof, p.cancelled, lambda r: callSoon(self._fileResult, p, r, proof))
        return False

    def _compareSelection(self, p, state, initial, event):
        if (p.protected and not p.nativeSelectionWindow and not p.selectionWindow
            and p.folder is None and p.sheetsSelection is None and not _embeddedChromium(p.obj)):
            if getattr(p, "protectedRequest", None) or hasattr(p, "touchBefore"):
                return self._focusedSelection(p)
            state = _protectedSelectionState(p.obj, checkAll=True, pending=p)
            if state is not None:
                return bool(state[1])
            return self._focusedSelection(p)
        if not p.protected and p.folder is None and p.sheetsSelection is None:
            hwnd = nativeEditorHandle(p.obj)
            if hwnd:
                if p.nativeSelectionRequest is None and (not p.nativeSelectionRetries or event):
                    self._requestNativeSelectAll(p, hwnd)
                return
        return bool(self._selectionChanged(p, state, initial, event))

    def _compareEditor(self, p, action, sample, focus, option, event):
        if (p.protected and getattr(p, "protectedSent", False) and getattr(p, "protectedSize", None) is not None
            and getattr(p, "dispatchSequence", 0) and hasattr(p, "browserSentAt")
            and not getattr(p, "browserEventQueued", False)
            and not getattr(p, "overlap", ()) and not event and not p.lastError
            and BrowserEdits.GAP <= monotonic() - p.browserSentAt <= BrowserEdits.HANDOFF
            and (p.checkMergedSize if hasattr(p, "checkMergedSize") else self._browserEdits.followsContent(p))):
            # A renderer may merge the next edit into the previous callback.
            # Use one existing retry and require a new, independent length.
            p.checkMergedSize = False
            if self._newProtectedSize(p, focus, p.protectedSize):
                return True
        if getattr(p, "maskedSequence", 0):
            return self._maskedReplacement(p, focus)
        if action == "undo" and option is None and not event and self._pollEmptyUndo(p):
            return False
        if option is not None:
            return bool(self._comboChanged(p, option))
        native = getattr(p, "nativeReplace", None)
        if native and not native.sent:
            return False
        if sample is not None:
            target = p.obj
            if isinstance(sample, (Snapshot, outlookVerification.OutlookSnapshot)):
                target = api.getFocusObject()
                if not nativeEditorHandle(p.obj):
                    target = webVerification.editableTarget(target)
            # Preserve ordinary evidence for the next identical replacement
            # even if the renderer's content callback reached us first.
            leaf = getattr(p, "flatLeaf", None)
            changed = textChanged(target, sample, allowDigest=p.budget.checks >= 1 or event and p.historySent,
                                  flatLeaf=leaf if leaf and not _replacementReady(p) else None)
            if not changed and self._sameTextEdit(p, sample, target, focus):
                return True
            if (not changed and action == "paste" and getattr(sample, "expectedBounds", None)
                and target is p.obj and not getattr(p, "selectedAtTurn", False)):
                self._observeSelectedSource(p, sample)
            if not changed and p.historySent and hasattr(p, "richHistory"):
                rich, old = p.richHistory, sample.nativeHistory
                result = rich.job.result
                if (old[1] and old[0] == nativeEditorHandle(target) == rich.hwnd and result.done()
                    and not result.cancelled() and result.result() is True and canRead(target)):
                    history = _notepadHistory(target, action)
                    changed = bool(history and history[2] and target is api.getFocusObject())
            if not changed and self._matchesProof(p, target):
                changed = p.matchedReplacement = True
            if changed:
                if isinstance(sample, outlookVerification.OutlookSnapshot):
                    return outlookVerification.sameTarget(api.getFocusObject(), sample) is True
                if isinstance(sample, officeVerification.OfficeSnapshot):
                    return officeVerification.sameTarget(api.getFocusObject(), sample) is True
                return True
        return bool(native and (p.protected or native.modified or native.hadRedo) and self._live(p) and native.confirms())

    def _sameTextEdit(self, p, sample, target, focus):
        """Check an inverse range, an unsampled gap or a line break with an unchanged digest."""
        history = getattr(p, "ia2History", None)
        signal = getattr(p, "browserEventQueued", False)
        copied = getattr(p, "largeCopy", None)
        if not signal and copied and getattr(p, "replacementCaret", False) and not p.protected:
            # Chromium can expose only a caret event for an identical edit.
            # The corresponding range and digest must still match below.
            start = p.inverseStart if hasattr(p, "inverseStart") else p.browserSentAt
            signal = (0 <= p.replacementCaretAt - start <= BrowserEdits.QUEUE_LIMIT
                      and monotonic() - start <= BrowserEdits.QUEUE_LIMIT
                      and p.officeMouseTime == self._officeMouseTime()
                      and (history or copied is self._fieldFingerprint)
                      and copied.matches(p, copied.sequence))
        if (history and history is self._barHistory and p.historySent and not p.lastError
            and sample.bounds == sample.expectedBounds and target is p.obj and p.generation == self._inputGeneration
            and history.current(target, self._officeMouseTime())):
            if (history.renderer or history.largeCopy) and (
                not signal or focus is not target or getattr(p, "overlap", ())
                or history.renderer and self._browserEdits.isEcho(p)
            ):
                return False
            p.ia2Restored = True
            return True
        if (not signal or p.lastError or getattr(p, "overlap", ())
            or target is not focus or focus is not p.obj):
            return False
        # A long replacement may change only an unsampled gap. Never
        # infer this from a fold alone or a callback from another turn.
        if p.action == "paste" and isinstance(sample, Snapshot):
            end = sample.largeSelectionEnd()
            if (end and sample.bounds == (end, end) and sample.local and sample.local[1] is not None
                and getattr(p, "pasteSent", False) and p.pasteIndependent and p.generation == self._inputGeneration
                and getattr(p, "repeatTarget", None) and p.repeatTarget[REPEAT_SEQUENCE]
                and self._repeatTarget(focus) == p.repeatTarget and clipboardHasText()
                and not self._browserEdits.isEcho(p)):
                sample.evidence = "ia2"
                p.largeReplacement = sample.unconfirmedSelection == ("ia2", 0, sample.document.length)
                return True
        # Chromium can replace the sole <br> with a pasted line break.
        if not getattr(p, "emptyParagraph", None) or monotonic() - p.browserSentAt > BrowserEdits.QUEUE_LIMIT:
            return False
        identity, origin = p.emptyParagraph
        states = _cachedNVDAProperty(focus, "states") or ()
        if self._browserEdits.isEcho(p):
            p.emptyParagraph = None
            return False
        return (p.processID == focus.processID and identity == _cachedNVDAProperty(focus, "IA2UniqueID")
                and controlTypes.State.READONLY not in states and controlTypes.State.PROTECTED not in states
                and self._repeatTarget(focus) == origin and (p.historySent or (
                    p.action == "paste" and getattr(p, "pasteSent", False) and p.pasteIndependent and clipboardHasText())))

    def _finish(self, message, verified=False, expected=None):
        """Commit once. No work belonging to this command remains live during speech."""
        pending = self._pending
        if not self._live(pending) or (expected is not None and pending is not expected):
            return False
        p = pending
        if (not verified or self._inputInterrupted(p) or inputHelpActive() or observationBlocked()
            or (p.wordCopyWaiting and not self._wordCopyCurrent(p))):
            self._cancelExpected(p, "unverified")
            return False
        if not self._live(p):
            return False
        if p.action in CLIPBOARD_UPDATE_ACTIONS:
            message = self._publicationMessage(p, message)
            if not message:
                return False
        if hasattr(p, "webMouseTime") and not self._sameFocus(p):
            self._cancelExpected(p, "web-target-changed-during-verification")
            return False
        if hasattr(p, "protectedField") and (
            api.getFocusObject() is not p.obj or not p.protectedField.current()
            or p.lastClipboardSequence and p.lastClipboardSequence != _user32.GetClipboardSequenceNumber()
        ):
            self._cancelExpected(p, "protected-field-changed")
            return False
        if (getattr(p, "webCutSent", False) and p.lastClipboardSequence
            and p.lastClipboardSequence != _user32.GetClipboardSequenceNumber()):
            self._cancelExpected(p, "web-cut-clipboard-changed-during-verification")
            return False
        sample = p.sample.text if isinstance(p.sample, outlookVerification.OutlookSnapshot) else p.sample
        tagged = p.action in EDIT_ACTIONS and not p.protected and hasattr(p, "browserSentAt")
        identical = (tagged and isinstance(sample, Snapshot) and sample.identical and sample.document.complete
                     and getattr(p, "pasteIndependent", True) and _nativeChromeField(p.obj))
        if not self._live(p) or observationBlocked() or inputHelpActive():
            return False
        if (getattr(p, "overlap", ()) and not hasattr(p, "lateAt") and getattr(p, "browserEventQueued", False)
            and not getattr(p, "inlineContent", False)
            and api.getFocusObject() is p.obj):
            if tagged and isinstance(sample, Snapshot) and sample.document and sample.document.backend == "ia2":
                if sample.resultLocal:
                    p.lateSize = sample.document.length
                elif getattr(sample, "resultLength", None) is not None:
                    p.lateSize = sample.resultLength
            if (hasattr(p, "lateSize")
                or not BrowserEdits.TURN_START <= monotonic() - p.browserSentAt <= BrowserEdits.HANDOFF):
                self._nextResult(p)
                return False
        if (isinstance(sample, Snapshot) and sample.evidence != "scintilla-history" and sample.deletionLength is None
            and not getattr(p, "webCutMetadataOnly", False)):
            name = sample.evidence
            providerHints.confirmed(p.obj, name if name and not name.startswith("local") else getattr(sample.document, "backend", None))
        self._recordVerifiedHistory(p, sample, tagged, identical)
        if hasattr(p, "pasteProven"):
            p.pasteProven = True
        generation, burst, claim = self._inputGeneration, self._officeBurst, self._claim
        self._cancel("verified")
        try:
            if claim is not self._claim or generation != self._inputGeneration or self._terminated or self._announce(message) is not True:
                return False
        finally:
            if self._selectionReport:
                self._resumeReport(p)
        if claim is self._claim and generation == self._inputGeneration and not self._terminated:
            self._rememberAnnouncedEdit(p, sample, generation)
            if (p.action in ("copy", "selectAll", "undo", "redo") and appName(p.obj) == "notepad"
                or p.action == "selectAll" and (getattr(p.obj, "windowClassName", "") or "").lower() == "richedit50w"):
                self._prepareNoteWatch(p)
        return self._confirmDelivery(p, generation, burst)

    def _confirmDelivery(self, pending, generation, burst):
        """Update only the original burst, even if announcement re-entered input handling."""
        with self._stateLock:
            if pending.sheetsSelection is not None and pending.generation == self._inputGeneration:
                self._sheetsAttempt = None
                self._sheetsUnresolvedUntil = 0.0
            if (burst is not None and burst is self._officeBurst and burst.reference is pending
                and burst.generation == self._inputGeneration and burst.validated
                and burst.mouseTime == self._officeMouseTime()):
                burst.announced = True
                if pending.historySent and isinstance(pending.sample, Snapshot) and pending.sample.document is not None:
                    # Tagged edits already track the event across action changes.
                    burst.historyAwaitingEvent = not pending.historyEvent and not hasattr(pending, "browserSentAt")
        if pending.action == "copy":
            self._copyMessages.confirmed(pending)
        # A duplicate marker represents an ACTUAL delivered confirmation, not
        # merely observed evidence. Keep native feedback if our message
        # was skipped/failed, and do not overwrite a re-entrant/new operation.
        if generation == self._inputGeneration and self._pending is None and not self._terminated and pending.action in SUCCESS and (
            appName(pending.obj) in OFFICE_APPS
            or getattr(pending, "webContext", None) is not None
        ):
            self._clearConfirmation()
            window = self._officeConfirmationWindow(pending)
            if generation != self._inputGeneration or self._pending is not None or self._terminated:
                return True
            self._officeConfirmation = (pending, monotonic() + window)
            try:
                self._confirmationTimer = core.callLater(int(window * 1000), self._expireConfirmation, pending)
            except Exception:
                self._officeConfirmation = None
        elif burst is self._officeBurst and burst is not None and burst.reference is pending:
            burst.reference = None  # Generic controls need no native-completion debt.
        return True
