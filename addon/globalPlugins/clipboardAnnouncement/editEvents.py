# SPDX-License-Identifier: GPL-2.0-or-later
"""Attribution of queued content and caret events to the focused destination."""

from time import monotonic

import api
import core

from . import excelVerification
from . import officeVerification
from . import webVerification
from . import outlookVerification
from . import shellVerification
from .clipboardUIA import readProvider
from .verificationPolicy import appName
from .scheduling import BrowserEdits, callSoon
from .security import observationBlocked
from .applicationCommands import captureFolder
from .editContext import (
    CLIPBOARD_UPDATE_ACTIONS, CONTENT_ACTIONS, EDITOR_EVENT_INTERVAL, EDITOR_EVENT_LIMIT, EDIT_ACTIONS,
    FOLDER_EVENT_INTERVAL, FOLDER_EVENT_LIMIT, SUCCESS, _embeddedChromium, _isTextEditor,
    _nativeSelectForeground, _protectedSource, _staleRenderer, _textEditHandle, _user32, canRead,
    clipboardHasText, inputHelpActive, nativeEditorHandle,
)
from .selectionVerification import _editorRange, _protectedSize
from .textVerification import Snapshot, _readIA2


class EditEvents:
    def _observeContentChange(self, obj):
        p = self._pending
        if p is None:
            self._observeLateContent(obj)
            return
        if (not self._live(p) or p.folder is not None or p.notificationOnly or p.action not in EDIT_ACTIONS
            or not self._copyMessages.contentBelongsTo(p) or p.generation != self._inputGeneration
            or p.deadline and monotonic() > p.deadline or observationBlocked() or inputHelpActive()):
            return
        if hasattr(p, "lateAt"):
            return self._observeLateResult(p, obj)
        sample = p.sample
        if not p.protected:
            tagged = hasattr(p, "browserSentAt")
            if (_embeddedChromium(p.obj) or getattr(sample, "unconfirmedSelection", None) is not None
                or tagged and (p.action == "paste"
                    or not p.historyEvent and self._browserEdits.previousPage(p.generation, p.obj)
                    or self._browserEdits.awaitingEvent == (p.generation, id(p.obj)))):
                self._wakeRendererCheck(p, obj)
                return
        if hasattr(p, "nativeReplace"):
            return  # Only the per-dispatch listener can vouch for this replacement.
        hwnd = nativeEditorHandle(p.obj)
        if p.protected:
            if not p.protectedSent:
                return
            if p.action == "paste" and not clipboardHasText():
                self._cancelExpected(p, "unverified")
                return
        elif p.action == "paste":
            doc = getattr(sample, "document", None)
            if (not hwnd or not getattr(p, "pasteSent", False) or not p.pasteIndependent
                or not doc or doc.backend != "native" or doc.complete):
                return
        else:
            burst = self._officeBurst
            if not p.historySent or getattr(sample, "scintilla", None) is not None:
                return
            if (burst and burst.reference is p and burst.historyAwaitingEvent and isinstance(sample, Snapshot)
                and sample.document is not None and sample.nativeHistory is None):
                return
        focus = api.getFocusObject()
        if (getattr(obj, "processID", 0) != p.processID or getattr(focus, "processID", 0) != p.processID
            or getattr(focus, "sleepMode", False) or getattr(p, "officeMouseTime", self._officeMouseTime()) != self._officeMouseTime()):
            return
        if hwnd:
            if hwnd != nativeEditorHandle(obj) or hwnd != nativeEditorHandle(focus):
                return
        else:
            if any(field is not p.obj and not webVerification.sameEditableTarget(field, p.obj) for field in (obj, focus)):
                return
            if not p.protected and sample is None and not _isTextEditor(focus):
                return
        if not self._sameFocus(p, focus=focus) or not self._live(p) or api.getFocusObject() is not focus:
            return
        if hasattr(p, "protectedSize"):
            if getattr(p, "overlap", ()):
                size, p.lateBounds = _editorRange(focus, overlap=True)
            else:
                size = _protectedSize(focus)
            if size is None or p.protectedSize is None or (p.action == "paste" and not size):
                return
            # A nonempty protected editor can publish a real edit without
            # changing length. Accept the exact content callback tagged
            # at enqueue after dispatch, never a sibling or a caret wake.
            if size == p.protectedSize and (
                not size or obj is not focus or focus is not p.obj
                or not getattr(p, "browserEventQueued", False) or not _protectedSource(focus)
                or self._browserEdits.isEcho(p)
                or getattr(p, "maskedSequence", 0) and p.maskedSequence != _user32.GetClipboardSequenceNumber()
            ):
                return
            if getattr(p, "overlap", ()):
                p.lateSize = size
        if self._live(p) and p.generation == self._inputGeneration and focus is api.getFocusObject():
            p.historyEvent = p.historySent
            self._finish(SUCCESS[p.action], verified=True, expected=p)

    def _observeLateResult(self, p, obj):
        if obj is not p.obj or api.getFocusObject() is not obj:
            return
        if hasattr(p, "lateSize"):
            # Several queued callbacks can describe one mutation. A new
            # size is independent evidence even inside the echo interval.
            if (p.eventChecks >= EDITOR_EVENT_LIMIT or _staleRenderer(obj)
                or p.officeMouseTime != self._officeMouseTime() or _protectedSource(obj) != p.protected
                or p.lateSequence != _user32.GetClipboardSequenceNumber()):
                return
            p.eventChecks += 1
            local = None if p.protected else getattr(p.sample, "resultLocal", None)
            if local:
                # Compare the same bounded IA2 offsets as the first
                # transition, even when both edits preserved length.
                try:
                    if not canRead(obj):
                        return
                    size, current, _ = readProvider(obj.IAccessibleTextObject, _readIA2, p.action, local[0], p.lateSize)
                except Exception:
                    return
                if size == p.lateSize and (not current or current[1] is None or current == local):
                    return
                p.sample.resultLocal = current
            elif p.protected:
                size, bounds = _editorRange(obj, overlap=True)
                if size is None:
                    return
                if size == p.lateSize:
                    # Two tagged changes can have equal lengths. Require
                    # the exact opposite endpoints, never caret motion alone.
                    full, end = (0, size), (size, size)
                    transition = (end, full) if p.action == "undo" else (full, end)
                    if (not size or (getattr(p, "lateBounds", None), bounds) != transition
                        or not getattr(p, "browserEventQueued", False)):
                        return
                p.lateBounds = bounds
            else:
                size = _protectedSize(obj)
                if size is None or size == p.lateSize:
                    return
            p.lateSize = size
        elif monotonic() - p.lateAt < BrowserEdits.GAP:
            return
        self._nextResult(p)

    def _nextResult(self, p, final=False, *, handoff=False, timeout=False):
        """Handle a slow renderer's responses in send order, outside the key queue."""
        if not self._live(p):
            return
        if (p.generation != self._inputGeneration or api.getFocusObject() is not p.obj
            or p.officeMouseTime != self._officeMouseTime() or p.deadline < monotonic()
            or inputHelpActive() or observationBlocked() or getattr(p.obj, "sleepMode", False)
            or _staleRenderer(p.obj) or p.lateSequence != _user32.GetClipboardSequenceNumber()
            or p.processID != getattr(p.obj, "processID", 0)):
            self._cancelExpected(p, "destination-changed-or-unmatched")
            return
        if self._timer is not None:
            self._timer.Stop()
            self._timer = None
        if (timeout and p.protected and p.overlap and hasattr(p, "lateSize")
            and getattr(p, "dispatchSequence", 0) and p.eventChecks < EDITOR_EVENT_LIMIT):
            # The timer itself proves nothing. A second transition since
            # the first callback can restore a coalesced second result.
            before = p.lateSize
            changed = self._newProtectedSize(p, p.obj, before)
            if not self._live(p) or p.lateSize != before:
                return
            if changed:
                self._announce(SUCCESS[p.overlap[0]])
            return self._nextResult(p, final=True)
        if handoff and p.overlap and hasattr(p, "lateSize"):
            # A third edit arrived with only one observed transition. Commit
            # the oldest receipt in order and let capture carry the remaining
            # unresolved action, not a second copy of this result.
            action, p.overlap = p.overlap[0], p.overlap[1:]
            self._announce(SUCCESS[action])
            return
        if not final and p.overlap:
            # Hold ONE proven result until we know whether a second one
            # follows. A timeout may assign that result, never create one.
            if hasattr(p, "lateAt"):
                action, p.overlap = p.overlap[0], p.overlap[1:]
                self._announce(SUCCESS[action])
                if not self._live(p):
                    return
                if not p.overlap:
                    return self._nextResult(p, final=True)
            p.lateAt = monotonic()
            try:
                span = BrowserEdits.HANDOFF * len(p.overlap)
                if hasattr(p, "lateSize"):
                    # Match the overlap horizon used at capture. The next
                    # command or selection report settles this much earlier.
                    span = max(span, BrowserEdits.HANDOFF + BrowserEdits.GAP)
                self._timer = core.callLater(round(1000 * span) + 1, self._nextResult, p, True, timeout=True)
            except Exception:
                pass
            if self._timer is not None:
                return
        self._finish(SUCCESS[p.action], verified=True, expected=p)

    def _scheduleEventCheck(self, pending, delay):
        """Post one wake. The caller owns the budget and retires any previous ticket."""
        self._eventTimer = callSoon(self._check, pending, True) if delay == 1 else core.callLater(delay, self._check, pending, True)

    def _observeCaret(self, obj, immediateFolder=False):
        # A burst of folder events must neither read UIA synchronously before
        # native speech nor create an extra retry chain. Coalesce one wake-up.
        pending = self._pending
        if pending is None:
            return
        if not self._live(pending) or pending.notificationOnly or pending.wordCopyWaiting:
            return
        if pending.folder is not None:
            if (
                self._folderEventsAvailable(pending) and not self._terminated
                and not observationBlocked() and not inputHelpActive()
                and getattr(obj, "processID", 0) == pending.processID
            ):
                if immediateFolder and pending.action in EDIT_ACTIONS and not pending.folderFastReorder:
                    # Replace (not append to) a deferred event wake-up once.
                    # Queue only: no provider reads before native event handling.
                    previous = self._eventTimer
                    self._scheduleEventCheck(pending, 1)
                    pending.folderFastReorder = True
                    if previous is not None:
                        previous.Stop()
                elif self._eventTimer is None:
                    elapsed = monotonic() - pending.lastFolderCheck
                    delay = max(1, int((FOLDER_EVENT_INTERVAL - elapsed) * 1000))
                    self._scheduleEventCheck(pending, delay)
            return
        if (pending.action in CONTENT_ACTIONS and pending.sample is None
            and not getattr(pending, "protected", False) and nativeEditorHandle(pending.obj)):
            # Nothing can be proven for this native command; extra wake-ups
            # would only add main-thread work during an event storm.
            return
        # Keep native event processing fast even for nested web/Office objects.
        # Identity and content are checked in one coalesced callback, never by
        # repeating COM reads inside every notification in an event storm.
        if (
            self._eventTimer is None
            and pending.eventChecks < EDITOR_EVENT_LIMIT and not self._terminated
            and not observationBlocked() and not inputHelpActive()
            and (pending.obj == obj or getattr(obj, "processID", 0) == pending.processID)
        ):
            elapsed = monotonic() - pending.lastCheck
            delay = max(1, int((EDITOR_EVENT_INTERVAL - elapsed) * 1000))
            self._scheduleEventCheck(pending, delay)

    def _folderEventsAvailable(self, pending):
        # A burst at the START of a long transfer must not consume every wake-up
        # and hide the final file's completion seconds later. Still at most 12
        # event checks/second, coalesced, single-flight, and cumulatively budgeted.
        now = monotonic()
        if now - pending.folderEventWindowStarted >= 1.0:
            pending.folderEventWindowStarted = now
            pending.folderWindowChecks = 0
        return pending.folderWindowChecks < FOLDER_EVENT_LIMIT

    @staticmethod
    def _matchIA2ID(pending, focus):
        oldID = getattr(pending.obj, "IA2UniqueID", None)
        newID = getattr(focus, "IA2UniqueID", None)
        if oldID is not None or newID is not None:
            return oldID is not None and oldID == newID
        return None  # Only two missing IDs allow a caller-specific fallback.

    def _sameCopyRoot(self, pending, focus):
        """Copy/Cut attribution in a web frame without document/selection identity.

        Cross-origin payment frames expose no page context. The process,
        frozen source key, top-level window and input generation remain the
        fence; no field text is read.
        """
        if pending.action not in ("copy", "cut") or pending.generation != self._inputGeneration:
            return False
        if getattr(focus, "processID", 0) != pending.processID:
            return False
        if getattr(pending, "webOrigin", None) is not None and not webVerification.sameSource(pending, focus):
            return False
        matched = self._matchIA2ID(pending, focus)
        if matched is not None:
            return matched
        current = getattr(focus, "windowHandle", 0)
        original = getattr(pending.obj, "windowHandle", 0)
        if not current or not original:
            return focus is pending.obj
        try:
            return _user32.GetAncestor(current, 2) == _user32.GetAncestor(original, 2)
        except Exception:
            return False

    def _sameFocus(self, pending, focus=None, shellContext=None):
        focus = api.getFocusObject() if focus is None else focus
        if hasattr(pending, "webMouseTime") and (pending.generation != self._inputGeneration
            or pending.webMouseTime != self._officeMouseTime()):
            return False
        if getattr(pending, "protected", False):
            # Protected fields have no readable document context. Process,
            # input generation and the frozen field/window are the fence.
            if focus is pending.obj:
                return True
            if (getattr(focus, "processID", 0) != pending.processID
                or pending.generation != self._inputGeneration
                or getattr(pending, "webMouseTime", None) != self._officeMouseTime()):
                return False
            current = getattr(focus, "windowHandle", 0)
            original = getattr(pending.obj, "windowHandle", 0)
            if not current or current != original:
                return False
            if nativeEditorHandle(pending.obj):
                return nativeEditorHandle(focus) == original
            matched = self._matchIA2ID(pending, focus)
            if matched is not None:
                return matched
            return webVerification.sameEditableTarget(focus, pending.obj)
        native = nativeEditorHandle(pending.obj)
        if native:
            if pending.action == "selectAll" or focus is not pending.obj:
                return bool(_nativeSelectForeground(focus, native, pending.processID))
            return True
        webContext = webVerification.recoverContext(self, pending) if pending.action in CLIPBOARD_UPDATE_ACTIONS else None
        if webContext is None and getattr(pending, "webContextRequired", False):
            # Cross-origin frames and compound/canvas editors may expose no
            # document context. Copy and Cut from the exact frozen source are
            # still attributable; Cut still needs its own removal proof later.
            if (pending.action in ("copy", "cut")
                and getattr(pending, "webMouseTime", None) == self._officeMouseTime()
                and self._sameCopyRoot(pending, focus)
                and (pending.action == "copy" or focus is pending.obj
                     or webVerification.sameEditableTarget(focus, pending.obj))):
                return True
            return False  # Known web feedback must not race an ownerless success.
        if (webContext is None and getattr(pending, "webOrigin", None)
            and not webVerification.matchesClipboardSource(self, pending)):
            return False
        if webContext is not None:
            if (pending.generation != self._inputGeneration
                or pending.webMouseTime != self._officeMouseTime()):
                return False
            if webContext.interceptor is None:
                # A context captured without browse mode has no separate
                # virtual document to re-bind. The frozen focused object is
                # the identity; never re-query its states or UIA tree here.
                return focus is pending.obj or focus is webContext.root
            if pending.action == "cut":
                matched = webVerification.cutContext(focus, webContext)
                if matched is not True:
                    return matched
            elif not webVerification.sameContext(focus, webContext):
                return False
            if pending.action == "copy" or pending.sample is None:
                return True
        if pending.folder is not None:
            if pending.folder.key[0] == "shell" and shellContext is not None:
                return ("shell", shellContext.key) == pending.folder.key and getattr(focus, "processID", 0) == pending.processID
            state = captureFolder(focus, includeSelection=False, includeShell=pending.folder.key[0] == "shell")
            return state is not None and state.key == pending.folder.key and getattr(focus, "processID", 0) == pending.processID
        if pending.shell is not None:
            current = shellVerification.views.context(focus)
            return current is not None and current.key == pending.shell.key and getattr(focus, "processID", 0) == pending.processID
        if isinstance(pending.sample, outlookVerification.OutlookSnapshot):
            if focus is pending.obj:
                return getattr(focus, "processID", 0) == pending.processID
            return getattr(focus, "processID", 0) == pending.processID and outlookVerification.sameTarget(focus, pending.sample)
        if isinstance(pending.sample, excelVerification.ExcelSnapshot):
            return (
                getattr(focus, "processID", 0) == pending.processID
                and getattr(focus, "windowHandle", 0) == getattr(pending.obj, "windowHandle", 0)
                and excelVerification.sameTarget(focus, pending.sample)
            )
        if isinstance(pending.sample, officeVerification.OfficeSnapshot):
            if focus is pending.obj:
                return getattr(focus, "processID", 0) == pending.processID
            return getattr(focus, "processID", 0) == pending.processID and officeVerification.sameTarget(focus, pending.sample)
        matched = focus == pending.obj or webVerification.sameEditableTarget(focus, pending.obj)
        if (not matched and pending.action == "selectAll" and appName(pending.obj) == "excel"
            and getattr(pending, "officeMouseTime", self._officeMouseTime()) == self._officeMouseTime()):
            return excelVerification.sameSheet(focus, pending.obj)
        if (not matched and pending.action == "copy" and pending.sample is None
            and not _textEditHandle(pending.obj) and self._sameCopyRoot(pending, focus)):
            return True
        return matched
