# SPDX-License-Identifier: GPL-2.0-or-later
"""Office event ownership, separate from content verification and key handling."""
from time import monotonic
import unicodedata
import re

import api
import mouseHandler
from .security import observationBlocked
from .verificationPolicy import OFFICE_APPS, OfficeBurst, appName

OFFICE_DUPLICATE_WINDOW = 1.0
OFFICE_CONFIRMATION_WINDOW = 30.0  # Marker lifetime, never a speech delay.
WORD_COPY_WINDOW = 30.0  # Observe late owned publications after the normal fast checks.
OFFICE_BURST_GAP = 0.4  # Adjacent-input grouping, not a waiting timer.
BURST_APPS = frozenset(("excel", "winword", "outlook"))
QUEUED_EDITS = ("cut", "paste", "undo", "redo")
PASTE_TRACKING_WINDOW = 4.0  # Ownership lifetime, never a key/speech delay.
PASTE_RECEIPT_LIMIT = 64
VERIFIABLE_APPS = OFFICE_APPS | frozenset(("explorer",))
OFFICE_NOTIFICATIONS = {
    "copy": "copy", "copied": "copy", "copied to clipboard": "copy", "copy to clipboard": "copy",
    "نسخ": "copy", "تم النسخ": "copy",
    "copied file": "copy", "copied text": "copy", "تم نسخ ملف": "copy", "تم نسخ نص": "copy",
    "copied item": "copy", "تم نسخ عنصر": "copy",
    "paste": "paste", "pasted": "paste", "لصق": "paste", "تم اللصق": "paste",
    "cut": "cut", "قص": "cut", "تم القص": "cut",
    "cut file": "cut", "cut text": "cut", "تم قص ملف": "cut", "تم قص نص": "cut",
    "cut item": "cut", "تم قص عنصر": "cut",
    "undo": "undo", "undone": "undo", "تراجع": "undo", "تم التراجع": "undo",
    "redo": "redo", "redone": "redo", "إعادة": "redo", "اعادة": "redo", "تمت الإعادة": "redo",
    "select all": "selectAll", "selectall": "selectAll", "all selected": "selectAll",
    "selected all": "selectAll", "تحديد الكل": "selectAll", "تم تحديد الكل": "selectAll",
}


class OfficeNotifications:
    """Mixin using the plugin's pending operation, API and confirmation methods."""

    @staticmethod
    def _officeMouseTime():
        # Existing NVDA input metadata; no mouse hook or provider query.
        return mouseHandler.lastMouseEventTime

    def _advanceOfficeInput(self, action, focus, app):
        now, mouse = monotonic(), self._officeMouseTime()
        old = self._officeBurst
        if old and action == "paste" and app == "excel":
            prior = old.reference
            # Extended observation belongs to one key. A silent rejection
            # must not make the next paste depend on a missing completion.
            if (prior is self._pending and getattr(prior, "excelPaste", False)
                and (prior.attempt >= len(prior.delays) or prior.budget.exhausted())):
                old = None
        # A second history key can arrive before the previous queued check.
        # _run verifies that edit before forwarding the next one. Explorer's
        # asynchronous file history has its own operation and folder proof.
        editorEdit = action in ("cut", "undo", "redo") and app != "explorer"
        # Renderer windows host many independent fields. A focus change can
        # occur without any intervening keystroke or mouse event.
        pagePaste = (action == "paste" and app not in VERIFIABLE_APPS
            and (getattr(focus, "windowClassName", "") or "").lower() == "chrome_renderwidgethosthwnd")
        eligible = (action in ("copy", "cut", "paste", "undo", "redo", "selectAll")
            and (app in BURST_APPS or action == "paste" or editorEdit)
            and not self._terminated and not self._inputHelpActive())
        # Only queued edits need to stay in the same generation. Raw Copy and
        # Select All already reach the application on the input hook.
        # Mixed edits also run in NVDA's script queue. Keep their generation
        # only on the exact editor. Change ownership in dispatch order, not
        # here: several different keys may arrive before the first script runs.
        mixed = (old is not None and old.action != action and app != "explorer"
            and action in QUEUED_EDITS and old.action in QUEUED_EDITS and old.obj is focus)
        adjacent = bool(eligible and old is not None and (old.action == action or mixed)
            and (not pagePaste or old.obj is focus)
            and (not editorEdit or app in BURST_APPS or old.obj is focus)
            and old.generation == self._inputGeneration and old.mouseTime == mouse
            and 0 <= now - old.lastInput <= (PASTE_TRACKING_WINDOW if action == "paste" and not mixed else OFFICE_BURST_GAP))
        repeat = adjacent and action not in ("copy", "selectAll")
        if repeat:
            old.lastInput = now
            if not mixed:
                old.repeated = True
            if focus is not old.obj:
                old.validated = False
                old.lastCompletion = None
                if self._pending is not None and action != "paste":
                    self._pending.cancelled.set()  # Validate a replacement on the main thread.
        else:
            self._inputGeneration += 1
            self._officeBurst = OfficeBurst(action, focus, self._inputGeneration, now, mouse) if eligible else None
            if adjacent and action == "copy" and focus is old.obj:
                self._officeBurst.lastCompletion = old.lastCompletion
        return repeat

    def _settlePreviousEdit(self, action, obj):
        burst = self._officeBurst
        if (burst is None or burst.action not in QUEUED_EDITS or burst.obj is not obj
            or not burst.validated or burst.generation != self._inputGeneration
            or burst.mouseTime != self._officeMouseTime()):
            return
        prior = self._pending
        if (prior is not None and prior is burst.reference and prior.obj is obj
            and prior.action == burst.action and prior.folder is None and self._live(prior)
            and (action != "paste" or prior.action != "paste")):
            # Two pastes already share the next baseline. Every other change
            # must prove itself before the next command can change the editor.
            self._check(prior, fromEvent=True)
            if self._live(prior) and getattr(prior.sample, "nativeHistory", None) is not None:
                # A synchronous length read can overtake Notepad's posted
                # command. Take one fresh bounded sample before dispatch.
                self._check(prior, fromEvent=True)
        if action != burst.action:
            with self._stateLock:
                if burst is self._officeBurst and burst.generation == self._inputGeneration:
                    self._officeBurst = OfficeBurst(action, obj, burst.generation, burst.lastInput, burst.mouseTime)

    def _pasteSource(self, obj, pending):
        app = appName(pending.obj)
        if app in VERIFIABLE_APPS:
            return self._officeSource(obj, pending)
        return bool(obj is api.getFocusObject() and getattr(obj, "processID", 0) == pending.processID
            and self._sameFocus(pending, focus=obj))

    def _pastePrevious(self, obj):
        burst = self._officeBurst
        if burst is None or burst.action != "paste" or burst.generation != self._inputGeneration:
            return None, (), False
        reference = burst.reference
        if reference is None and not burst.validated:
            self._officeBurst = None
            return None, (), False
        if burst.mouseTime != self._officeMouseTime() or (reference is not None and not self._pasteSource(obj, reference)):
            self._officeBurst = None
            return None, (), False
        burst.obj, burst.validated = obj, True
        now = monotonic()
        kept = []
        for item in burst.pastes:
            if now <= getattr(item, "pasteExpires", item.deadline):
                kept.append(item)
            else:
                burst.pasteUncertain = True
                if not item.pasteProven:
                    burst.pasteContentUncertain = True
        burst.pastes[:] = kept
        previous = reference if reference is not None and self._live(reference) and reference.folder is None else None
        unproved = [item for item in kept if not item.pasteProven and not getattr(item, "pasteFailed", False)]
        if previous is not None and not getattr(previous, "pasteProven", False) and all(item is not previous for item in unproved):
            unproved.append(previous)
        return previous, tuple(unproved), burst.pasteContentUncertain

    def _trackPaste(self, pending, independent):
        burst = self._officeBurst
        if (pending.action != "paste" or pending.folder is not None or pending.fileProof is not None
            or burst is None or burst.action != "paste" or burst.generation != pending.generation):
            return
        pending.pasteIndependent = independent
        pending.pasteProven = pending.pasteAnnounced = pending.pasteSent = pending.pasteFailed = False
        pending.pasteCount = 1
        pending.pasteExpires = pending.deadline
        pending.pasteWindow = getattr(pending.obj, "windowHandle", 0)
        burst.announced = False
        if appName(pending.obj) in OFFICE_APPS:
            if len(burst.pastes) >= PASTE_RECEIPT_LIMIT:
                # Compress receipt metadata, NEVER the announcements. Retired
                # results in one owner/state still consume one native event each.
                compacted = []
                for item in burst.pastes:
                    prior = compacted[-1] if compacted else None
                    if (prior is not None and prior.pasteSent and item.pasteSent
                        and prior.pasteAnnounced == item.pasteAnnounced and prior.pasteFailed == item.pasteFailed
                        and prior.pasteProven == item.pasteProven
                        and prior.pasteWindow == item.pasteWindow and prior.processID == item.processID
                        and getattr(prior.sample, "key", None) == getattr(item.sample, "key", None)
                        and getattr(getattr(prior.sample, "context", None), "key", None) == getattr(getattr(item.sample, "context", None), "key", None)
                        and (getattr(prior.sample, "anchor", ()) or ())[:1] == (getattr(item.sample, "anchor", ()) or ())[:1]):
                        prior.pasteCount += item.pasteCount
                        prior.pasteExpires = max(prior.pasteExpires, item.pasteExpires)
                    else:
                        compacted.append(item)
                burst.pastes[:] = compacted
            if len(burst.pastes) >= PASTE_RECEIPT_LIMIT:
                unproved = any(not item.pasteProven and not getattr(item, "pasteFailed", False) for item in burst.pastes)
                burst.pastes.clear()
                burst.pasteUncertain = True
                if unproved:
                    burst.pasteContentUncertain = True
                    pending.pasteIndependent = False
            burst.pastes.append(pending)

    def _consumePasteReceipt(self, burst, receipt):
        if burst.pastes and burst.pastes[0] is receipt:
            if receipt.pasteCount > 1:
                receipt.pasteCount -= 1
            else:
                burst.pastes.pop(0)
        if (not burst.pastes and self._pending is None and self._officeConfirmation is None
            and burst is self._officeBurst):
            burst.reference = None

    def _pasteCompletion(self, obj, kind):
        burst = self._officeBurst
        if burst is None or burst.action != "paste" or not burst.pastes:
            return None
        if (burst.pasteUncertain or burst.generation != self._inputGeneration
            or burst.mouseTime != self._officeMouseTime() or not burst.validated):
            return False  # Ambiguous completions keep the original feedback.
        receipt = burst.pastes[0]
        focus = api.getFocusObject()
        focusWindow = getattr(focus, "windowHandle", 0)
        if (not receipt.pasteSent or monotonic() > receipt.pasteExpires
            or (receipt.pasteWindow and focusWindow and receipt.pasteWindow != focusWindow)
            or not self._officeSource(obj, receipt)):
            return False
        if (burst is not self._officeBurst or burst.generation != self._inputGeneration
            or burst.mouseTime != self._officeMouseTime() or not burst.validated
            or api.getFocusObject() is not focus or getattr(focus, "sleepMode", False)
            or self._inputHelpActive() or observationBlocked()):
            return False
        if kind == 3:
            if receipt.pasteCount == 1:
                receipt.pasteFailed = True
            self._consumePasteReceipt(burst, receipt)
            self._cancelExpected(receipt, "application-aborted")
            if self._officeConfirmation is not None and self._officeConfirmation[0] is receipt:
                self._clearConfirmation()
            return False
        if receipt.pasteAnnounced:
            self._consumePasteReceipt(burst, receipt)
            return True  # Exactly this operation was already announced.
        if receipt.pasteFailed:
            self._consumePasteReceipt(burst, receipt)
            return False
        delivered = False
        try:
            if self._live(receipt):
                delivered = self._finish(self._successMessages["paste"], verified=True, expected=receipt) is True
            else:
                if receipt.pasteCount == 1:
                    receipt.pasteProven = True
                delivered = self._announce(self._successMessages["paste"]) is True
                if receipt.pasteCount == 1:
                    receipt.pasteAnnounced = delivered
        except Exception:
            pass  # A failed announcement keeps this native result, not its debt.
        finally:
            self._consumePasteReceipt(burst, receipt)
        return delivered

    def _officeSource(self, obj, pending):
        try:
            return self._matchesOfficeSource(obj, pending)
        except Exception:
            return False  # Busy/stale providers leave native speech intact.

    def _matchesOfficeSource(self, obj, pending):
        focus = api.getFocusObject()
        app = appName(pending.obj)
        if (
            app not in VERIFIABLE_APPS
            or appName(obj) != app
            or appName(focus) != app
            or getattr(obj, "processID", 0) != pending.processID
            or getattr(focus, "processID", 0) != pending.processID
            or not self._sameFocus(pending, focus=focus)
        ):
            return False
        from . import outlookVerification, officeVerification

        if focus is pending.obj and isinstance(pending.sample, outlookVerification.OutlookSnapshot) and outlookVerification.sameTarget(focus, pending.sample) is not True:
            return False
        if focus is pending.obj and isinstance(pending.sample, officeVerification.OfficeSnapshot) and officeVerification.sameTarget(focus, pending.sample) is not True:
            return False
        if pending.shell is not None:
            # A Shell view's HWND/runtime ID can survive a mouse-driven folder
            # switch. Validate its current path before accepting completion.
            from .shellVerification import views

            current = views.context(focus)
            if current is None or current.key != pending.shell.key:
                return False
        source = getattr(obj, "windowHandle", 0)
        destination = getattr(pending.obj, "windowHandle", 0)
        if obj == pending.obj:
            return True
        ancestor = obj
        for _ in range(4):
            if source:
                break
            ancestor = getattr(ancestor, "parent", None)
            if ancestor is None or getattr(ancestor, "processID", 0) != pending.processID:
                break
            source = getattr(ancestor, "windowHandle", 0)
        if not source or not destination:
            return False
        if source == destination:
            return True
        root = self._winapi.GetAncestor(source, 2)
        return bool(root and root == self._winapi.GetAncestor(destination, 2))

    def _excelCopyRoot(self, obj, processID):
        # Window metadata only; never inspect the selected cells or workbook.
        for _ in range(4):
            if obj is None or getattr(obj, "processID", 0) != processID:
                return 0
            window = getattr(obj, "windowHandle", 0)
            if window:
                return self._winapi.GetAncestor(window, 2)
            obj = getattr(obj, "parent", None)
        return 0

    def _excelCutCompletion(self, obj, pending):
        """Excel can publish Cut while NVDA still holds the preceding cell."""
        from winUser import getGUIThreadInfo
        from . import excelVerification

        scope = pending.excelScope
        focus = pending.obj
        if (not scope or not pending.excelSent or not pending.processID
            or pending.excelBefore[1] == excelVerification.XL_CUT
            or getattr(focus, "windowHandle", 0) != scope.window
            or getattr(focus, "processID", 0) != pending.processID or not excelVerification.isCell(focus)
            or appName(obj) != "excel"
            or self._excelCopyRoot(obj, pending.processID) != scope.foreground):
            return False
        sequence, formats, owner = self._clipboardMetadata()
        burst = self._officeBurst
        if (not sequence or sequence == pending.sequence or formats <= 0 or owner != pending.processID
            or burst is None or burst.reference is not pending or not burst.validated
            or pending.generation != self._inputGeneration or pending.officeMouseTime != self._officeMouseTime()
            or api.getFocusObject() is not focus or getattr(focus, "sleepMode", False)
            or self._winapi.GetForegroundWindow() != scope.foreground or getGUIThreadInfo(0).hwndFocus != scope.window
            or self._terminated or observationBlocked() or self._inputHelpActive()):
            return False
        if self._live(pending) and monotonic() <= pending.deadline:
            # The native report won. Leave its speech and braille intact and
            # retire only this request, including a queued Cut-mode result.
            self._cancelExpected(pending, "native-excel-cut")
            return False
        confirmation = self._officeConfirmation
        return bool(self._pending is None and confirmation and confirmation[0] is pending
            and monotonic() <= confirmation[1] and burst.announced and sequence == pending.lastClipboardSequence)

    def _officeConfirmationWindow(self, pending):
        app = appName(pending.obj)
        if not pending.processID or app not in BURST_APPS or pending.action not in (
            "copy", "cut", "paste", "undo", "redo", "selectAll",
        ):
            return OFFICE_DUPLICATE_WINDOW
        if app == "excel" and pending.action != "copy":
            return OFFICE_DUPLICATE_WINDOW  # Preserve GoTo's per-command lifetimes.
        sequence = pending.lastClipboardSequence if pending.action in ("copy", "cut") else 0
        if pending.action in ("copy", "cut") and not sequence:
            return OFFICE_DUPLICATE_WINDOW
        try:
            root = self._excelCopyRoot(pending.obj, pending.processID)
            if root:
                pending.officeScope = (app, root, sequence, self._inputGeneration,
                    getattr(pending, "officeMouseTime", self._officeMouseTime()))
                return OFFICE_CONFIRMATION_WINDOW
        except Exception:
            pass
        return OFFICE_DUPLICATE_WINDOW

    def _officeDuplicateSource(self, obj, pending, notificationKind=None):
        scope = getattr(pending, "officeScope", None)
        if scope is None:
            mouse = getattr(pending, "officeMouseTime", self._officeMouseTime())
            burst = self._officeBurst
            if (self._pending is not None or pending.generation != self._inputGeneration
                or mouse != self._officeMouseTime()
                or (burst is not None and burst.reference is pending and not burst.validated)
                or not self._officeSource(obj, pending)):
                return False
            confirmation = self._officeConfirmation
            return (self._pending is None and pending.generation == self._inputGeneration
                and mouse == self._officeMouseTime() and confirmation is not None
                and confirmation[0] is pending and monotonic() <= confirmation[1]
                and not self._terminated and not observationBlocked() and not self._inputHelpActive())
        try:
            app, root, sequence, generation, mouse = scope
            burst = self._officeBurst
            if self._pending is not None or generation != self._inputGeneration or mouse != self._officeMouseTime() or (
                burst is not None and burst.reference is pending and not burst.validated
            ):
                return False
            focus = api.getFocusObject()
            for current in (focus,) if obj is focus else (focus, obj):
                if appName(current) != app or getattr(
                    current, "processID", 0,
                ) != pending.processID or self._excelCopyRoot(current, pending.processID) != root:
                    return False
            if not (app == "excel" and pending.action == "copy") and not self._officeSource(obj, pending):
                return False
            refreshed = None
            if sequence:
                current = self._winapi.GetClipboardSequenceNumber()
                if current != sequence:
                    # A changed generation needs an explicit completion: either
                    # Excel's staged Copy, or another real input in this same
                    # already-confirmed Copy/Cut series. Never accept a label.
                    repeated = bool(burst is not None and burst.reference is pending and burst.announced
                        and burst.repeated)
                    deadline = max(pending.deadline, burst.lastInput + 4.0 if burst is not None and burst.reference is pending else 0)
                    if (not (repeated or (app == "excel" and pending.action == "copy"))
                        or notificationKind != 2 or monotonic() > deadline):
                        return False
                    current, formats, owner = self._clipboardMetadata()
                    if not current or current in (pending.sequence, sequence) or formats <= 0 or owner != pending.processID:
                        return False
                    refreshed = scope[:2] + (current,) + scope[3:]
            confirmation = self._officeConfirmation
            matched = bool(
                generation == self._inputGeneration and self._pending is None
                and confirmation is not None and confirmation[0] is pending
                and monotonic() <= confirmation[1]
                and api.getFocusObject() is focus and not getattr(focus, "sleepMode", False)
                and mouse == self._officeMouseTime()
                and not (burst is not None and burst.reference is pending and not burst.validated)
                and not self._terminated and not observationBlocked() and not self._inputHelpActive()
            )
            if matched and refreshed is not None:
                pending.officeScope = refreshed
            return matched
        except Exception:
            return False  # Never hide native feedback when identity is uncertain.

    def event_UIA_notification(self, obj, nextHandler, displayString=None, **kwargs):
        handled = False
        try:
            handled = self._officeStatus(obj, displayString, kwargs.get("notificationKind"))
        except Exception:
            pass
        if not handled:
            nextHandler()

    def event_alert(self, obj, nextHandler):
        if self._pending is None and self._officeConfirmation is None:
            nextHandler()
            return
        handled = False
        try:
            if appName(obj) in VERIFIABLE_APPS:
                handled = self._officeStatus(obj, obj.name)
        except Exception:
            pass
        if not handled:
            nextHandler()

    def _officeStatus(self, obj, displayString, notificationKind=None):
        if self._pending is None and self._officeConfirmation is None:
            return False
        if not isinstance(displayString, str) or len(displayString) > 160:
            return False
        if self._terminated or observationBlocked() or self._inputHelpActive() or getattr(api.getFocusObject(), "sleepMode", False):
            return False
        label = "".join(ch for ch in displayString if unicodedata.category(ch) not in ("Cc", "Cf"))
        label = " ".join(label.casefold().split()).rstrip(".!…").strip()
        action = OFFICE_NOTIFICATIONS.get(label)
        count = None
        if action is None and notificationKind in (2, 3):
            # Accept only whole, unambiguous completed-action phrases. Never
            # match a toolbar label or an error containing a word like paste.
            matched = re.fullmatch(r"(?:(\d+) (?:items?|files?) (?:were )?)?(copied|pasted|cut|undone|redone)(?: successfully)?", label)
            if matched:
                count = int(matched[1]) if matched[1] else None
                action = {"copied": "copy", "pasted": "paste", "cut": "cut", "undone": "undo", "redone": "redo"}[matched[2]]
        if notificationKind == 2 and count == 0:
            return False
        if action is None and notificationKind == 3:
            self._pasteCompletion(obj, 3)
            return False
        if action is not None:
            if notificationKind == 2 and label in ("cut", "قص", "تم القص"):
                receipt = self._pending or (self._officeConfirmation[0] if self._officeConfirmation else None)
                if (receipt is not None and receipt.action == "cut" and receipt.excelStaleKey is not None
                    and api.getFocusObject() is receipt.obj):
                    return self._excelCutCompletion(obj, receipt)
            if action == "paste" and notificationKind in (2, 3):
                handled = self._pasteCompletion(obj, notificationKind)
                if handled is not None:
                    return handled
            if notificationKind == 3:
                pending = self._pending or (self._officeConfirmation[0] if self._officeConfirmation is not None else None)
                if pending is not None and pending.action == action and self._officeSource(obj, pending):
                    self._cancelExpected(pending, "application-aborted")
                    self._officeBurst = None
                    self._clearConfirmation()
                return False  # Errors always retain their native feedback.
            pending = self._pending
            if pending is not None and self._live(pending) and pending.action == action and self._officeSource(obj, pending):
                if not self._live(pending) or observationBlocked():
                    return False
                if notificationKind == 2:  # Explicit ActionCompleted evidence.
                    if action == "selectAll" and self._selectionRequiresRange(pending):
                        self._check(pending, fromEvent=True)
                        return self._officeConfirmation is not None and self._officeConfirmation[0] is pending
                    if pending.fileProof is not None:
                        # Even a matching count cannot prove all writes closed
                        # or that every original disappeared after a move.
                        # Only _fileResult commits history and announces it.
                        self._observeCaret(obj)
                        return False
                    if count is not None and pending.sourcePaths and count != len(pending.sourcePaths):
                        return False
                    burst = self._officeBurst
                    completion = (id(obj), label)
                    if (burst is not None and burst.reference is pending and burst.lastCompletion == completion
                        and (action in ("copy", "cut") or (action in ("undo", "redo") and pending.sample is not None))):
                        # A delayed echo of a delivered completion can reach a
                        # second key. Let this command prove its own result.
                        self._check(pending, fromEvent=True)
                        return self._officeConfirmation is not None and self._officeConfirmation[0] is pending
                    delivered = self._finish(self._successMessages[action], verified=True, expected=pending) is True
                    if delivered and burst is not None and burst.reference is pending:
                        burst.lastCompletion = completion
                    return delivered
                if self._eventTimer is None:
                    self._observeCaret(obj)
                # A plain label alone is not proof. Without our confirmation,
                # leave the native event intact, including its braille feedback.
                return self._officeConfirmation is not None and self._officeConfirmation[0] is pending
            confirmation = self._officeConfirmation
            if confirmation is not None:
                pending, deadline = confirmation
                if monotonic() > deadline:
                    self._expireConfirmation(pending)
                    confirmation = self._officeConfirmation
                if confirmation is not None and pending.action == action and self._officeDuplicateSource(obj, pending, notificationKind):
                    burst = self._officeBurst
                    if notificationKind == 2 and burst is not None and burst.reference is pending:
                        burst.lastCompletion = (id(obj), label)
                    return True
        return False
