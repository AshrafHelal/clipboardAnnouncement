# SPDX-License-Identifier: GPL-2.0-or-later
"""Copy and cut publication ownership and confirmation."""

import ctypes
from ctypes import wintypes
import os
from time import monotonic

import api
import controlTypes
import core

from . import webVerification
from . import uiaVerification
from . import shellVerification
from . import clipboardUIA, fileOperations, outlookVerification
from .comWindows import nativeSelectionProof
from .webVerification import _cachedProperty as _cachedNVDAProperty
from .verificationPolicy import InputVerification, appName
from .scheduling import BrowserEdits, QueuedCall, callSoon
from .security import observationBlocked
from .officeNotifications import OFFICE_DUPLICATE_WINDOW, OFFICE_BURST_GAP, BURST_APPS
from .applicationCommands import ShellClosure
from .editContext import (
    BROWSER_APPS, CHROMIUM_BROWSERS, CLIPBOARD_UPDATE_ACTIONS, SUCCESS, TYPED_SUCCESS, _browserField,
    _clipboardInUse, _embeddedChromium, _nativeChromeField, _protectedSource, _textEditHandle, _user32,
    clipboardHasText, clipboardSourcePIDs, clipboardState, inputHelpActive, nativeEditorHandle, winUser,
)
from .protectedControls import _ProtectedField
from .textVerification import textChanged


class ClipboardPublications:
    def _trackAttachments(self, obj, sequence):
        """An Outlook copy has no source path. Never wait for its object model."""
        try:
            root = _user32.GetAncestor(obj.windowHandle, 2)
            if not root or clipboardState() != (sequence, 1, obj.processID):
                return
            # Outlook's IOleWindow requires an STA to identify the active Inspector.
            if self._attachmentReader is None:
                self._attachmentReader = clipboardUIA.Reader(clipboardUIA.shellClient)
            app = obj.appModule
            job = self._attachmentReader.submit(lambda check: outlookVerification.selectedAttachments(app, root, sequence, check))
            if job is not None:
                self._files.source = fileOperations.Source((), sequence, False, attachments=job.result)
        except Exception:
            pass  # A missing selection must not suppress the verified Copy.

    def _publicationMessage(self, p, message):
        sequence = p.lastClipboardSequence
        if p.protected:
            field = getattr(p, "protectedField", None)
            if (not field or not p.clipboardUpdated or not sequence or sequence == p.sequence
                or api.getFocusObject() is not p.obj or not field.current() or _clipboardInUse()
                or clipboardState() != (sequence, 1, field.process)):
                return
            action = "copy" if getattr(p, "copyOnly", False) else p.action
            self._files.copied((), sequence, action == "cut")
            self._shellClosure = None
            return TYPED_SUCCESS[action]["text"] if clipboardHasText() else SUCCESS[action]
        action = p.action
        if getattr(p, "copyOnly", False) and not getattr(p, "webCutCompleted", False):
            action = "copy"
            message = SUCCESS[action]
        if not sequence:
            sequence, formats, owner = clipboardState()
            if (owner and formats and sequence != p.sequence
                and (owner in (p.processID, os.getpid()) or owner in p.ownerPIDs)):
                p.lastClipboardSequence = sequence
        if p.lastClipboardSequence:
            kind = self._clipboardKind(p.lastClipboardSequence)
            if kind == "empty":
                # EmptyClipboard may run before the publisher installs data.
                p.sequence, p.lastClipboardSequence, p.clipboardUpdated = sequence, 0, False
                if p.inputVerification is not None:
                    p.inputVerification.sequence = sequence
                return
            message = TYPED_SUCCESS[action].get(kind, message)
        if (not self._live(p) or inputHelpActive() or observationBlocked()
            or p.wordCopyWaiting and not self._wordCopyCurrent(p)):
            return
        self._files.copied(p.sourcePaths, sequence, action == "cut")
        self._shellClosure = None
        if (p.action == "copy" and p.lastClipboardSequence and kind == "file"
            and not p.sourcePaths and appName(p.obj) == "outlook"):
            self._trackAttachments(p.obj, sequence)
        if p.sourcePaths and p.shell and p.lastClipboardSequence and message == TYPED_SUCCESS[p.action]["file"]:
            try:
                self._shellClosure = ShellClosure.capture(p, sequence)
            except Exception:
                pass
        return message

    def _clipboardSignal(self):
        # Use the same event slot as caret notifications. The clipboard
        # callback cannot transfer to a command started after this update.
        if self._terminated or observationBlocked():
            return
        closure = self._shellClosure
        if closure and closure.deadline:
            try:
                closure.observe()
            except Exception:
                closure.rendered = False
        if self._fieldFingerprint and self._fieldFingerprint.sequence != _user32.GetClipboardSequenceNumber():
            self._fieldFingerprint = None
        if self._cutSource and self._cutSource[1].sequence != _user32.GetClipboardSequenceNumber():
            self._cutSource = None
        p = self._pending
        if not self._live(p) or p.action not in CLIPBOARD_UPDATE_ACTIONS or isinstance(self._eventTimer, QueuedCall):
            return
        try:
            if self._eventTimer is not None:
                self._eventTimer.Stop()
            self._eventTimer = callSoon(self._clipboardUpdate, p)
        except Exception:
            self._eventTimer = None

    def _clipboardUpdate(self, pending=None):
        p = self._pending if pending is None else pending
        if not self._live(p) or p.action not in CLIPBOARD_UPDATE_ACTIONS:
            return
        self._eventTimer = None
        if not p.wordCopyWaiting:
            self._check(p, fromEvent=True)
        if p.wordCopyWaiting and self._live(p):
            self._checkLateWordCopy(p)

    def _clearConfirmation(self):
        self._officeConfirmation = None
        if self._confirmationTimer is not None:
            self._confirmationTimer.Stop()
            self._confirmationTimer = None

    def _expireConfirmation(self, pending):
        if self._officeConfirmation is not None and self._officeConfirmation[0] is pending:
            burst = self._officeBurst
            if (burst is not None and burst.action != "paste" and burst.reference is pending and burst.announced and burst.validated
                and burst.generation == self._inputGeneration and burst.mouseTime == self._officeMouseTime()
                and 0 <= monotonic() - burst.lastInput <= OFFICE_BURST_GAP
                and not self._terminated and not observationBlocked() and not inputHelpActive()):
                # Retain the already-delivered series receipt, not a new success.
                # Reuse its cleanup timer; do not wait before executing or speaking.
                self._clearConfirmation()
                self._officeConfirmation = (pending, monotonic() + OFFICE_DUPLICATE_WINDOW)
                try:
                    self._confirmationTimer = core.callLater(int(OFFICE_DUPLICATE_WINDOW * 1000), self._expireConfirmation, pending)
                    return
                except Exception:
                    pass  # No timer means no suppression without cleanup.
            self._clearConfirmation()
            if burst is not None and burst.reference is pending:
                self._officeBurst = None

    def _fastInputTarget(self, focus, action):
        app = appName(focus)
        officeCopy = action == "copy" and app in BURST_APPS
        if officeCopy:
            # A second Copy can arrive before the main queue handles the first.
            # Only cached protection and the exact focus object are safe here.
            states = _cachedNVDAProperty(focus, "states")
            if states is None:
                return 0, None
            if controlTypes.State.PROTECTED in states:
                field = _ProtectedField.capture(focus)
                if field:
                    return field.host, ("protectedOffice", id(focus), field)
                return 0, None
        hwnd = _textEditHandle(focus)
        if hwnd:
            # Verify the Windows control itself instead of querying a live
            # accessibility provider on the input hook.
            style = _user32.GetWindowLongW(hwnd, -16)
            if (not style or style & 0x0020 or uiaVerification.cachedBoolProperty(focus, 30019) is True
                or winUser is None or winUser.getGUIThreadInfo(0).hwndFocus != hwnd):
                return 0, None
            return hwnd, None
        if officeCopy:
            return getattr(focus, "windowHandle", 0), ("office", id(focus))
        if action == "copy" and app in BROWSER_APPS:
            identity = webVerification.fastCopyIdentity(focus)
            if identity is None and app in CHROMIUM_BROWSERS and _nativeChromeField(focus, addressOnly=True, cachedOnly=True):
                # UIA's address bar has no IA2 ID. Freeze just the exact
                # unprotected wrapper; the next key must still prove an
                # independent clipboard generation belonging to this window.
                states = _cachedNVDAProperty(focus, "states")
                password = uiaVerification.cachedBoolProperty(focus, 30019)
                if (password is not True and (states is not None or password is False)
                    and controlTypes.State.PROTECTED not in (states or ())):
                    identity = ("omnibox", id(focus))
            if identity is not None:
                return getattr(focus, "windowHandle", 0), identity
        return 0, None

    def _rememberFastInput(self, focus, action, sequence=0):
        try:
            hwnd, identity = self._fastInputTarget(focus, action)
            foreground = _user32.GetForegroundWindow()
            process = getattr(focus, "processID", 0)
            pid = wintypes.DWORD()
            if (not hwnd or not foreground or not process or process == os.getpid() or _user32.GetAncestor(hwnd, 2) != foreground
                or not _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid)) or pid.value != process):
                return None
            receipt = InputVerification(
                action, hwnd, foreground, process, identity, self._inputGeneration,
                self._inputSession, self._officeMouseTime(), monotonic() + 4.0, sequence,
            )
            self._inputVerification = receipt
            return receipt
        except Exception:
            return None

    def _claimFastInput(self, focus):
        receipt = self._inputVerification
        self._inputVerification = None
        if (receipt is None or receipt.announced or receipt.generation != self._inputGeneration
            or receipt.session != self._inputSession or self._terminated or inputHelpActive()
            or getattr(focus, "sleepMode", False) or monotonic() > receipt.deadline):
            return
        try:
            if (receipt.mouseTime != self._officeMouseTime() or _user32.GetForegroundWindow() != receipt.foreground
                or _user32.GetAncestor(receipt.window, 2) != receipt.foreground
                or getattr(focus, "processID", 0) != receipt.processID
                or self._fastInputTarget(focus, receipt.action) != (receipt.window, receipt.identity)):
                return
            if receipt.action == "copy":
                sequence, formats, owner = clipboardState()
                if not sequence or sequence == receipt.sequence or formats <= 0 or owner != receipt.processID:
                    return
                if receipt.identity and receipt.identity[0] == "protectedOffice":
                    # Freeze the first text publication before another Copy
                    # replaces it. Never classify it using the next clipboard.
                    if (_clipboardInUse() or not clipboardHasText() or _clipboardInUse()
                        or clipboardState() != (sequence, 1, owner)):
                        return
            else:
                proof = nativeSelectionProof(receipt.window)
                if proof is None or proof[0] <= 0 or proof[1:] != (0, proof[0]):
                    return
                sequence = 0
            if (receipt.mouseTime == self._officeMouseTime() and receipt.session == self._inputSession
                and _user32.GetForegroundWindow() == receipt.foreground and not observationBlocked()
                and api.getFocusObject() is focus):
                # The next gesture queues its own speech cancellation after
                # this input hook returns. Deliver the frozen proof on the
                # following queue turn, after that normal cancellation.
                callSoon(callSoon, self._deliverFastInput, receipt, sequence)
        except Exception:
            pass  # Optional evidence must never delay forwarding beyond the message timeouts.

    def _fastCopyReport(self, text, source=None, generation=None):
        """Match native feedback to a quick Copy using the exact source and write."""
        if not webVerification.isCopyCompleted(text) or self._terminated or observationBlocked() or inputHelpActive():
            return False
        focus = api.getFocusObject()
        sender = focus if source is None else source
        hwnd, identity = self._fastInputTarget(sender, "copy")
        window = _user32.GetAncestor(hwnd, 2) if hwnd else 0
        sequence, formats, owner = clipboardState()
        if not window or not sequence or formats <= 0 or not owner or owner != getattr(sender, "processID", 0):
            return False
        proof = hwnd, window, owner, identity, sequence
        previous = self._announcedFastCopy
        if source is not None and previous is not None and self._pending is None and self._inputVerification is None:
            receipt, announced, expires = previous
            if (proof == announced and monotonic() <= expires and receipt.session == self._inputSession
                and self._inputGeneration == receipt.generation + 1 and receipt.mouseTime == self._officeMouseTime()
                and getattr(focus, "processID", 0) == owner and not getattr(focus, "sleepMode", False)
                and _user32.GetForegroundWindow() == window and self._fastInputTarget(focus, "copy") == (hwnd, identity)
                and api.getFocusObject() is focus and not observationBlocked()):
                return True
        self._nativeCopyReceipts.append((proof, generation))
        return False

    def _deliverFastInput(self, receipt, sequence):
        if (receipt.announced or self._terminated or receipt.session != self._inputSession
            or monotonic() > receipt.deadline or observationBlocked() or inputHelpActive()):
            return
        message = SUCCESS[receipt.action]
        if sequence:
            if sequence == receipt.sequence:
                return  # The ordinary check already identified this empty write.
            kindOfTarget = receipt.identity[0] if receipt.identity else None
            if kindOfTarget in ("office", "protectedOffice"):
                focus = api.getFocusObject()
                if (id(focus) != receipt.identity[1] or _user32.GetForegroundWindow() != receipt.foreground
                    or receipt.mouseTime != self._officeMouseTime()):
                    return
                if kindOfTarget == "protectedOffice":
                    if (not receipt.identity[2].current() or not _protectedSource(focus)
                        or api.getFocusObject() is not focus or _clipboardInUse()):
                        return
                    message = TYPED_SUCCESS["copy"]["text"]
            proof = receipt.window, receipt.foreground, receipt.processID, receipt.identity, sequence
            if (proof, None) in self._nativeCopyReceipts or (proof, receipt.generation) in self._nativeCopyReceipts:
                return
            try:
                if kindOfTarget != "protectedOffice" and _user32.GetClipboardSequenceNumber() == sequence:
                    kind = self._clipboardKind(sequence)
                    if kind == "empty":
                        return
                    self._files.copied((), sequence, False)
                    if kind == "file" and kindOfTarget == "office" and appName(focus) == "outlook":
                        self._trackAttachments(focus, sequence)
                    message = TYPED_SUCCESS["copy"].get(kind, message)
            except Exception:
                pass  # The owned sequence is already proven.
        if receipt.session == self._inputSession and not receipt.announced and not self._terminated:
            receipt.announced = self._announce(message)
            if sequence and receipt.announced:
                self._announcedFastCopy = receipt, proof, monotonic() + OFFICE_DUPLICATE_WINDOW

    def _beginClipboard(self, originalFocus, sequence, generation, mouseTime=None, inputVerification=None):
        if self._terminated or observationBlocked() or inputHelpActive() or generation != self._inputGeneration:
            return
        old = self._pending
        if (self._live(old) and old.obj is originalFocus and old.generation == generation
            and old.action == "paste" and getattr(old.sample, "expectedBounds", None)
            and getattr(old, "replacement", None) and old.replacement.sequence == sequence
            and sequence == _user32.GetClipboardSequenceNumber() and old.officeMouseTime == mouseTime):
            self._check(old, fromEvent=True)
            if generation != self._inputGeneration or self._pending is not None and self._pending is not old:
                return
        self._run("copy", None, observe=True, originalFocus=originalFocus, clipboardSequence=sequence,
                  mouseTime=mouseTime, inputVerification=inputVerification)

    def _nativeCopyOnMainThread(self, original, originalFocus=None, mouseTime=None):
        used = False
        generation = self._inputGeneration

        def script_deferredNativeCopy(gesture):
            nonlocal used
            if used:
                return
            used = True
            gesture.script = original
            if observationBlocked() or inputHelpActive():
                return  # Never replay a queued copy onto a protected session.
            pending = None
            try:
                if not self._terminated and generation == self._inputGeneration and not getattr(api.getFocusObject(), "sleepMode", False):
                    self._run("copy", gesture, observe=True, originalFocus=originalFocus, mouseTime=mouseTime)
                    pending = self._pending
                    if pending is None and self._officeBurst is not None and self._officeBurst.announced:
                        pending = self._officeBurst.reference
            except Exception:
                self._cancel("native-copy-baseline-exception")
            try:
                if observationBlocked() or inputHelpActive():
                    self._cancelExpected(pending, "session-protected-during-copy-capture")
                    return
                if pending is not None and (self._live(pending) or (
                    self._officeBurst is not None and self._officeBurst.reference is pending and self._officeBurst.announced
                )):
                    with self._copyMessages.observing(pending, original):
                        gesture.executeScript(original)
                else:
                    gesture.executeScript(original)
            except BaseException:
                self._cancelExpected(pending, "native-copy-script-error")
                raise
            finally:
                gesture.script = original

        # Keep intercepted-command queue ordering, including following typing.
        return script_deferredNativeCopy

    def _confirmNativeCopy(self, pending):
        if (
            pending.action == "copy"
            and pending.generation == self._inputGeneration
            and not observationBlocked() and not inputHelpActive()
        ):
            # Called at NVDA's success-report boundary, AFTER its clipboard
            # write. No delays, content retrieval or artificial key replay.
            if self._live(pending):
                self._check(pending, fromEvent=True)
            else:
                burst = self._officeBurst
                if (burst is not None and burst.reference is pending and burst.announced and burst.validated
                    and burst.mouseTime == self._officeMouseTime()
                    and not getattr(api.getFocusObject(), "sleepMode", False)
                    and self._officeSource(api.getFocusObject(), pending)
                    and burst is self._officeBurst and burst.validated
                    and burst.mouseTime == self._officeMouseTime()
                    and pending.generation == self._inputGeneration
                    and not observationBlocked() and not inputHelpActive()):
                    self._copyMessages.confirmed(pending)

    def _ownedPublication(self, pending):
        """Bind one completed clipboard publication to the originating command."""
        sequence, formats, owner = clipboardState()
        webCut = getattr(pending, "webCutSent", False)
        if webCut and pending.lastClipboardSequence and sequence != pending.lastClipboardSequence:
            self._cancelExpected(pending, "web-cut-clipboard-changed-during-verification")
            return False
        if not sequence or sequence == pending.sequence or formats <= 0 or not owner:
            return False
        if owner not in (pending.processID, os.getpid()):
            if not pending.ownerPIDs:
                pending.ownerPIDs = clipboardSourcePIDs(pending.obj)
            if owner not in pending.ownerPIDs:
                return False
        # A single write can advance the sequence several times before close.
        # Query the window only; never wait for the clipboard lock.
        # A fresh browser Copy can also supply the next full-field comparison
        # after the Select All receipt expired. Bind the final write only.
        fieldCopy = (pending.action == "copy" and not pending.protected
                     and _embeddedChromium(pending.obj) and _browserField(pending.obj))
        if (webCut or hasattr(pending, "replacement") or fieldCopy) and (
            _clipboardInUse() or sequence != self._winapi.GetClipboardSequenceNumber()
        ):
            return False
        pending.clipboardUpdated = True
        pending.lastClipboardSequence = sequence
        return True

    def _confirmWebCut(self, pending):
        """An owned completed Cut needs fresh metadata, not another text read.

        Do not wait for the generic provider-read cooldown or clear its budget.
        This runs only at the exact native completion, after source matching;
        _finish still validates the target and clipboard generation before speech.
        """
        if (not self._live(pending) or pending.action != "cut"
            or not getattr(pending, "webCutSent", False) or not getattr(pending, "webCutCompleted", False)
            or getattr(pending, "webContext", None) is None
            or not webVerification._currentInput(self, pending)
            or (pending.deadline and monotonic() > pending.deadline)):
            return False
        focus = api.getFocusObject()
        if getattr(focus, "sleepMode", False):
            return False
        if (not self._ownedPublication(pending) or not self._live(pending) or not webVerification._currentInput(self, pending)
            or api.getFocusObject() is not focus):
            return False
        pending.webCutMetadataOnly = True
        return self._finish(SUCCESS["cut"], verified=True, expected=pending)

    def _wordCopyCurrent(self, pending):
        if not pending.wordCopyWindow:
            return False
        focus = api.getFocusObject()
        burst = self._officeBurst
        return (
            self._live(pending) and monotonic() < pending.wordCopyDeadline
            and not observationBlocked() and not inputHelpActive()
            and focus is pending.obj and not getattr(focus, "sleepMode", False)
            and not (burst is not None and burst.generation == pending.generation and burst.repeated)
            and pending.generation == self._inputGeneration and pending.officeMouseTime == self._officeMouseTime()
            and _user32.GetForegroundWindow() == pending.wordCopyWindow
            and api.getFocusObject() is focus
        )

    def _waitForWordCopy(self, pending):
        try:
            if not self._wordCopyCurrent(pending):
                return False
            self._armCheckExpiry(pending, wordCopy=True)
            pending.wordCopyWaiting = True
            return True
        except Exception:
            return False

    def _checkLateWordCopy(self, pending):
        if not self._wordCopyCurrent(pending):
            self._cancelExpected(pending, "unverified")
            return
        sequence, formats, owner = clipboardState()
        if (sequence and sequence != pending.sequence and formats > 0 and owner == pending.processID
            and self._wordCopyCurrent(pending)):
            pending.clipboardUpdated = True
            pending.lastClipboardSequence = sequence
            self._finish(SUCCESS["copy"], verified=True, expected=pending)

    def _clipboardKind(self, sequence):
        """A busy or late reader leaves the verified message generic."""
        reader = self._clipboardFormats
        if reader is not None and sequence:
            # EmptyClipboard can leave an owner. Detect an empty generation
            # without waiting for the worker; -1 means other data is present.
            if not _clipboardInUse() and not clipboardHasText():
                probe = wintypes.UINT(13)
                if (_user32.GetPriorityClipboardFormat(ctypes.byref(probe), 1) == 0
                    and _user32.GetClipboardSequenceNumber() == sequence):
                    return "empty"
            kind = reader.kind(sequence)
            if kind is not None and _user32.GetClipboardSequenceNumber() == sequence:
                return kind
        return None

    def _publicationVerified(self, pending):
        firstCut = getattr(pending, "webCutSent", False) and not pending.lastClipboardSequence
        published = self._ownedPublication(pending)
        verified = published if getattr(pending, "webCutSent", False) else pending.clipboardUpdated
        if verified and pending.shell is not None:
            current = shellVerification.views.context(api.getFocusObject())
            verified = current is not None and current.key == pending.shell.key
        if (verified and pending.action == "cut" and pending.folder is None
            and not getattr(pending, "webCutCompleted", False)):
            # A rejected Cut can still copy. Require independent removal proof.
            target = api.getFocusObject()
            if (pending.sample is None and getattr(pending, "webCutSent", False)
                and target is pending.obj and target.role == controlTypes.Role.EDITABLETEXT
                and controlTypes.State.READONLY in target.states and not pending.protected
                and clipboardHasText() and webVerification.sameSource(pending, target)):
                # The read-only editor published text but cannot remove it.
                pending.copyOnly = True
                return True
            if not nativeEditorHandle(pending.obj):
                target = webVerification.editableTarget(target)
            if pending.sample is None:
                return False
            # A single publication can finish rendering more formats during
            # the first removal read. Never rebind across separate checks.
            window = None
            if (firstCut and not pending.protected and target is pending.obj
                and getattr(getattr(pending.sample, "document", None), "backend", None) == "ia2"):
                window = _user32.GetClipboardOwner()
                if _user32.GetClipboardSequenceNumber() != pending.lastClipboardSequence:
                    window = None
            if textChanged(target, pending.sample, allowDigest=pending.budget.checks >= 1):
                return True
            if (window and _user32.GetClipboardSequenceNumber() != pending.lastClipboardSequence
                and self._live(pending) and api.getFocusObject() is target and not pending.lastError
                and webVerification._currentInput(self, pending) and webVerification.sameSource(pending, target)
                and 0 <= monotonic() - pending.browserSentAt <= BrowserEdits.HANDOFF):
                sequence, present, owner = clipboardState()
                if (sequence and sequence != pending.sequence and present and owner == pending.processID
                    and window == _user32.GetClipboardOwner() and not _clipboardInUse() and clipboardHasText()
                    and sequence == _user32.GetClipboardSequenceNumber()):
                    # Still require a new, independently verified removal.
                    pending.lastClipboardSequence = sequence
            return False
        return verified
