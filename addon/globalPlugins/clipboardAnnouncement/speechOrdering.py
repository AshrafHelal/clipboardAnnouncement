# SPDX-License-Identifier: GPL-2.0-or-later
"""Immediate feedback and handoff of related NVDA selection reports."""

from sys import _getframe
from time import monotonic
from threading import current_thread, main_thread

import api
import core
import speech
import ui

from . import excelVerification
from .comWindows import _windowClass, nativeSelectionProof
from .scheduling import BrowserEdits, QueuedCall
from .security import observationBlocked
from .translation import translate
from .editContext import (
    CONTENT_ACTIONS, EDITOR_EVENT_LIMIT, EDIT_ACTIONS, SUCCESS, _browserField, _embeddedChromium,
    _nativeChromeField, _nativeSelectForeground, _staleRenderer, inputHelpActive, nativeEditorHandle,
)


try:
    from speech.extensions import pre_speechQueued
    from speech.speech import speakSelectionChange, speakTextSelected
except ImportError:
    pre_speechQueued = speakSelectionChange = speakTextSelected = None
try:
    from speech.extensions import pre_speech
except ImportError:
    pre_speech = None
try:
    from speech.extensions import filter_speechSequence, pre_speechCanceled
    from speech.speech import speak as _speak
except ImportError:
    filter_speechSequence = pre_speechCanceled = None


class SpeechOrdering:
    def _announce(self, message):
        if not inputHelpActive() and not observationBlocked() and not getattr(api.getFocusObject(), "sleepMode", False):
            ui.message(translate(message), speechPriority=speech.Spri.NOW)
            return True
        return False

    def _discardReport(self, **_kwargs):
        self._selectionReport = None

    def _resumeReport(self, pending):
        report = self._selectionReport
        if not report or report[0] is not pending:
            return
        if self._live(pending) and hasattr(pending, "lateAt"):
            # A result already exists. Settle it before the report's own
            # handoff expires, without adding another timer or speaking twice.
            self._nextResult(pending, final=True)
            if self._selectionReport is not report:
                return
        self._selectionReport = None
        for sequence, level, priority in report[1]:
            if (self._terminated or pending.generation != self._inputGeneration
                or api.getFocusObject() is not pending.obj or observationBlocked()
                or getattr(pending.obj, "sleepMode", False) or inputHelpActive()):
                return
            _speak(sequence, symbolLevel=level, priority=priority)

    def _orderSpeech(self, sequence):
        """Give only a related, normal selection report a short asynchronous handoff."""
        if not sequence or current_thread() is not main_thread():
            return sequence
        if self._pending is None and self._selectionTimer is None and not self._emptyPaste:
            return sequence
        self._beforeSelectionSpeech()
        p = self._pending
        if (not self._live(p) or p.generation != self._inputGeneration or p.folder is not None
            or p.sheetsSelection is not None or p.excelScope is not None or api.getFocusObject() is not p.obj
            or p.action != "selectAll" and p.action not in CONTENT_ACTIONS):
            return sequence
        # Filter runs before speech viewer, pre_speech and the synth queue.
        # Keep NVDA's sequence opaque, including language and speech commands.
        frame = _getframe(1)
        while frame and frame.f_code is not _speak.__code__:
            frame = frame.f_back
        if (not frame or not self._selectionSpeech(frame.f_back)
            or getattr(p.obj, "sleepMode", False) or inputHelpActive() or observationBlocked()
            or not (nativeEditorHandle(p.obj) or _browserField(p.obj)
                    or _embeddedChromium(p.obj) or _nativeChromeField(p.obj, cachedOnly=True))):
            return sequence
        priority = frame.f_locals.get("priority")
        if priority is not None and priority != speech.Spri.NORMAL:
            return sequence
        report = self._selectionReport
        if not report or report[0] is not p:
            core.callLater(round(BrowserEdits.HANDOFF * 1000), self._resumeReport, p)
            report = self._selectionReport = (p, [])
        report[1].append((sequence, frame.f_locals.get("symbolLevel"), priority))
        return []

    @staticmethod
    def _selectionSpeech(frame):
        while frame:
            if frame.f_code in (speakSelectionChange.__code__, getattr(speakTextSelected, "__code__", None)):
                return True
            if frame.f_code in (SpeechOrdering._announce.__code__, SpeechOrdering._resumeReport.__code__):
                break
            frame = frame.f_back
        return False

    def _beforeSelectionSpeech(self, **_kwargs):
        """Run the current editor's verification before native selection speech."""
        if current_thread() is not main_thread():
            return
        # The first report may beat even the queued Ctrl+A arm. Consume its
        # existing one-shot ticket; the original key is never sent again.
        arm = self._selectionTimer
        if isinstance(arm, QueuedCall) and self._selectionSpeech(_getframe(1)):
            focus = api.getFocusObject()
            if nativeEditorHandle(focus) or _browserField(focus) or _embeddedChromium(focus) or _nativeChromeField(focus, cachedOnly=True):
                arm.run()
        watching = self._emptyPaste
        if watching and watching.report:
            # Consume only the worker's completed proof. The queued callback
            # will see that report() has already released this observation.
            frame = _getframe(1)
            while frame is not None:
                if frame.f_code is speakSelectionChange.__code__:
                    watching.report()
                    return
                frame = frame.f_back
        pending = self._pending
        if (pending is None or pending.folder is not None
            or pending.sheetsSelection is not None
            or pending.generation != self._inputGeneration):
            return
        protectedEdit = pending.protected and pending.action != "selectAll"
        if protectedEdit and not (
            pending.action in EDIT_ACTIONS and getattr(pending, "protectedSent", False)
            and (getattr(pending, "browserEventQueued", False) or getattr(pending, "maskedSequence", 0))
            and hasattr(pending, "protectedSize")
        ):
            return
        if not self._live(pending) or getattr(pending, "selectionSpeechChecked", False):
            return
        # Speech is a scheduling boundary, never evidence.
        if (isinstance(pending.sample, excelVerification.ExcelSnapshot)
            or pending.action == "selectAll" and (getattr(pending.obj, "windowClassName", "") or "").lower() == "excel7"):
            return self._beforeExcelSpeech(pending)
        if pending.historyDispatching:
            return
        if not self._selectionSpeech(_getframe(1)) or api.getFocusObject() is not pending.obj:
            return
        if protectedEdit:
            # Keep the native callback in its original slot.
            pending.selectionSpeechChecked = True
            if self._live(pending) and not _staleRenderer(pending.obj):
                if getattr(pending, "browserEventQueued", False):
                    self._observeContentChange(pending.obj)
                elif getattr(pending, "maskedSequence", 0):
                    self._check(pending, fromEvent=True)
            return
        self._beforeEditorSpeech(pending)

    def _beforeExcelSpeech(self, pending):
        # Excel's own script sends the key, then reports the new cell
        # before returning. Move only the queued check into that report.
        ticket = self._timer
        if (pending.action not in ("selectAll", "paste", "undo", "redo")
            or not self._excelReport(pending, api.getFocusObject())):
            return
        pending.selectionSpeechChecked = True
        if isinstance(ticket, QueuedCall):
            ticket.run()
        job = pending.excelRequest
        if self._live(pending) and job is not None and job.result.done():
            self._excelCommandResult(pending, job)

    def _beforeEditorSpeech(self, pending):
        # The native reader may finish while NVDA builds this selection
        # report, after event_caret has already forwarded the event.
        hwnd = getattr(pending, "nativeSelectionWindow", None)
        if (pending.action == "selectAll" and hwnd and pending.nativeSelectionRequest is None
            and isinstance(self._timer, QueuedCall)):
            self._timer.run()
            if not self._live(pending):
                return
        if (pending.action == "selectAll" and hwnd and _windowClass(hwnd) == "edit"
            and pending.eventChecks < EDITOR_EVENT_LIMIT and monotonic() >= pending.budget.nextReadAt
            and _nativeSelectForeground(pending.obj, hwnd, pending.processID)):
            # A plain Edit can start speaking before the worker even runs.
            # Only once, inside native selection speech, try the two endpoint
            # messages. On timeout or a partial result leave all retries intact.
            pending.selectionSpeechChecked = True
            try:
                proof = nativeSelectionProof(hwnd, timeout=2)
            except Exception:
                return
            if (proof and proof[0] > 0 and proof[1:] == (0, proof[0])
                and self._live(pending) and pending.generation == self._inputGeneration
                and (not pending.deadline or monotonic() <= pending.deadline)
                and api.getFocusObject() is pending.obj and not getattr(pending.obj, "sleepMode", False)
                and _nativeSelectForeground(pending.obj, hwnd, pending.processID)):
                self._finish(SUCCESS["selectAll"], verified=True, expected=pending)
            return
        job = pending.nativeSelectionRequest
        if pending.action == "selectAll" and job is not None:
            if job.result.done() and not job.result.cancelled() and pending.officeMouseTime == self._officeMouseTime():
                hwnd = pending.nativeSelectionWindow or pending.selectionWindow
                self._nativeSelectResult(pending, job, hwnd, beforeSpeech=True)
            return
        if not (_embeddedChromium(pending.obj) or _nativeChromeField(pending.obj)):
            return
        ticket = self._eventTimer if isinstance(self._eventTimer, QueuedCall) else self._timer
        if isinstance(ticket, QueuedCall):
            pending.selectionSpeechChecked = True
            ticket.run()
        elif (
            pending.action == "selectAll" and (self._eventTimer is not None or (
                ticket is not None and not pending.protected and _browserField(pending.obj)))
            and pending.eventChecks < EDITOR_EVENT_LIMIT and monotonic() >= pending.budget.nextReadAt
        ) or (
            ticket is not None and hasattr(pending, "browserSentAt")
            and (pending.historySent or getattr(pending, "pasteSent", False))
            and monotonic() >= pending.budget.nextReadAt
        ):
            # Speech can precede the caret event or follow a stale range.
            # Spend one event check, keeping the timed retry in either case.
            pending.selectionSpeechChecked = True
            self._check(pending, fromEvent=True)
