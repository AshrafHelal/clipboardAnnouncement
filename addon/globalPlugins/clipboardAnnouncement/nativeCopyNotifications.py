# SPDX-License-Identifier: GPL-2.0-or-later
"""Deduplicate owned native clipboard results, never general speech/ui.message.

Browse-mode reports require CursorManager -> api.copyToClip -> success report.
Web reports require a matched document and an announced, owned clipboard write.
Failures, unrelated messages, and other threads keep their original behavior.
No clipboard content is read. IA2 uses the original live-region queue slot.
"""

import builtins
from contextlib import contextmanager
from dataclasses import dataclass
import sys
from threading import local
from time import monotonic
import weakref

import api
import queueHandler
import speech
import ui

from .security import observationBlocked
from . import webVerification


@dataclass
class CopyContext:
    pending: object
    scriptCode: object
    apiCode: object
    announced: bool = False


class NativeCopyNotifications:
    def __init__(self, plugin):
        self._plugin = weakref.ref(plugin)
        self._local = local()
        self._previous = getattr(ui, "reportTextCopiedToClipboard", None)
        self._active = callable(self._previous) and not observationBlocked()
        self._wrapper = self._report
        if self._active:
            ui.reportTextCopiedToClipboard = self._wrapper
        self._liveSpeech = getattr(speech, "speakText", None)
        self._webActive = callable(self._liveSpeech) and not observationBlocked()
        self._previousQueue = queueHandler.queueFunction
        self._queueWrapper = self._queueLiveRegion
        if self._webActive:
            queueHandler.queueFunction = self._queueWrapper

    def _queueLiveRegion(self, queue, func, *args, **kwargs):
        # IA2 web announcements bypass NVDA object events. Tag only the exact
        # NVDAHelper live-region -> speakText call, preserving its existing
        # queue slot, arguments, priority, immediacy, and separate braille call.
        # Only tagged browser edits and scripts immediately behind them
        # need an ordering barrier. NVDA owns the callback and its counters.
        if self._webActive and queue is queueHandler.eventQueue and len(args) == 2:
            plugin = self._plugin() if self._plugin is not None else None
            edits = getattr(plugin, "_browserEdits", None)
            if edits is not None and func is edits.callback and edits.route(args[0]):
                return self._previousQueue(queue, edits.dispatch, *args, **kwargs)
        generation = None
        if (self._webActive and queue is queueHandler.eventQueue and len(args) == 3 and type(args[0]) is str
            and args[0] in ("liveRegionChange", "UIA_notification", "valueChange", "textChange", "textInsert", "textRemove", "caret")):
            eventHandler = sys.modules.get("eventHandler")
            plugin = self._plugin() if self._plugin is not None else None
            if plugin is not None and getattr(eventHandler, "_queueEventCallback", None) is func:
                if args[0] == "caret":
                    # Mark the command at enqueue, never a later owner of the
                    # same field. Do not treat this as a content notification.
                    pending = plugin._pending
                    if (pending is not None and args[1] is pending.obj and (
                        hasattr(pending, "inverseStart") and (pending.historyDispatching or pending.historySent)
                        or hasattr(pending, "browserSentAt") and (
                            getattr(pending, "maskedSequence", 0) or getattr(pending, "largeCopy", None)
                            or getattr(pending.sample, "expectedBounds", None) and getattr(pending, "replacement", None)
                        )
                    )):
                        if not getattr(pending, "replacementCaret", False):
                            pending.replacementCaretAt = monotonic()
                            pending.replacementCaret = True
                    elif (pending is not None and not pending.protected and hasattr(pending, "browserSentAt")
                          and getattr(pending.sample, "expectedBounds", None) and getattr(pending, "replacement", None)):
                        # A flat field or paragraph may post the caret on its static
                        # child. Record only cached data; ownership is unproven.
                        sample = pending.sample.local
                        if isinstance(sample, tuple):
                            sample = pending.sample
                        elif not (isinstance(sample, webVerification.LocalSample) and sample.paragraph
                                  and sample.obj is pending.obj):
                            sample = None
                        if (sample is not None and not sample.queuedLeaf
                            and webVerification._cachedProperty(args[1], "processID") == pending.processID):
                            window = webVerification._cachedProperty(args[1], "windowHandle")
                            key = webVerification._cachedProperty(args[1], "IA2UniqueID")
                            if window and key:
                                sample.queuedLeaf = window, key, monotonic()
                    return self._previousQueue(queue, func, *args, **kwargs)
                if args[0] not in ("liveRegionChange", "UIA_notification"):
                    # Several queued edits can share a generation. Freeze the
                    # exact operation, not just the generation or editor.
                    pending = plugin._pending
                    if pending is None:
                        # Wake the existing deletion comparison at enqueue,
                        # before native selection speech. An event is not proof.
                        watching = getattr(plugin, "_emptyPaste", None)
                        if watching and args[1] is watching.obj and (watching.dispatching or watching.sent.is_set()):
                            watching.changed.set()
                            return self._previousQueue(queue, self._reportContent, func, weakref.ref(watching), *args, **kwargs)
                        # A digest may have finished the edit before its
                        # value event arrived. Retire that debt at enqueue,
                        # even if another script is ahead of this callback.
                        edits = getattr(plugin, "_browserEdits", None)
                        if edits is not None and edits.awaitingEvent == (plugin._inputGeneration, id(args[1])):
                            edits.awaitingEvent = None
                        burst = getattr(plugin, "_officeBurst", None)
                        if (burst is not None and burst.historyAwaitingEvent
                            and burst.generation == plugin._inputGeneration and burst.obj is args[1]):
                            burst.historyAwaitingEvent = False
                    if (pending is not None and getattr(pending.sample, "unconfirmedSelection", None) is not None
                        and not getattr(pending, "pasteSent", False)):
                        pending = None  # Pre-dispatch events cannot confirm a replacement.
                    if pending is not None and args[1] is pending.obj:
                        if pending.historyDispatching:
                            pending.historyEvent = True
                        if hasattr(pending, "browserSentAt"):
                            pending.browserEventQueued = True
                    owner = weakref.ref(pending) if pending is not None else None
                    return self._previousQueue(queue, self._reportContent, func, owner, *args, **kwargs)
                sheetsGeneration = plugin._inputGeneration
                if plugin._sheetsRepeatGeneration == sheetsGeneration:
                    return self._previousQueue(queue, self._reportSheetsStatus, func, sheetsGeneration, *args, **kwargs)
        if self._webActive and queue is queueHandler.eventQueue and func is self._liveSpeech:
            try:
                if len(args) == 1 and set(kwargs) <= {"priority", "_immediate"} and webVerification.completedAction(args[0]) is not None:
                    frame = sys._getframe(1)
                    try:
                        helper = sys.modules.get("NVDAHelper")
                        owned = (helper is not None and frame.f_globals is vars(helper)
                            and frame.f_code.co_name == "nvdaControllerInternal_reportLiveRegion")
                    finally:
                        del frame
                    plugin = self._plugin() if self._plugin is not None else None
                    if owned and plugin is not None:
                        generation = plugin._inputGeneration
            except Exception:
                pass  # An optional ownership check cannot break NVDA's queue.
        if generation is not None:
            return self._previousQueue(queue, self._reportLiveRegion, func, generation, *args, **kwargs)
        return self._previousQueue(queue, func, *args, **kwargs)

    def _reportContent(self, original, owner, *args, **kwargs):
        previous = getattr(self._local, "contentOwner", NotImplemented)
        self._local.contentOwner = owner() if owner is not None else None
        try:
            return original(*args, **kwargs)
        finally:
            if previous is NotImplemented:
                del self._local.contentOwner
            else:
                self._local.contentOwner = previous

    def contentBelongsTo(self, pending):
        return getattr(self._local, "contentOwner", pending) is pending

    def _reportSheetsStatus(self, original, generation, eventName, source, data):
        original(eventName, source, data)
        plugin = self._plugin() if self._plugin is not None else None
        if plugin is not None and isinstance(data, dict) and data.get("notificationKind") != 3:
            try:
                plugin._sheetsStatusReceived(generation, source, data.get("displayString"))
            except Exception:
                pass  # An optional Sheets receipt cannot affect NVDA's native event.

    def _reportLiveRegion(self, original, generation, text, **kwargs):
        plugin = self._plugin() if self._plugin is not None else None
        if self._webActive and plugin is not None:
            try:
                if webVerification.clipboardNotification(plugin, text, generation=generation):
                    return  # NVDAHelper's original braille item is untouched.
                plugin._fastCopyReport(text, generation=generation)
            except Exception:
                pass  # A stale/busy source must never lose native feedback.
        return original(text, **kwargs)

    def webNotification(self, source, text, aborted=False):
        plugin = self._plugin() if self._plugin is not None else None
        try:
            handled = plugin is not None and webVerification.clipboardNotification(plugin, text, source=source, aborted=aborted)
            if plugin is not None and not handled and not aborted:
                handled = plugin._fastCopyReport(text, source=source)
        except Exception:
            handled = False
        if handled:
            try:
                import braille

                braille.handler.message(text)
            except Exception:
                pass  # A braille driver error must not duplicate speech.
        return handled

    def supports(self, handler):
        function = getattr(handler, "__func__", handler)
        return bool(
            self._active
            and getattr(function, "__module__", "") == "cursorManager"
            and getattr(function, "__name__", "") == "script_copyToClipboard"
            and getattr(function, "__code__", None) is not None
        )

    @contextmanager
    def observing(self, pending, handler):
        function = getattr(handler, "__func__", handler)
        previous = getattr(self._local, "context", None)
        context = CopyContext(
            pending,
            getattr(function, "__code__", None),
            getattr(getattr(api, "copyToClip", None), "__code__", None),
        )
        self._local.context = context
        try:
            yield
        finally:
            self._local.context = previous

    def confirmed(self, pending):
        context = getattr(self._local, "context", None)
        if self._active and context is not None and context.pending is pending:
            context.announced = True

    @staticmethod
    def _fromCopyScript(context):
        if context.scriptCode is None or context.apiCode is None:
            return False
        frame = sys._getframe(1)
        foundAPI = False
        try:
            for _ in range(16):
                if frame is None:
                    break
                code = frame.f_code
                if code is context.apiCode:
                    foundAPI = True
                if code is context.scriptCode:
                    return foundAPI
                # Do not mistake re-entrant GUI/event work for the script whose
                # copy is being observed. The normal script-queue frame is
                # ABOVE scriptCode and therefore never inspected here.
                if frame.f_globals.get("__name__") in ("queueHandler", "eventHandler"):
                    return False
                frame = frame.f_back
        finally:
            del frame
        return False

    def _report(self, text=None, *args, **kwargs):
        context = getattr(self._local, "context", None)
        plugin = self._plugin() if self._plugin is not None else None
        if (
            not self._active or plugin is None or context is None or args or kwargs
            or not self._fromCopyScript(context)
        ):
            return self._previous(text, *args, **kwargs)
        pending = context.pending
        if not isinstance(text, str) or not text:
            # None/empty is NVDA's explicit failure report, NEVER a duplicate
            # success. Prevent an incomplete write from later supplying a false
            # clipboard-metadata confirmation and preserve the native error.
            if pending is not None:
                plugin._cancelExpected(pending, "native-copy-failed")
            return self._previous(text)
        if not context.announced:
            try:
                if pending is not None:
                    plugin._confirmNativeCopy(pending)
            except Exception:
                pass
        if context.announced:
            self._braille(text)
            return None
        # NVDA already verified its own copy; if our independent proof/speech
        # failed, keep its original report WITHOUT a later add-on duplicate.
        if pending is not None:
            plugin._cancelExpected(pending, "native-copy-report-kept")
        return self._previous(text)

    @staticmethod
    def _braille(text):
        # Suppress only the redundant SPEECH. Preserve the native braille
        # result, including its copied-text detail, using NVDA's core catalog.
        try:
            import braille

            translate = vars(ui).get("_", getattr(builtins, "_", lambda value: value))
            braille.handler.message(translate("Copied: {text}").format(text=text))
        except Exception:
            pass

    def close(self):
        self._active = False
        self._webActive = False
        self._plugin = None
        # Never undo a wrapper another add-on installed above ours. Our passive
        # link simply delegates if it remains in that other add-on's chain.
        if getattr(ui, "reportTextCopiedToClipboard", None) is self._wrapper:
            ui.reportTextCopiedToClipboard = self._previous
        if queueHandler.queueFunction is self._queueWrapper:
            queueHandler.queueFunction = self._previousQueue
