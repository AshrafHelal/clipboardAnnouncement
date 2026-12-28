# SPDX-License-Identifier: GPL-2.0-or-later
"""Cancellable, one-shot work on NVDA's existing main-thread queue."""
from collections import deque
from dataclasses import dataclass
from threading import Event
from time import monotonic
from types import FunctionType
from typing import TYPE_CHECKING
from weakref import ref

import core
import queueHandler
import scriptHandler


if TYPE_CHECKING:
    from . import FieldFingerprint


# Repeat target: object ID, generation, session, mouse time, renderer HWND,
# native editor HWND, foreground HWND, clipboard sequence. Keep plain tuples
# on the input path; saved comparisons also use the identity prefix and suffix.
REPEAT_OBJECT = 0
REPEAT_VIEW = -4
REPEAT_NATIVE = -3
REPEAT_SEQUENCE = -1


class QueuedCall:
    def __init__(self, callback, args, kwargs):
        self._callback = callback
        self._args = args
        self._kwargs = kwargs

    def Stop(self):
        # A queued entry cannot be removed, but must release its object/range
        # references immediately and do nothing after cancellation/unload.
        self._callback = None
        self._args = ()
        self._kwargs = {}

    def run(self):
        callback, args, kwargs = self._callback, self._args, self._kwargs
        self.Stop()
        if callback is not None:
            callback(*args, **kwargs)


def callSoon(callback, *args, **kwargs):
    ticket = QueuedCall(callback, args, kwargs)
    queueHandler.queueFunction(queueHandler.eventQueue, ticket.run, _immediate=True)
    return ticket


class PasteRepeats:
    """Separate paste growth or address-history observations, never key counts."""

    # Page-only state. Presence of appendCheck fences a second late read.
    if TYPE_CHECKING:
        leadingChange: bool
        flatAppend: bool
        appendCheck: bool
        whole: FieldFingerprint

    def __init__(self, target, baseline, action):
        self.target = target
        self.baseline = baseline
        self.action = action
        self.last = monotonic()
        self.issued = self.observed = 0
        self.job = None
        self.ready = False
        self.awaitingAppend = False
        self.finishing = False
        self.combo = None
        self.options = ()
        self.started = Event()
        self.wake = Event()

    def accept(self, *, dispatching=False):
        # NVDA itself replays unbound input behind intercepted scripts. Don't
        # let an original repeat overtake an outstanding script or its proof.
        now = monotonic()
        if (not self.job or now - self.last > 0.4
            or (not dispatching and (getattr(scriptHandler, "_numIncompleteInterceptedCommandScripts", 1)
                or getattr(scriptHandler, "_numScriptsQueued", 1)))):
            return False
        self.last = now
        if (not (self.ready or self.awaitingAppend) or self.job.finished.is_set() or now >= self.job.deadline
            or self.issued - self.observed >= 64):
            # Never switch a held, already native key back to queued injection
            # mid-press. A stalled observer earns no new receipts.
            if not self.issued:
                return False
            self.stop()
            return True
        # The four seconds bound work after the LAST matching input. Expiring
        # mid-burst can replay queued V downs after Ctrl has been released.
        self.job.deadline = now + 4.0
        self.issued += 1
        self.wake.set()
        return True

    def watch(self, check, read, deliver):
        self.ready = True
        self.started.set()
        try:
            self._observe(check, read, deliver)
        finally:
            self.ready = False

    def _observe(self, check, read, deliver):
        # One cancellable reader for the burst. No polling between keys.
        misses = lastRequest = 0
        while True:
            check()
            self.wake.clear()
            request = self.issued
            if self.observed == request:
                if not self.wake.wait(0.45):
                    return
                continue
            if self.target[REPEAT_VIEW] and request != lastRequest:
                # A page can reject a group of pastes and accept the next.
                # Renew only the read budget, never the baseline or receipts.
                lastRequest = request
                misses = 0
            current = read()
            check()
            if current is None or (self.action == "paste" and current < self.baseline):
                return
            if current != self.baseline:
                self.baseline = current
                self.observed += 1
                # Only Notepad has a native editor HWND. Slow layout can
                # outlive the key burst. Allow further outstanding edits
                # while it visibly grows, capped from the last real key.
                if self.target[REPEAT_NATIVE] and self.observed < self.issued:
                    self.job.deadline = min(self.last + 12.0, monotonic() + 4.0)
                misses = 0
                callSoon(deliver, self)
                continue
            misses += 1
            if misses >= 16:
                return
            delay = min(0.05, 0.004 * misses)
            # During a renderer burst, one late edit followed by a quick
            # one can fit between two backoff reads. Keep sampling through
            # this key interval; retain the normal backoff when input stops.
            if self.target[REPEAT_VIEW] and monotonic() - self.last < 0.035:
                delay = min(delay, 0.008)
            self.wake.wait(delay)

    def stop(self):
        self.ready = self.awaitingAppend = False
        if self.job is not None:
            self.job.cancel()
            self.wake.set()


@dataclass
class BrowserEdit:
    action: str
    focus: object
    generation: int
    target: tuple | None = None
    deadline: float = 0.0


class BrowserEdits:
    """Serialize only competing edits. A timeout releases a key, never a result."""

    GAP = 0.022
    TURN_START = 0.003  # Classify callbacks near dispatch; never wait for this interval.
    # Separate a single handoff from the hard ceiling for the entire backlog.
    # Successful edits release the next command as soon as they settle.
    HANDOFF = 2 * GAP
    QUEUE_LIMIT = 9 * GAP
    OWNERSHIP = 4.0
    LIMIT = 12

    def __init__(self, plugin):
        self._host = ref(plugin)
        self.callback = getattr(scriptHandler, "_queueScriptCallback", None)
        self._scripts = set()
        self._queue = deque()
        self._ticket = None
        self._page = self.awaitingEvent = None
        self._lastContent = None

    def followsContent(self, command):
        previous = self._lastContent
        return (previous and previous[0] == id(command.obj)
                and 0 <= command.browserSentAt - previous[1] < self.GAP)

    def isEcho(self, command):
        """An unchanged-size signal just after dispatch can be the previous event's echo."""
        return (not getattr(command, "inlineContent", False) and self.followsContent(command)
                and monotonic() - command.browserSentAt < self.TURN_START)

    def route(self, script):
        if isinstance(script, FunctionType) and getattr(script, "_gate", None) is self:
            self._scripts.add(script)
        return bool(self._scripts)

    def dispatch(self, script, gesture):
        # Keep NVDA's own callback (and thus both script counters) until release.
        if isinstance(script, FunctionType) and script in self._scripts and len(self._queue) < self.LIMIT:
            host = self._host()
            edit = script._clipboardEdit
            if host and not host._terminated:
                try:
                    target = host._yieldTarget(edit)
                    if self._queue and not target:
                        head = self._queue[0][0]._clipboardEdit
                        if head.focus is edit.focus and head.generation == edit.generation == host._inputGeneration:
                            target = host._browserTarget(edit)
                    if target:
                        edit.target = target
                        edit.deadline = monotonic() + self.QUEUE_LIMIT
                        self._queue.append((script, gesture))
                except Exception:
                    target = None
                if target:
                    if len(self._queue) == 1:
                        self._pump()
                    return
        self.flush()
        if isinstance(script, FunctionType):
            self._scripts.discard(script)
        return self.callback(script, gesture)

    def _timeout(self, edit, _immediate=True):
        if not self._queue or self._queue[0][0]._clipboardEdit is not edit:
            return
        if isinstance(self._ticket, QueuedCall):
            return
        if self._ticket is not None:
            self._ticket.Stop()
            try:
                # Leave already enqueued events with their original owner.
                self._ticket = callSoon(self._pump, release=True)
            except Exception:
                self.flush()

    def _pump(self, release=False, force=False):
        self._ticket = None
        host = self._host()
        while self._queue:
            script, gesture = self._queue[0]
            edit = script._clipboardEdit
            if not release and not force and host and not host._terminated:
                try:
                    active = host._pending
                    if active and host._yieldTarget(edit) == edit.target and host._live(active):
                        now = monotonic()
                        start = getattr(active, "browserSentAt", now)
                        stop = min(edit.deadline, start + self.HANDOFF)
                        # If the baseline failed, service already queued events
                        # but don't add a handoff delay to the provider timeout.
                        if hasattr(active, "eventSource"):
                            self._ticket = callSoon(self._pump, release=True)
                            return
                        # Divide a large backlog's remaining budget fairly.
                        if len(self._queue) > 3:
                            stop = min(stop, now + (edit.deadline - now) / len(self._queue))
                        if len(getattr(active, "overlap", ())) >= 2:
                            stop = now
                        delay = round((stop - now) * 1000)
                    else:
                        delay = 0
                    if delay > 0:
                        self._ticket = core.callLater(delay, self._timeout, edit, _immediate=True)
                        if self._ticket is not None:
                            return
                except Exception:
                    pass  # Fall through to the original callback, once.
            if not self._queue or self._queue[0][0] is not script:
                return
            self._queue.popleft()
            self._scripts.discard(script)
            self.callback(script, gesture)
            if self._ticket is not None:
                return
            release = False

    def flush(self):
        if self._ticket is not None:
            self._ticket.Stop()
        self._pump(force=True)

    def previousPage(self, generation, obj):
        return self._page == (generation, id(obj))

    def retire(self, command, reason):
        # Unresolved edits do not invalidate the next command's own sample.
        # Always release through the original queue, never sleep in a script.
        if reason == "verified":
            if command.protected:
                self._lastContent = id(command.obj), monotonic()
            if getattr(command, "browserPage", False):
                self._page = command.generation, id(command.obj)
        if self._queue and self._ticket is not None:
            self._timeout(self._queue[0][0]._clipboardEdit)
