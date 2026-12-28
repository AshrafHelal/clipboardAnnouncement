# SPDX-License-Identifier: GPL-2.0-or-later
"""Small capability hints and per-command work limits; never cache user text."""

from collections import OrderedDict
from dataclasses import dataclass, field
from threading import Event
from time import monotonic
from typing import TYPE_CHECKING
import weakref

if TYPE_CHECKING:
    from . import Replacement, _RichHistory
    from .clipboardUIA import Read
    from .scheduling import PasteRepeats
    from .webVerification import WebContext


OFFICE_APPS = frozenset(("winword", "excel", "powerpnt", "outlook", "msaccess", "onenote", "mspub"))
DELAYS = (1, 9, 20, 50, 120, 300)
FOLDER_READ_BUDGET = 0.05
EDITOR_READ_BUDGET = 0.10


def appName(obj):
    return getattr(getattr(obj, "appModule", None), "appName", "").lower()


class ProviderHints:
    def __init__(self, limit=24):
        self._entries = OrderedDict()
        self._limit = limit
        self._unsupportedValue = None

    def unsupportedValue(self, obj):
        # Only the last editor, for a short burst. A missing primary always
        # gets a fresh fallback, even if this optional probe failed earlier.
        try:
            self._unsupportedValue = weakref.ref(obj), monotonic() + 1.0
        except TypeError:
            pass

    def tryValue(self, obj):
        hint = self._unsupportedValue
        return hint is None or hint[0]() is not obj or monotonic() >= hint[1]

    def get(self, obj):
        key = id(obj)
        entry = self._entries.get(key)
        if entry is None:
            return None
        reference, deadline, backend = entry
        if reference() is not obj or monotonic() > deadline:
            self._entries.pop(key, None)
            return None
        self._entries.move_to_end(key)
        return backend

    def confirmed(self, obj, backend):
        if not backend:
            return
        try:
            reference = weakref.ref(obj)
        except TypeError:
            return
        self._entries[id(obj)] = (reference, monotonic() + 15.0, backend)
        self._entries.move_to_end(id(obj))
        while len(self._entries) > self._limit:
            self._entries.popitem(last=False)

    def forget(self, obj):
        self._entries.pop(id(obj), None)
        if self._unsupportedValue is not None and self._unsupportedValue[0]() is obj:
            self._unsupportedValue = None

    def clear(self):
        self._entries.clear()
        self._unsupportedValue = None


@dataclass
class ReadBudget:
    """A slow cold call causes backoff, not loss of an already valid baseline.

    These are circuit breakers AFTER provider calls, not COM timeouts.
    Two verification reads are allowed even after an expensive cold baseline.
    """

    total: float = 0.0
    checks: int = 0
    slow: int = 0
    nextReadAt: float = 0.0

    def record(self, elapsed, folder=False, now=None):
        now = monotonic() if now is None else now
        self.total += max(0.0, elapsed)
        self.checks += 1
        threshold = FOLDER_READ_BUDGET if folder else EDITOR_READ_BUDGET
        if elapsed > threshold:
            self.slow += 1
            self.nextReadAt = now + min(0.50, max(0.08, elapsed * 2))
        elif elapsed > 0.015:
            self.nextReadAt = now + min(0.12, elapsed)
        else:
            self.nextReadAt = now

    def exhausted(self, folder=False):
        return self.checks >= 2 and (self.slow >= 3 or self.total > (0.60 if folder else 0.40))


providerHints = ProviderHints()


@dataclass
class OfficeBurst:
    action: str
    obj: object
    generation: int
    lastInput: float
    mouseTime: float
    reference: object = None
    announced: bool = False
    validated: bool = True
    repeated: bool = False
    lastCompletion: tuple | None = None
    pastes: list = field(default_factory=list)
    pasteUncertain: bool = False
    pasteContentUncertain: bool = False
    historyAwaitingEvent: bool = False


@dataclass
class InputVerification:
    action: str
    window: int
    foreground: int
    processID: int
    identity: tuple | None
    generation: int
    session: int
    mouseTime: float
    deadline: float
    sequence: int = 0
    announced: bool = False


@dataclass
class Pending:
    action: str
    obj: object
    sequence: int
    sample: object
    processID: int
    attempt: int = 0
    folder: object = None
    delays: tuple = DELAYS
    lastFolderCheck: float = 0.0
    folderWindowChecks: int = 0
    folderEventWindowStarted: float = 0.0
    folderFastReorder: bool = False
    folderMouseTime: float = 0.0
    eventChecks: int = 0
    lastCheck: float = 0.0
    ownerPIDs: frozenset = frozenset()
    generation: int = 0
    cancelled: object = field(default_factory=Event)
    budget: object = field(default_factory=ReadBudget)
    deadline: float = 0.0
    shell: object = None
    fileProof: object = None
    sourcePaths: tuple = ()
    clipboardUpdated: bool = False
    lastClipboardSequence: int = 0
    lastError: str = ""
    notificationOnly: bool = False
    historySent: bool = False
    historyDispatching: bool = False
    historyEvent: bool = False
    protected: bool = False
    protectedSent: bool = False
    sheetsSelection: tuple = None
    sheetsSelectionRequest: object = None
    sheetsStatusSources: tuple = ()
    excelScope: object = None
    excelBefore: tuple | None = None
    excelStaleKey: tuple | None = None
    excelRequest: object = None
    excelSent: bool = False
    wordCopyWindow: int = 0
    wordCopyDeadline: float = 0.0
    wordCopyWaiting: bool = False
    inputVerification: InputVerification | None = None
    nativeSelectionRequest: object = None
    nativeSelectionRetry: object = None
    nativeSelectionRetries: int = 0
    nativeSelectionRetryDue: bool = False
    folderSelectionRequest: object = None

    # Presence is significant: these attributes exist only after the owning
    # path arms them. Never add defaults (even None) or dataclass fields here.
    if TYPE_CHECKING:
        # OfficeNotifications: publication scope and individual paste receipts.
        officeMouseTime: float
        officeScope: tuple
        pasteIndependent: bool
        pasteSent: bool
        pasteProven: bool
        pasteAnnounced: bool
        pasteFailed: bool
        pasteCount: int
        pasteExpires: float
        pasteWindow: int

        # Web clipboard identity and cut completion.
        webContext: WebContext | None
        webContextRequired: bool
        webOrigin: tuple | None
        webMouseTime: float
        webRecoveryTried: bool
        webCutSent: bool
        webCutCompleted: bool
        webCutMetadataOnly: bool

        # Browser dispatch, repeated edits and replacement evidence.
        browserPage: bool
        browserSentAt: float
        browserEventQueued: bool
        browserCheckPosted: bool
        replacementCaret: bool
        replacementCaretAt: float
        eventSource: tuple[int, int, int]
        overlap: tuple[str, ...]
        lateAt: float
        lateSize: int
        lateBounds: tuple[int, int] | None
        lateSequence: int
        dispatchSequence: int
        checkMergedSize: bool
        inlineContent: bool
        repeatTarget: tuple | None
        pageRun: PasteRepeats | None
        flatAppend: bool
        insertOwner: int
        replacement: Replacement
        matchedReplacement: bool
        selectedAtTurn: bool
        selectedLeaf: int | None
        flatLeaf: tuple[int, bytes]
        resultLeaf: Read | None
        directText: bool
        checkLeafEnd: bool
        retriedLeaf: bool
        emptyPoll: Read

        protectedSize: int | None
        maskedID: int
        maskedSize: int
        maskedSequence: int
        maskedRange: tuple[int, int]
        maskedHistory: tuple[int, int, int]
        fixedRange: bool
        richHistory: _RichHistory
        missedRichJob: Read
        richRetried: bool

        # Selection, wrapper identity and transfer dialogs.
        nativeSelectionWindow: int
        nativeSelectionEventOnly: bool
        selectionWindow: int | None
        threadChild: int
        selectionSpeechChecked: bool
        transferProcess: int


def cancelPendingWork(pending: Pending, reason: str):
    """Release this command's workers before the plugin settles shared queues."""
    if hasattr(pending, "richHistory"):
        pending.richHistory.stop()
    if pending.inputVerification is not None and reason in ("application-aborted", "native-web-report-kept"):
        pending.inputVerification.announced = True
    pending.cancelled.set()
    if hasattr(pending, "emptyPoll"):
        pending.emptyPoll.cancel()
    if pending.sheetsSelectionRequest is not None:
        pending.sheetsSelectionRequest.cancel()
    if pending.excelRequest is not None:
        pending.excelRequest.cancel()
    if pending.nativeSelectionRequest is not None:
        nativeJob, pending.nativeSelectionRequest = pending.nativeSelectionRequest, None
        nativeJob.cancel()
    if pending.nativeSelectionRetry is not None:
        pending.nativeSelectionRetry.Stop()
        pending.nativeSelectionRetry = None
    if pending.folderSelectionRequest is not None:
        pending.folderSelectionRequest.cancel()
    if reason in ("application-aborted", "paste-script-error") and hasattr(pending, "pasteFailed"):
        pending.pasteFailed = True
    if reason in ("unverified", "read-budget"):
        providerHints.forget(pending.obj)
