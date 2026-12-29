# SPDX-License-Identifier: GPL-2.0-or-later
"""Identical replacements, inverse transitions and short-lived field fingerprints."""

from dataclasses import dataclass
from hashlib import blake2b
from time import monotonic
from typing import NamedTuple

import api

from . import clipboardUIA
from . import webVerification
from . import uiaVerification
from .webVerification import _cachedProperty as _cachedNVDAProperty
from .verificationPolicy import appName
from .scheduling import REPEAT_SEQUENCE, BrowserEdits, callSoon
from .officeNotifications import OFFICE_CONFIRMATION_WINDOW, OFFICE_BURST_GAP
from .editContext import (
    BROWSER_APPS, CLIPBOARD_UPDATE_ACTIONS, EDIT_ACTIONS, SAMPLE_SIZE, SUCCESS, _browserField,
    _clipboardInUse, _embeddedChromium, _horizontalNavigation, _nativeChromeField, _nativeSelectForeground, _rendererFocused,
    _user32, canRead, clipboardHasText, clipboardState, inputHelpActive,
)
from .textVerification import Snapshot, ia2CheapSnapshot


def _historyStep(action, undo, redo):
    """Only a verified whole-field replacement can extend the chain."""
    if action == "undo":
        return max(0, undo - 1), redo + 1
    return undo + 1, max(0, redo - 1) if action == "redo" else 0


@dataclass
class FieldFingerprint:
    """A short-lived digest and optional offsets, never text or an editor reference."""
    WINDOW = 60.0
    sequence: int
    owner: int
    target: tuple
    expires: float
    value: tuple | None = None
    inserted: bool = False
    flatSelection: bool = False
    lastReplacement: str = ""
    copiedLeaf: tuple | None = None
    undoDepth: int = 0
    redoDepth: int = 0
    selectedAtCopy: bool = False
    partialCut: tuple | None = None
    restoredCut: tuple[int, float] | None = None

    def remember(self, action):
        """Count only whole-field replacements of this exact publication."""
        self.lastReplacement = action
        self.undoDepth, self.redoDepth = _historyStep(action, self.undoDepth, self.redoDepth)

    @classmethod
    def start(cls, pending, sequence, owner):
        return cls(sequence, owner, cls.identity(pending), monotonic() + cls.WINDOW)

    @staticmethod
    def identity(pending):
        return pending.processID, pending.obj.windowHandle, pending.obj.IA2UniqueID, pending.officeMouseTime

    def matches(self, pending, sequence):
        return (self.sequence == sequence and self.target == self.identity(pending)
                and monotonic() <= self.expires and not _clipboardInUse()
                and clipboardState() == (sequence, 1, self.owner))

    def sameField(self, pending, mouse):
        obj = pending.obj
        return self.target[2] and self.target == (
            pending.processID, obj.windowHandle, _cachedNVDAProperty(obj, "IA2UniqueID"), mouse,
        )

    def isFlatText(self, role):
        length, digest, paragraph = self.value
        return ((role in (42, 46) or role == 20 and self.copiedLeaf is not None) and not paragraph and length > 0
                and (length > 1 or digest not in webVerification.EMPTY_MARKERS
                     and digest != blake2b("\ufffc".encode("utf-8")).digest()))

    def copied(self, result, original=None):
        # Completion callback: the worker publishes to this request only.
        if not result.cancelled() and (data := result.result()):
            value, role = data[:2]
            if len(data) == 4:
                # Never lend a partial Cut to a whole-field or append proof.
                self.partialCut = value, data[3]
                return
            if len(data) == 3 and data[2]:
                key, offset = data[2]
                self.copiedLeaf = key, offset if value == original else None
            self.value = value
            self.flatSelection = self.isFlatText(role)
            self.inserted = bool(original and role in (42, 46) and self.value == original)


# A command may request a comparison, never an announcement. A restored
# selection and a collapsed insertion permit opposite history directions.
_FOLLOW = {
    "selectAll": ("copy", "cut", "paste", "undo"),
    "selectForCopy": ("copy",),
    "copy": ("copy", "cut", "paste", "undo"),
    "cut": ("cut", "undo"),
    "paste": ("cut", "undo", "redo"),
    "undo": ("copy", "cut", "paste", "undo", "redo"),
    "redo": ("cut", "undo", "redo"),
    "restored": ("copy", "cut", "paste", "undo"),
    "recovered": ("copy", "cut", "paste", "undo"),
    "moved": ("undo",),
    "retry": ("undo",),
}


class _MaskedSelection(NamedTuple):
    """No text, provider, or editor reference survives a protected operation."""
    target: int
    generation: int
    mouse: float
    sequence: int
    deadline: float
    action: str
    identity: int | None
    partial: tuple | None
    history: tuple[int, int, int] = (0, 0, 0)


class Replacement(NamedTuple):
    obj: object
    generation: int
    mouse: float
    expires: float
    action: str
    sequence: int
    job: object = None
    owner: int = 0
    fingerprint: FieldFingerprint | None = None
    leaf: object = None
    directText: bool = False

    def current(self, obj, generation, mouse):
        return (self.obj is obj and self.mouse == mouse and monotonic() <= self.expires
                and generation in (self.generation, self.generation + 1))

    def follows(self, action):
        return bool(self.owner) if action == "selectAll" else action in _FOLLOW.get(self.action, ())

    def source(self):
        if self.fingerprint and self.fingerprint.partialCut and self.action in ("copy", "paste", "undo", "redo"):
            return self.fingerprint.partialCut[0]
        return self.fingerprint.value if self.fingerprint else None

    def textLeaf(self):
        """Only an ID already obtained before dispatch; never wait for a worker."""
        if self.action == "copy" and self.fingerprint and self.fingerprint.copiedLeaf:
            return self.fingerprint.copiedLeaf[0]
        if self.leaf and self.leaf.finished.is_set() and not self.leaf.result.cancelled():
            return self.leaf.result.result()

    def disarm(self, action, generation):
        append = (action == "paste" and self.action in ("paste", "redo", "append")
                  or action == "undo" and self.action in ("append", "recovered"))
        return self._replace(action="append" if append else "filled", generation=generation)

    def confirms(self, pending):
        return monotonic() <= self.expires and self.fingerprint.matches(pending, self.sequence)


def _replacementReady(pending):
    # Late handoffs still require a content notification.
    return getattr(pending, "browserEventQueued", False) or getattr(pending, "browserCheckPosted", False)


def _replacementWindow(pending, window):
    # Attribute a queued caret to its arrival, not to when NVDA got a turn.
    # It cannot extend the command beyond the existing queue ceiling.
    arrival = getattr(pending, "replacementCaretAt", None)
    if arrival is not None and 0 <= arrival - pending.browserSentAt <= window:
        return BrowserEdits.QUEUE_LIMIT
    # A busy turn can postpone NVDA's caret. An earlier WinEvent or
    # matching range dates the transition, but cannot replace that caret.
    clock = getattr(pending, "caretClock", None)
    if (clock and arrival is not None and arrival > pending.browserSentAt + window
        and not getattr(pending, "overlap", ()) and isinstance(pending.sample.local, tuple)
        and not pending.replacement.fingerprint.copiedLeaf):
        if any(t is not None and 0 <= t - pending.browserSentAt <= window for t in (clock.caretAt, clock.rangeAt)):
            return BrowserEdits.QUEUE_LIMIT
    return window


class _IA2History(NamedTuple):
    """One inverse transition in a flat IA2 field or a single paragraph."""
    obj: object
    mouse: float
    expires: float
    direction: str
    target: tuple
    sequence: int
    length: int
    local: tuple
    selected: tuple
    group: bytes | None = None
    renderer: bool = False
    largeCopy: FieldFingerprint | None = None

    @classmethod
    def fromPaste(cls, p, copied=None):
        sample = p.sample
        length = sample.document.length
        if not getattr(p, "pasteSent", False) or not p.pasteIndependent or p.lastError:
            return None
        target, sequence = p.ia2Origin
        # A complete digest or a separate whole-field copy receipt is required.
        group = None
        largeCopy = None
        if isinstance(sample.document.digest, webVerification.GroupedText):
            line = sample.document.digest
            if not line.extent or line.field != target[1:] or sample.pasteSelection != ("paragraph", *line.extent[1]):
                return None
            length, group = line.extent[0], line.digest
        elif length > webVerification.FIELD_LIMIT:
            if (not copied or copied[:2] != (id(p.obj), p.generation - 1)
                or sample.pasteSelection != ("ia2", 0, length) or not sample.local or not sample.local[1]
                or not copied[2].selectedAtCopy or not copied[2].matches(p, sequence)):
                return None
            largeCopy = copied[2]
        elif (not 0 < length or not sample.local
              or sample.local[0] != ((0, max(length, SAMPLE_SIZE)),) or not sample.local[1]):
            return None
        history = cls(p.obj, p.officeMouseTime, p.deadline, "undo", target, sequence,
                      length, sample.local or (), sample.pasteSelection[1:], group, largeCopy=largeCopy)
        return history if history.current(p.obj, p.officeMouseTime) else None

    def current(self, obj, mouse):
        return (obj is self.obj is api.getFocusObject() and self.mouse == mouse and monotonic() <= self.expires
                and self.sequence and self.sequence == _user32.GetClipboardSequenceNumber()
                and self.target[2] and self.target == (obj.processID, obj.windowHandle, _cachedNVDAProperty(obj, "IA2UniqueID"))
                and (_rendererFocused(obj.windowHandle, _user32.GetForegroundWindow()) if self.renderer
                     else _nativeSelectForeground(obj, obj.windowHandle, obj.processID)))

    def baseline(self, p, mouse):
        if self.group or self.direction != p.action or not self.current(p.obj, mouse) or not canRead(p.obj):
            return None
        # Use the same bounded worker as Paste, including both endpoints.
        # Compound TextInfo selection walks are unnecessary even for a combo.
        try:
            source = (1, self.local[1], False) if self.length == 1 else None
            sample = ia2CheapSnapshot(p.obj, p.action, self.local[0], replacement=source)
        except TimeoutError:
            raise  # Do not enter a busy provider again before delivery.
        except Exception:
            return None
        end = (self.selected[1],) * 2
        start, finish = (end, self.selected) if p.action == "undo" else (self.selected, end)
        if (sample and sample.document.length == self.length and sample.local == self.local
            and sample.bounds == start):
            p.ia2History = self
            sample.expectedBounds = finish
            if self.largeCopy:
                p.largeCopy = self.largeCopy
                if not self.renderer:
                    p.inverseStart = monotonic()
            return sample
        if self.renderer or self.largeCopy:
            # Keep the fresh ordinary comparison; never read a second baseline.
            return sample


class EditVerification:
    """One lifecycle for native range proofs and renderer fingerprints.

    Only a dispatched command can consume a comparison. Input and focus
    callbacks may invalidate it but never read text or verify an edit.
    """

    def _editorReader(self):
        if self._repeatReader is None:
            self._repeatReader = clipboardUIA.Reader(clipboardUIA.msaaClient)
        return self._repeatReader

    def _publicationReader(self):
        """The repeat observer can still own the editor reader. Never wait for it."""
        if self._copyReader is None:
            self._copyReader = clipboardUIA.Reader(clipboardUIA.msaaClient)
        return self._copyReader

    def _resetProof(self):
        self._replacement = self._fieldFingerprint = self._barHistory = None
        self._ia2Copy = None
        self._emptyCut = None
        self._cutSource = None
        self._maskedSelection = None
        self._touchSelection = None

    def _proofInput(self, action, focus, gesture, app):
        stamp = self._fieldFingerprint
        if stamp and (
            inputHelpActive() or getattr(focus, "sleepMode", False)
            or action is None and (getattr(gesture, "isCharacter", False)
                                   or getattr(gesture, "vkCode", None) in (8, 13, 46))
        ):
            stamp.lastReplacement = ""
            stamp.undoDepth = stamp.redoDepth = 0
        if self._cutSource:
            field, cut = self._cutSource
            if (field != id(focus) or inputHelpActive() or getattr(focus, "sleepMode", False)
                    or monotonic() > cut.expires or cut.target[3] != self._officeMouseTime()
                    or action not in ("undo", "redo") and not (
                        action is None and _horizontalNavigation(gesture, getattr(gesture, "vkCode", None)))):
                self._cutSource = None
        held, bar = self._replacement, self._barHistory
        if not (held or bar):
            return
        if inputHelpActive() or getattr(focus, "sleepMode", False):
            self._replacement = self._barHistory = None
            return
        if bar and (action not in EDIT_ACTIONS or bar[0] is not focus):
            self._barHistory = None
        if not held or action in SUCCESS:
            return
        self._replacement = None
        run = self._pasteRepeats
        if (self._terminated or self._pending is not None or run and run.issued
            or held.generation != self._inputGeneration or held.fingerprint is not self._fieldFingerprint
            or not held.source() or not held.current(focus, self._inputGeneration, self._officeMouseTime())):
            return
        # Plain horizontal navigation can reposition the insertion caret.
        # Carry only eligibility for a fresh Undo comparison, never extend
        # the deadline or treat a movement event as an editing result.
        vk = getattr(gesture, "vkCode", None)
        if (held.action in ("paste", "redo", "moved") and held.fingerprint.flatSelection
            and _horizontalNavigation(gesture, vk)
            and (gesture.script is None or getattr(gesture.script, "__module__", None) == "editableText"
                 and getattr(gesture.script, "__name__", None) in ("script_caret_moveByCharacter", "script_caret_moveByLine"))):
            self._replacement = held._replace(action="moved", generation=held.generation + 1)
        # One retry for an unbound desktop shortcut. No prior receipt survives.
        elif (held.action == "paste" and vk == ord("D") and "kb:control+d" in gesture.identifiers
              and gesture.script is None and app and app not in BROWSER_APPS):
            self._replacement = held._replace(action="retry", generation=held.generation + 1)

    def _takeProof(self, action, obj, editor, generation, private):
        """Consume one-shot evidence before cancelling the preceding command."""
        held, self._replacement = self._replacement, None
        selected, self._maskedSelection = self._maskedSelection, None
        emptyCut, self._emptyCut = getattr(self, "_emptyCut", None), None
        if (private and action == "copy" and selected and selected.target == id(obj)
            and selected.generation == generation - 1 and selected.action == "selectAll"):
            # A blocked copy does not consume the selection. A publication
            # changes the sequence and invalidates it at the next comparison.
            self._maskedSelection = selected._replace(generation=generation)
        if action not in ("undo", "redo") or (editor is not obj and not isinstance(self._barHistory, _IA2History)):
            self._barHistory = None
        return held, selected, emptyCut

    def _beginProof(self, held, action, obj, editor, generation, mouse, attempt, tail):
        # The previous command has expired, not necessarily its fingerprint.
        # Only re-arm a new Paste comparison; matchReplacement must still see
        # the exact whole selection before dispatch and the new result after.
        if (held and action == "paste" and held.action in ("selectAll", "copy")
            and held.obj is editor is obj is api.getFocusObject() and held.mouse == mouse
            and held.generation in (generation, generation - 1) and monotonic() > held.expires
            and held.fingerprint is self._fieldFingerprint and held.source()
            and monotonic() <= held.fingerprint.expires and held.sequence == _user32.GetClipboardSequenceNumber()
            and held.fingerprint.target == (obj.processID, obj.windowHandle, obj.IA2UniqueID, mouse)):
            held = held._replace(expires=min(held.fingerprint.expires, monotonic() + BrowserEdits.OWNERSHIP))
        if not held or not held.current(obj, generation, mouse):
            return None, False
        if editor is not obj or action not in EDIT_ACTIONS or not held.owner:
            return held, False
        self._replacement = held.disarm(action, generation)
        if not held.source() or held.fingerprint is not self._fieldFingerprint or held.fingerprint.partialCut:
            return held, False
        # A delayed result is attributable only before dispatch of its inverse.
        late = bool(tail and tail.obj is obj and tail.generation + 1 == generation
                    and tail.officeMouseTime == mouse and not tail.protected and not tail.lastError
                    and tail.budget.checks >= 2 and _replacementReady(tail)
                    and getattr(tail, "pasteIndependent", True) and (tail.historySent or getattr(tail, "pasteSent", False))
                    and hasattr(tail, "browserSentAt") and monotonic() - tail.browserSentAt >= OFFICE_BURST_GAP
                    and held.action in ("filled", "retry") and held.generation == tail.generation
                    and getattr(tail, "replacement", None) and tail.replacement.fingerprint is held.fingerprint
                    and (tail.action, action) in (("paste", "undo"), ("undo", "paste")) and held.confirms(tail))
        if late:
            held = held._replace(action=tail.action)
        if (action == "undo" and attempt and attempt.obj is obj and getattr(attempt, "pasteIndependent", False)
            and attempt.pasteSent and not attempt.lastError and attempt.budget.checks >= 2
            and attempt.generation == held.generation and getattr(attempt, "replacement", None)
            and attempt.replacement.fingerprint is held.fingerprint
            and attempt.sample.expectedBounds == (held.source()[0],) * 2
            and attempt.sample.bounds == (0, held.source()[0])):
            self._replacement = self._replacement._replace(action="restored")
        return held, late

    def _bindHistoryRange(self, pending, bar, editor, mouse):
        """Validate the inverse range against the current grouped or native document."""
        action, obj, sample = pending.action, pending.obj, pending.sample
        if (isinstance(bar, _IA2History) and bar.group and not pending.protected and editor is None
            and action == bar.direction and isinstance(sample, Snapshot) and sample.document
            and isinstance(sample.document.digest, webVerification.GroupedText)):
            # Reuse the complete capture; a separate flat read would see
            # only the marker and add a provider round trip before delivery.
            line = sample.document.digest
            end = (bar.selected[1],) * 2
            start, finish = (end, bar.selected) if action == "undo" else (bar.selected, end)
            if (line.field == bar.target[1:] and line.digest == bar.group and line.extent == (bar.length, start)
                and bar.current(obj, mouse)):
                pending.ia2History = bar
                sample.expectedBounds = finish
        elif not isinstance(bar, _IA2History) and editor is obj and isinstance(sample, Snapshot):
            owner, pointer, expires, direction, document, selected = bar
            if (obj is owner and mouse == pointer and monotonic() <= expires and direction == action
                and sample.document == document and _nativeChromeField(obj)
                and uiaVerification.identicalReplacement(obj, selected, restored=action == "redo")):
                sample.mode, sample.pasteSelection = action, selected

    def _rebindSelection(self, pending, generation, editor, mouse):
        """On return to a field, match the new full selection, never the old child or caret."""
        obj, sample, saved = pending.obj, pending.sample, self._fieldFingerprint
        if (not saved or not saved.value or pending.protected or editor is not obj
            or obj is not api.getFocusObject() or not isinstance(sample, Snapshot)):
            return
        length, digest, paragraph = saved.value
        if paragraph:
            # Only the next Paste may rebind a fully restored Cut/Undo line.
            origin, local = saved.restoredCut, sample.local
            if (not origin or origin[0] not in (generation - 1, generation) or monotonic() > origin[1]
                or not sample.document or sample.document.backend != "ia2" or sample.document.length != 1
                or not isinstance(local, webVerification.LocalSample) or not local.paragraph or not local.selected
                or local.runs or local.emptyLine() or not clipboardHasText()):
                return
        elif not saved.flatSelection or sample.unconfirmedSelection != ("ia2", 0, length):
            return
        if (0 < length <= webVerification.FIELD_LIMIT and digest and saved.sameField(pending, mouse)
            and saved.sequence and saved.owner and monotonic() <= saved.expires
            and saved.sequence == _user32.GetClipboardSequenceNumber() and not _clipboardInUse()
            and sample.matchReplacement(saved.value, "paste")):
            if paragraph:
                sample.local.obj = obj
            pending.replacement = Replacement(
                obj, generation, mouse, min(saved.expires, monotonic() + BrowserEdits.OWNERSHIP),
                "reselected", saved.sequence, owner=saved.owner, fingerprint=saved,
            )

    def _selectedSource(self, pending, held, editor, mouse):
        """Resolve a missing Paste source after Select All or a busy Copy worker."""
        obj, sample = pending.obj, pending.sample
        copiedAll = (held.action == "copy" and held.fingerprint and held.fingerprint is self._fieldFingerprint
                     and held.fingerprint.selectedAtCopy and not pending.protected
                     and editor is obj is api.getFocusObject() and isinstance(sample, Snapshot)
                     and sample.document and sample.unconfirmedSelection == ("ia2", 0, sample.document.length)
                     and held.fingerprint.sameField(pending, mouse))
        if copiedAll:
            source = held.source()  # The worker may have finished during capture.
            if source:
                return held, source
            # A large field cannot supply a full digest. Keep the verified
            # Select All -> Copy publication only for the immediately following Paste.
            if (sample.largeSelectionEnd() and sample.bounds == (0, sample.document.length)
                and held.generation + 1 == pending.generation and held.sequence
                and held.owner == pending.processID and held.fingerprint.sequence == held.sequence):
                pending.largeCopy = held.fingerprint
        if (held.action != "selectAll" and not copiedAll or pending.protected
            or editor is not obj or obj is not api.getFocusObject() or not isinstance(sample, Snapshot)
            or not sample.document or sample.document.backend != "ia2" or not getattr(obj, "IA2UniqueID", None)
            or held.sequence != _user32.GetClipboardSequenceNumber() or _clipboardInUse()):
            return held, None
        local, length = sample.local, sample.document.length
        if (isinstance(local, tuple) and local[1] and sample.bounds == (0, length)
            and 0 < length <= webVerification.FIELD_LIMIT and local[0] == ((0, max(SAMPLE_SIZE, length)),)
            and local[1] not in webVerification.EMPTY_MARKERS):
            source = length, local[1], False
        elif (held.action == "selectAll" and length == 1 and isinstance(local, webVerification.LocalSample)
              and local.paragraph and local.selected and local.extent and not local.runs
              and local.digest and not local.emptyLine() and 0 < local.extent[0] <= webVerification.FIELD_LIMIT
              and local.extent[1] == (0, local.extent[0])):
            # Select All proved the whole field, not a one-character root marker.
            source = local.extent[0], local.digest, True
        else:
            return held, None
        sequence, available, owner = clipboardState()
        if not sequence or sequence != held.sequence or not available or not owner or (copiedAll and owner != held.owner):
            return held, None
        if source[2]:
            local.obj = obj  # Recheck the current paragraph even if its wrapper is replaced.
        stamp = FieldFingerprint(sequence, owner, (pending.processID, obj.windowHandle, obj.IA2UniqueID, mouse),
                                 held.expires, source, flatSelection=not source[2])
        held = held._replace(owner=owner, fingerprint=stamp, action="reselected" if copiedAll else held.action)
        self._fieldFingerprint = stamp
        return held, source

    def _bindProof(self, pending, held, source, generation, editor, mouse):
        action, obj, sample = pending.action, pending.obj, pending.sample
        # A failed Redo or navigation can retire the short edit chain after
        # Cut. Rebind only an empty baseline to the original publication.
        if action == "undo" and self._cutSource:
            field, cut = self._cutSource
            self._cutSource = None
            if (not held or held.action != "cut") and (
                field == id(obj) and editor is obj is api.getFocusObject() and not pending.protected
                and isinstance(sample, Snapshot) and sample.emptySource()
                and cut.target == (pending.processID, obj.windowHandle, getattr(obj, "IA2UniqueID", None), mouse)
                and monotonic() <= cut.expires and cut.sequence == _user32.GetClipboardSequenceNumber()
            ):
                pending.replacement = Replacement(obj, generation, mouse, cut.expires, "cut", cut.sequence, owner=cut.owner)
                return
        bar = self._barHistory
        if bar:
            self._bindHistoryRange(pending, bar, editor, mouse)
        if not held:
            if action == "paste":
                self._rebindSelection(pending, generation, editor, mouse)
            return
        if action == "paste" and not source:
            held, source = self._selectedSource(pending, held, editor, mouse)
        if action == "selectAll" or action in CLIPBOARD_UPDATE_ACTIONS and pending.sequence == held.sequence:
            pending.replacement = held
            if action == "cut" and isinstance(sample, Snapshot) and (held.action == "cut" or (
                held.action != "selectAll" and held.fingerprint is self._fieldFingerprint and held.source()
            )):
                self._replacement = held._replace(generation=generation)
        elif action == "undo" and held.action == "cut" and editor is obj:
            pending.replacement = held
        elif source and isinstance(sample, Snapshot):
            if held.fingerprint.partialCut:
                # Only the next replacement or its exact inverse is eligible.
                # Undo must restore both offsets, not just any selection.
                selected = held.fingerprint.partialCut[1]
                if (held.fingerprint is self._fieldFingerprint
                    and (action == "paste" and held.action in ("copy", "undo")
                         or action == "undo" and held.action in ("paste", "redo")
                         or action == "redo" and held.action == "undo")
                    and sample.matchReplacement(source, action, selected=selected)):
                    pending.replacement = held
                return
            # One Undo may remove a group of appends and restore a selection,
            # or stop at a caret. Only the new full-field sample decides.
            extent = getattr(sample.local, "extent", None)
            bounds = extent[1] if extent else sample.bounds
            restored = (action == "undo" and (held.action in ("copy", "undo", "restored", "selectAll")
                        or held.action == "recovered" and bounds == (0, source[0]))
                        or action == "redo" and held.action in ("paste", "redo"))
            if sample.matchReplacement(source, action, restored=restored, moved=held.action == "moved"):
                self._bindExactRange(pending, held, restored)
        elif source and sample is None and held.fingerprint is self._fieldFingerprint:
            self._fieldFingerprint = None

    def _bindExactRange(self, pending, held, restored):
        """Freeze structure and direction before dispatch. A range is not an edit."""
        action, stamp = pending.action, held.fingerprint
        if restored:
            if action == "undo":
                self._replacement = held._replace(action="restored", generation=pending.generation)
            else:
                pending.replacement = held
            pending.restoredSource = stamp
            pending.selectedLeaf = held.textLeaf()
            if action == "undo" and held.action == "copy" and pending.selectedLeaf and stamp.copiedLeaf[1] == 0:
                pending.checkLeafEnd = True
            return
        pending.replacement = held
        if stamp.value[2]:
            return
        if action == "paste" and held.action in ("selectAll", "copy", "undo"):
            key = held.textLeaf()
            if key:
                pending.flatLeaf = key, stamp.value[1]
        # A flat IA2 range can match the complete insertion even when the
        # cached role and the editor's own caret notification are absent.
        if (action == "paste" and held.action == "selectAll" and stamp is self._fieldFingerprint
            and stamp.inserted and not stamp.flatSelection):
            stamp.flatSelection = stamp.value[0] > 1 or stamp.isFlatText(_cachedNVDAProperty(pending.obj, "IAccessibleRole"))
        if (stamp.flatSelection and (stamp.inserted or stamp.copiedLeaf)
            and held.action in ("copy", "selectAll", "paste", "undo", "redo")
            and (held.directText or stamp.inserted and stamp.value[0] > 1 or held.textLeaf())):
            pending.directText = True

    def _observeSelectedSource(self, pending, sample):
        """Allow a later comparison only if the exact source survived a renderer turn."""
        held = getattr(pending, "replacement", None)
        source = held and held.source()
        if (not source or held.action not in ("copy", "selectAll", "undo")
            or not getattr(pending, "pasteIndependent", False) or not getattr(pending, "pasteSent", False)
            or pending.lastError
            or held.fingerprint is not self._fieldFingerprint or not hasattr(pending, "browserSentAt")):
            return
        length, _, paragraph = source
        if (sample.bounds == (0, length) and sample.expectedBounds == (length, length)
            and (paragraph or getattr(pending, "directText", False))
            and pending.officeMouseTime == self._officeMouseTime()
            and BrowserEdits.GAP <= monotonic() - pending.browserSentAt <= 4 * BrowserEdits.GAP
            and held.confirms(pending)):
            pending.selectedAtTurn = True

    def _replacementSignal(self, pending):
        held = pending.replacement
        partial = held.fingerprint and held.fingerprint.partialCut
        if partial:
            if (held.fingerprint is not self._fieldFingerprint or pending.protected or pending.lastError
                or getattr(pending, "overlap", ()) or pending.officeMouseTime != self._officeMouseTime()):
                return False
            if (_replacementReady(pending) or monotonic() - pending.browserSentAt
                <= _replacementWindow(pending, 2 * BrowserEdits.HANDOFF)):
                return True
        if held.action == "reselected" and (
            held.fingerprint is not self._fieldFingerprint or pending.lastError or getattr(pending, "overlap", ())
            or pending.officeMouseTime != self._officeMouseTime()
        ):
            return False
        if _replacementReady(pending):
            return True
        # Chromium can report only a caret transition on an identical paste
        # or its inverse. Infer it only on the current, exact whole-field
        # comparison. A page that mimics that transition remains ambiguous.
        local = pending.sample.local
        if isinstance(local, webVerification.LocalSample) and local.paragraph:
            # The root marker can stay unchanged. Compare the whole
            # paragraph on both sides, never a leaf or placeholder.
            source = held.source()
            if (not source or not source[2] or local.obj is not pending.obj
                or local.extent != (source[0], pending.sample.expectedBounds) or local.digest != source[1]
                or local.emptyLine() or source[0] == 1 and local.digest == blake2b(repr((1, "\u200b")).encode()).digest()):
                return False
        elif not partial and not (held.fingerprint and held.fingerprint.flatSelection and (
            getattr(pending, "replacementCaret", False) or getattr(pending, "directText", False)
            or isinstance(local, tuple) and pending.sample.queuedLeaf
        )):
            return False
        elif pending.sample.singleLeaf:
            # A regular one-character editor can have a text child. Require
            # the same complete flat IA2 character, not a placeholder.
            source = held.source()
            if (not source or source[0] != 1 or source[2] or source[1] in webVerification.EMPTY_MARKERS
                or local != (((0, SAMPLE_SIZE),), source[1])):
                return False
        if (pending.lastError or pending.protected or held.fingerprint is not self._fieldFingerprint
            or held.action not in ("copy", "selectAll", "reselected", "paste", "undo", "redo", "moved")
            or pending.officeMouseTime != self._officeMouseTime()):
            return False
        window = (4 if getattr(pending, "selectedAtTurn", False) else 2) * BrowserEdits.HANDOFF
        elapsed = monotonic() - pending.browserSentAt
        flat = isinstance(local, tuple)
        if (not partial and elapsed <= _replacementWindow(pending, window)
            and (not flat or getattr(pending, "replacementCaret", False) or getattr(pending, "directText", False))):
            return True
        if flat:
            # A direct child can be the only source of the caret event after
            # a paste from another field. Check its ID and the root endpoints.
            local = pending.sample
            length = held.source()[0]
        elif isinstance(local, webVerification.LocalSample) and local.paragraph and not local.runs:
            length = local.extent[0]
        else:
            return False
        if elapsed > BrowserEdits.QUEUE_LIMIT or getattr(pending, "overlap", ()) or not local.queuedLeaf:
            return False
        # Never wait for the child ID:
        # the normal verifier must still confirm the exact range and digest.
        hwnd, key, arrival = local.queuedLeaf
        if hwnd != pending.obj.windowHandle or arrival < pending.browserSentAt:
            return False
        if arrival - pending.browserSentAt > window:
            # A delayed NVDA child event must match both the WinEvent and
            # the live leaf read below. Never infer a child from the root.
            clock = getattr(pending, "caretClock", None)
            event = clock and clock.childCaret
            if not event or key != event[0] or not 0 <= event[1] - pending.browserSentAt <= window:
                return False
        if local.leafCheck is None:
            reader = self._editorReader()
            if getattr(pending, "pageRun", None) and pending.action == "paste":
                reader = self._publicationReader()
            options = {"bounds": pending.sample.expectedBounds} if partial else {}
            local.leafCheck = webVerification.selectedLeaf(
                pending.obj, reader, length, collapsed=pending.action != "undo", **options,
            ) or False
            if local.leafCheck and not local.leafCheck.result.done():
                # The next scheduled poll can fall outside the queue limit.
                def ready(future):
                    if (not future.cancelled() and future.result() == key and self._live(pending)
                        and monotonic() - pending.browserSentAt <= BrowserEdits.QUEUE_LIMIT):
                        callSoon(self._check, pending, True)

                local.leafCheck.result.add_done_callback(ready)
        job = local.leafCheck
        return bool(job and job.result.done() and not job.result.cancelled() and job.result.result() == key)

    def _restoredLeaf(self, pending, target):
        """Compare the exact selected child after history, without blocking the input queue."""
        sample = pending.sample
        content = getattr(pending, "browserEventQueued", False)
        activeEnd = (getattr(pending, "checkLeafEnd", False) and pending.historySent and not pending.lastError
                     and not pending.protected and pending.officeMouseTime == self._officeMouseTime()
                     and hasattr(pending, "browserSentAt") and monotonic() - pending.browserSentAt <= 4 * BrowserEdits.GAP)
        if not (content or activeEnd):
            return False
        length = pending.restoredSource.value[0]
        redo = pending.action == "redo"
        if (target is not pending.obj or target is not api.getFocusObject() or pending.generation != self._inputGeneration
            or not pending.historySent or sample.mode != "restored" or not self._replacement
            or self._replacement.fingerprint is not pending.restoredSource or pending.restoredSource is not self._fieldFingerprint
            or sample.bounds != (length if redo else 0, length) or not self._replacement.confirms(pending)):
            return False
        if not getattr(pending, "resultLeaf", None):
            pending.resultLeaf = webVerification.selectedLeaf(
                target, self._editorReader(), length, collapsed=redo, withCaret=activeEnd,
            )
            if activeEnd and pending.resultLeaf:
                # The next regular poll may fall outside the attribution window.
                # Wake the normal verifier only for a possible direction change.
                def ready(future):
                    if (not future.cancelled() and future.result() == (pending.selectedLeaf, length)
                        and self._live(pending)):
                        callSoon(self._check, pending, True)

                pending.resultLeaf.result.add_done_callback(ready)
        job = pending.resultLeaf
        if not job or not job.result.done() or job.result.cancelled():
            return False
        result = job.result.result()
        current, offset = result if isinstance(result, tuple) else (result, None)
        if current and content and current != pending.selectedLeaf:
            return True
        if activeEnd and current == pending.selectedLeaf and offset == length:
            return True
        if activeEnd and not content and not getattr(pending, "retriedLeaf", False):
            # The renderer may not have processed Undo at the first poll.
            pending.retriedLeaf = True
            del pending.resultLeaf
        return False

    def _sameHistoryRange(self, pending, target):
        # Some IA2 providers expose neither an event nor an endpoint change
        # between two identical replacements. Spend one known step only.
        stamp = getattr(pending, "restoredSource", None)
        if (not stamp or stamp is not self._fieldFingerprint or not stamp.value
            or not pending.historySent or pending.lastError or pending.protected
            or not stamp.lastReplacement or pending.sample.mode != "restored"
            or target is not pending.obj or target is not api.getFocusObject()
            or pending.generation != self._inputGeneration or not pending.budget.checks):
            return False
        undo = pending.action == "undo"
        length = stamp.value[0]
        held = self._replacement
        return bool((stamp.undoDepth if undo else stamp.redoDepth)
                    and pending.sample.bounds == (0 if undo else length, length)
                    and held and held.fingerprint is stamp and held.confirms(pending))

    def _matchesProof(self, pending, target):
        held = getattr(pending, "replacement", None)
        sample = pending.sample
        clock = getattr(pending, "caretClock", None)
        if clock:
            # A fast Undo can restore the range before the hook is installed.
            # Discard its time on any missing or contradictory comparison.
            if target is not pending.obj or sample.bounds != sample.expectedBounds:
                clock.rangeAt = None
            elif clock.rangeAt is None and not getattr(pending, "replacementCaret", False):
                clock.rangeAt = monotonic()
        if (self._sameHistoryRange(pending, target)
            or getattr(pending, "selectedLeaf", None) and self._restoredLeaf(pending, target)):
            pending.replacement = self._replacement
            return True
        return bool(held and sample.expectedBounds and sample.bounds == sample.expectedBounds
                    and target is pending.obj is api.getFocusObject() and pending.generation == self._inputGeneration
                    and getattr(pending, "pasteIndependent", True) and hasattr(pending, "browserSentAt")
                    and (pending.historySent or getattr(pending, "pasteSent", False))
                    and self._replacementSignal(pending) and held.confirms(pending))

    def _keepUndoRetry(self, pending):
        held = self._replacement
        prior = getattr(pending, "replacement", None)
        if (held and held.action == "filled" and prior and prior.action in ("paste", "redo")
            and pending.action in ("undo", "redo") and pending.historySent and not pending.protected
            and pending.obj is held.obj and pending.generation == held.generation
            and pending.budget.checks >= 2 and not pending.lastError
            and prior.fingerprint is held.fingerprint is self._fieldFingerprint and held.source()):
            length = held.source()[0]
            if (pending.sample.bounds == (length, length)
                and (pending.sample.expectedBounds == (0, length) or pending.sample.mode == "restored")):
                self._replacement = held._replace(action="retry")

    def _restoreProof(self, pending):
        """An actual history change reopens comparison, never confirms the next command."""
        held, sample = self._replacement, pending.sample
        saved = self._fieldFingerprint
        if (not held and saved and saved.value and not saved.value[2] and isinstance(sample, Snapshot)
            and sample.evidence == "ia2" and getattr(sample, "resultLength", None) == saved.value[0]
            and sample.document and sample.document.length == 2 * saved.value[0]
            and api.getFocusObject() is pending.obj and saved.matches(pending, saved.sequence)):
            # The last append was undone. Only a fresh whole-field comparison
            # and a new content notification can prove the following Undo.
            self._replacement = Replacement(pending.obj, pending.generation, pending.officeMouseTime,
                                            pending.deadline, "retry", saved.sequence, None, saved.owner, saved)
            return
        if (not held or held.obj is not pending.obj or held.generation != pending.generation
            or held.fingerprint is not self._fieldFingerprint or not held.source()
            or not isinstance(sample, Snapshot) or sample.evidence not in ("ia2", "local-ia2", "value-msaa")):
            return
        if held.action == "filled" and sample.emptySource():
            if held.confirms(pending):
                self._replacement = held._replace(action="restored", expires=pending.deadline)
        elif held.action == "append":
            extent = getattr(sample.local, "extent", None)
            baseline = sample.value if sample.evidence == "value-msaa" and sample.value else sample.document
            size = extent[0] if extent else getattr(baseline, "length", None)
            length = held.source()[0]
            if size and size > length and not size % length and held.confirms(pending):
                app = appName(held.obj)
                if app and app not in BROWSER_APPS:
                    self._replacement = held._replace(action="recovered")
                elif size == 2 * length and (extent or baseline is sample.document):
                    self._replacement = held._replace(action="retry")

    def _copyProof(self, pending, previous, sequence, owner):
        """Bind a fresh post-Copy read to this publication, never a pre-Copy node ID."""
        obj = pending.obj
        prior = previous.fingerprint if previous else None
        afterCut = pending.action == "undo" and previous and previous.action == "cut"
        trackHistory = bool(prior and (
            prior.lastReplacement in ("paste", "redo")
            or previous.action == "copy" and prior.copiedLeaf and prior.copiedLeaf[1] == 0
        ))
        # The live worker validates the role. NVDA may already have evicted
        # the cached MSAA role between Select All and the publication.
        def submit(reader):
            return webVerification.copiedSelection(
                obj, reader, SAMPLE_SIZE, includeRole=True, includeLeaf=True, withCaret=trackHistory,
                afterCut=afterCut,
            )

        job = submit(self._editorReader())
        if not job:
            job = submit(self._publicationReader())
        selectedAtCopy = bool(
            pending.action == "copy" and pending.clipboardUpdated and previous
            and (previous.action == "selectAll" or previous.action == "selectForCopy"
                 and previous.fingerprint.sameField(pending, pending.officeMouseTime))
            and previous.sequence == pending.sequence and previous.current(obj, pending.generation, pending.officeMouseTime)
        )
        if not job:
            # Never re-enter a busy provider to recover the editor identity.
            identity = _cachedNVDAProperty(obj, "IA2UniqueID") if selectedAtCopy else None
            if not identity:
                return None, None
            target = pending.processID, obj.windowHandle, identity, pending.officeMouseTime
            self._fieldFingerprint = FieldFingerprint(sequence, owner, target, pending.deadline, selectedAtCopy=True)
            return None, self._fieldFingerprint
        fingerprint = self._fieldFingerprint = FieldFingerprint.start(pending, sequence, owner)
        fingerprint.selectedAtCopy = selectedAtCopy
        if afterCut:
            fingerprint.restoredCut = pending.generation, pending.deadline
        original = None
        if (prior and (prior.inserted or trackHistory) and prior.target == fingerprint.target
            and monotonic() < prior.expires):
            original = prior.value
        job.result.add_done_callback(lambda result: fingerprint.copied(result, original))
        return job, fingerprint

    def _recordVerifiedHistory(self, p, sample, tagged, identical):
        """Set the inverse direction before speech can re-enter the input hook."""
        if p.action == "undo" and self._replacement and self._replacement.action == "restored":
            self._replacement = self._replacement._replace(action="filled")
        inverse = "redo" if p.action == "undo" else "undo"
        if getattr(p, "ia2Restored", False):
            self._barHistory = p.ia2History._replace(direction=inverse, expires=p.deadline)
        elif getattr(p, "largeReplacement", False):
            # Samples locate the range. Each inverse needs fresh evidence;
            # only a same-field copy can use the caret-only transition.
            target = p.processID, p.obj.windowHandle, _cachedNVDAProperty(p.obj, "IA2UniqueID")
            self._barHistory = _IA2History(
                p.obj, p.officeMouseTime, p.deadline, inverse, target, p.repeatTarget[REPEAT_SEQUENCE],
                sample.document.length, sample.local, sample.unconfirmedSelection[1:], renderer=True,
                largeCopy=getattr(p, "largeCopy", None),
            )
        elif hasattr(p, "ia2Origin") and sample.evidence == "ia2-selection":
            self._barHistory = _IA2History.fromPaste(p, getattr(self, "_ia2Copy", None))
        elif tagged:
            self._barHistory = None
            if identical:
                self._barHistory = p.obj, p.officeMouseTime, p.deadline, inverse, sample.document, sample.pasteSelection
            self._browserEdits.awaitingEvent = (None if p.historyEvent or getattr(p, "browserEventQueued", False)
                                                else (p.generation, id(p.obj)))
        elif p.action in EDIT_ACTIONS:
            self._barHistory = None

    def _publishedSource(self, pending, previous):
        """Return an owned publication eligible for the short replacement chain."""
        action, obj, sample = pending.action, pending.obj, pending.sample
        sequence, owner = pending.lastClipboardSequence, pending.processID
        published = action == "copy" and previous and pending.clipboardUpdated
        if not sequence or sequence == pending.sequence or not clipboardHasText():
            return
        busy = not published and _clipboardInUse()
        # A reader can open the clipboard after a verified Cut was spoken.
        # Keep only the empty-field Undo ticket, never a live replacement.
        if busy and not (action == "cut" and getattr(pending, "webCutSent", False) and pending.clipboardUpdated
                         and not pending.lastError and not getattr(pending, "copyOnly", False)
                         and isinstance(sample, Snapshot) and (sample.msaaCleared or (
                             sample.evidence == "local-ia2" and isinstance(sample.local, webVerification.LocalSample)
                             and sample.local.paragraph))):
            return
        if clipboardState() != (sequence, 1, owner):
            return
        if action == "cut":
            # The event identifies the field and OLD sequence even if the
            # pre-Cut read timed out. The owner check above uses the NEW one.
            event = (getattr(pending, "webCutSent", False) and pending.clipboardUpdated
                     and getattr(pending, "browserEventQueued", False) and not pending.lastError
                     and not getattr(pending, "copyOnly", False)
                     and getattr(pending, "eventSource", None) == (obj.IA2UniqueID, obj.windowHandle, pending.sequence))
            if not event and not (isinstance(sample, Snapshot) and (
                sample.evidence in ("ia2", "local-ia2") or sample.evidence == "value-msaa" and sample.msaaCleared
            )):
                return
            if getattr(obj, "IA2UniqueID", None):
                # Metadata only. Undo must still establish the new fingerprint.
                self._cutSource = id(obj), FieldFingerprint.start(pending, sequence, owner)
            if busy:
                return
        return sequence, owner

    def _rememberInsertion(self, pending, sequence, owner):
        """An insertion can supply a digest, but only a full nonempty range proves replacement."""
        run, sample = self._pasteRepeats, pending.sample
        if (not run or run.target is not pending.repeatTarget or run.issued
            or sample.evidence not in ("ia2", "local-ia2", "value-msaa") and not getattr(run, "leadingChange", False)
            or _clipboardInUse() or clipboardState() != (sequence, 1, owner)):
            return
        fingerprint = self._fieldFingerprint = run.whole
        fingerprint.inserted = True
        # The combo worker may finish before textChanged records IA2 evidence.
        workerChanged = (run is getattr(pending, "pageRun", None) and run.combo and run.ready and run.leadingChange
                         and fingerprint.value and not fingerprint.value[2] and fingerprint.value[0] == run.baseline)
        if ((sample.evidence == "ia2" or workerChanged) and sample.document and sample.document.length
            and sample.unconfirmedSelection == ("ia2", 0, sample.document.length)
            and _cachedNVDAProperty(pending.obj, "IAccessibleRole") in (42, 46)):
            fingerprint.flatSelection = True
        return fingerprint

    def _rememberReplacement(self, pending):
        """Commit only a verified operation in the original field, after speech."""
        obj, action, sample = pending.obj, pending.action, pending.sample
        if (pending.protected or pending.generation != self._inputGeneration
            or pending.officeMouseTime != self._officeMouseTime()):
            return
        focus = api.getFocusObject()
        if not _embeddedChromium(obj):
            # Unwrapped IA2 editors already verify the paste selection. Keep
            # only metadata for a subsequent inverse of a large replacement.
            if (action in ("selectAll", "copy") and focus is obj and appName(obj) in BROWSER_APPS
                and _browserField(obj) and _cachedNVDAProperty(obj, "IA2UniqueID")):
                if action == "selectAll" and pending.sheetsSelection is None:
                    stamp = FieldFingerprint.start(pending, 0, pending.processID)
                    stamp.expires = pending.deadline
                    self._ia2Copy = id(obj), pending.generation, stamp
                elif action == "copy" and pending.clipboardUpdated and pending.lastClipboardSequence:
                    previous = getattr(self, "_ia2Copy", None)
                    if (previous and previous[:2] == (id(obj), pending.generation - 1)
                        and not previous[2].sequence and monotonic() <= previous[2].expires
                        and previous[2].sameField(pending, pending.officeMouseTime)):
                        stamp = FieldFingerprint.start(pending, pending.lastClipboardSequence, pending.processID)
                        stamp.selectedAtCopy = True
                        stamp.expires = pending.deadline
                        self._ia2Copy = id(obj), pending.generation, stamp
            return
        run = getattr(pending, "pageRun", None)
        if focus is not obj and not (
            getattr(pending, "insertOwner", 0) and run and run is self._pasteRepeats and run.combo
            and run.leadingChange and self._repeatFocus(run, focus) is obj and self._repeatTarget(obj) == run.target
        ):
            return
        previous = getattr(pending, "replacement", None)
        # A fresh Copy can outlive Select All. Without an earlier receipt,
        # let only the focused editor's worker prove a full-field selection.
        if action == "copy" and not previous and (not _browserField(obj) or getattr(obj, "IAccessibleChildID", 0)):
            return
        saved = self._fieldFingerprint
        insertion = getattr(pending, "pasteSent", False) and pending.pasteIndependent
        if saved and (pending.historySent or insertion):
            if not getattr(pending, "matchedReplacement", False):
                saved.undoDepth = saved.redoDepth = 0
            saved.lastReplacement = ""
            if saved.target[:3] != FieldFingerprint.identity(pending)[:3]:
                self._fieldFingerprint = None
        job = fingerprint = None
        owner = 0
        if action == "selectAll":
            if pending.sheetsSelection is not None or not getattr(obj, "IA2UniqueID", None):
                return
            sequence = _user32.GetClipboardSequenceNumber()
            if not clipboardHasText():
                # Only a new Copy can use this selection, never a direct Paste.
                if not sequence or not _browserField(obj) or getattr(obj, "IAccessibleChildID", 0):
                    return
                action = "selectForCopy"
                fingerprint = FieldFingerprint.start(pending, sequence, 0)
            elif previous and previous.owner and sequence == previous.sequence and monotonic() <= previous.expires:
                job, owner, fingerprint = previous.job, previous.owner, previous.fingerprint
            elif saved and saved.value and saved.matches(pending, sequence):
                owner, fingerprint = saved.owner, saved
        elif action in CLIPBOARD_UPDATE_ACTIONS:
            publication = self._publishedSource(pending, previous)
            if not publication:
                return
            sequence, owner = publication
        elif action == "undo" and previous and previous.action == "cut":
            sequence, owner = previous.sequence, previous.owner
            # An empty editor can expose only a placeholder. Its Undo may
            # finish on the validated content event before a text comparison.
            # This permits a fresh selection read, never a Paste receipt.
            event = (getattr(pending, "browserEventQueued", False) and pending.lastError in ("", None, "NotImplementedError")
                     and getattr(pending, "eventSource", None) == (obj.IA2UniqueID, obj.windowHandle, sequence))
            if (not pending.historySent or not (event or sample and sample.evidence in ("ia2", "local-ia2", "value-msaa"))
                or _clipboardInUse() or clipboardState() != (sequence, 1, owner)):
                return
            action = "copy"  # Only the worker can establish a fully restored selection.
        elif getattr(pending, "matchedReplacement", False):
            sequence, owner, fingerprint = previous.sequence, previous.owner, previous.fingerprint
            if fingerprint is self._fieldFingerprint and not fingerprint.partialCut:
                fingerprint.remember(action)
            if action == "paste":
                fingerprint.expires = monotonic() + FieldFingerprint.WINDOW
                self._fieldFingerprint = fingerprint
        elif action == "undo" and pending.historySent:
            return self._restoreProof(pending)
        elif insertion and getattr(pending, "insertOwner", 0):
            sequence, owner = pending.repeatTarget[REPEAT_SEQUENCE], pending.insertOwner
            fingerprint = self._rememberInsertion(pending, sequence, owner)
            if fingerprint is None or focus is not obj:
                return  # A popup may retain the digest but never the editor.
            action = "filled"
        else:
            return
        if action == "copy":
            job, fingerprint = self._copyProof(pending, previous, sequence, owner)
            if not fingerprint:
                return
        # The repeat observer already occupies the worker after Paste. Keep
        # the verified shape only, never reuse a pre-paste ID as an Undo ID.
        directPaste = action == "paste" and getattr(pending, "directText", False)
        self._replacement = Replacement(obj, pending.generation, pending.officeMouseTime, pending.deadline,
                                         action, sequence, job, owner, fingerprint,
                                        directText=directPaste)
        if not fingerprint or not fingerprint.value:
            return
        direct = ((fingerprint.inserted or fingerprint.copiedLeaf) and not fingerprint.value[2]
                  and _cachedNVDAProperty(obj, "IAccessibleRole") == 42)
        if (action == "selectAll" and (direct or previous and previous.action in ("paste", "redo"))
            or action in ("undo", "redo") and getattr(pending, "matchedReplacement", False)):
            leaf = webVerification.selectedLeaf(obj, self._editorReader(), fingerprint.value[0], collapsed=action == "redo")
            self._replacement = self._replacement._replace(leaf=leaf)

    def _replacementSources(self, replacement, action, obj, editor, option, protected, mouseTime):
        # A verified flat character may have a child just like a placeholder.
        # Reuse its digest to identify the baseline, never as a new receipt.
        append = None
        if (action == "paste" and replacement and replacement.action in ("paste", "filled")
            and replacement.fingerprint and not replacement.fingerprint.partialCut
            and not protected and option is None and replacement.obj is editor is obj
            and replacement.fingerprint is self._fieldFingerprint and replacement.source()
            and 0 < replacement.source()[0] <= 64 and not replacement.source()[2] and clipboardHasText()
            and api.getFocusObject() is obj and monotonic() <= replacement.fingerprint.expires
            and replacement.fingerprint.target == (obj.processID, obj.windowHandle, obj.IA2UniqueID, mouseTime)
            and replacement.sequence == _user32.GetClipboardSequenceNumber() and not _clipboardInUse()
            and clipboardState() == (replacement.sequence, 1, replacement.owner)):
            append = replacement.source()
        source = None
        if (replacement and not protected and option is None
            and replacement.obj is obj and replacement.follows(action) and api.getFocusObject() is obj):
            if (action in EDIT_ACTIONS and editor is obj and replacement.action != "cut"
                and _user32.GetClipboardSequenceNumber() == replacement.sequence):
                source = replacement.source()
        else:
            replacement = None
        return replacement, append, source

    def _rememberAnnouncedEdit(self, pending, sample, generation):
        if (pending.action == "cut" and not pending.protected and getattr(pending, "webCutSent", False)
            and pending.lastClipboardSequence and getattr(sample, "evidence", None) == "ia2"
            and getattr(sample, "resultLength", None) == 0 and getattr(pending, "webOrigin", None)
            and pending.webOrigin[2] == "ia2" and not _embeddedChromium(pending.obj)):
            # A confirmed zero length is only a baseline for the very next
            # Paste. Keep no text, accessible object or document reference.
            self._emptyCut = (id(pending.obj), generation, pending.officeMouseTime, pending.deadline,
                              pending.webOrigin, pending.lastClipboardSequence)
        if pending.action == "redo":
            self._cutSource = None
        if (pending.protected and (getattr(pending, "maskedSequence", 0)
            or pending.action == "selectAll" and (getattr(pending, "maskedSize", 0) or _embeddedChromium(pending.obj)))):
            span = getattr(pending, "maskedRange", None)
            partial = (pending.maskedSize, span) if span and span != (0, pending.maskedSize) else None
            history = getattr(pending, "maskedHistory", (0, 0, 0))
            if pending.action == "selectAll" and getattr(pending, "maskedSize", 0):
                history = (pending.maskedSize, 0, 0)
            if span and not partial:
                history = (pending.maskedSize, *_historyStep(pending.action, *history[1:]))
            self._maskedSelection = _MaskedSelection(
                id(pending.obj), generation, pending.officeMouseTime,
                getattr(pending, "maskedSequence", 0) or _user32.GetClipboardSequenceNumber(),
                pending.deadline, pending.action, getattr(pending.obj, "IA2UniqueID", None), partial, history,
            )
        if pending.historySent:
            self._prepareRichHistory(pending, sample, generation)
        if pending.inputVerification is not None:
            pending.inputVerification.announced = True
        if hasattr(pending, "pasteAnnounced"):
            pending.pasteAnnounced = True
            pending.pasteExpires = monotonic() + OFFICE_CONFIRMATION_WINDOW
            run = getattr(pending, "pageRun", None)
            if (pending.pasteIndependent and hasattr(pending, "repeatTarget")
                and (run is None or (run is self._pasteRepeats and not run.issued and run.job.finished.is_set()))):
                try:
                    # A transient unavailable field can end the early observer
                    # before the ordinary verifier gets its first real result.
                    self._allowRepeats(pending)
                except Exception:
                    pass  # The normal per-command verifier remains available.
        if (pending.action in ("selectAll", "cut") or hasattr(pending, "replacement")
            or (pending.action == "copy" and pending.clipboardUpdated)
            or (self._fieldFingerprint and hasattr(pending, "browserSentAt"))
            or hasattr(pending, "insertOwner")):
            try:
                self._rememberReplacement(pending)
            except Exception:
                pass  # An optional fingerprint must never hold up another command.
