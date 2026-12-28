# SPDX-License-Identifier: GPL-2.0-or-later
"""Bounded text snapshots and edit comparisons for native, IA2 and UIA providers."""

import ctypes
from dataclasses import dataclass
from hashlib import blake2b
from time import monotonic
from typing import NamedTuple

import controlTypes
import textInfos
from textInfos.offsets import OffsetsTextInfo

from . import excelVerification
from . import officeVerification
from . import webVerification
from . import uiaVerification
from . import outlookVerification
from . import formatVerification
from .clipboardUIA import readProvider
from .comWindows import (
    DOCUMENT_LIMIT, INPUT_SELECTION_TIMEOUT, _windowClass, nativeMessage, nativeSelectionProof,
    selectionEndpoints,
)
from .verificationPolicy import EDITOR_READ_BUDGET, FOLDER_READ_BUDGET, appName, providerHints
from .security import observationBlocked
from .editContext import (
    CHROMIUM_BROWSERS, EDIT_ACTIONS, NATIVE_TEXT_TIMEOUT, SAMPLE_SIZE, _embeddedChromium, _nativeChromeField,
    _notepadHistory, _protectedSource, _textEditHandle, canRead, clipboardHasText, nativeEditorHandle,
    winUser,
)
from .selectionVerification import selectionState


def textSample(obj, bookmark):
    # UIATextInfo(bookmark) reuses the bookmark's live COM range. Never extend
    # it in place: subsequent checks would mutate the baseline anchor itself.
    info = obj.makeTextInfo(bookmark).copy()
    raw = webVerification.rawSample(info, SAMPLE_SIZE)
    if raw is None:
        info.collapse()
        unit = textInfos.UNIT_OFFSET if isinstance(info, OffsetsTextInfo) else textInfos.UNIT_CHARACTER
        info.move(unit, SAMPLE_SIZE, endPoint="end")
        raw = info.text
    return blake2b(raw.encode("utf-8", "surrogatepass")).digest()


def nativeSnapshot(obj, timeout=25):
    """Read only standard Edit/RichEdit controls; WM_GETTEXT is OS-marshalled.

    Do not send pointer-bearing WM_USER messages to another process.
    Retain only a digest plus length. Large files are never read in full.
    """
    hwnd = _textEditHandle(obj)
    if not hwnd:
        return None
    length = nativeMessage(hwnd, 0x000E, timeout=timeout)  # WM_GETTEXTLENGTH
    if not 0 <= length <= 0x7FFFFFFF:
        raise ValueError("Invalid native text length")
    return _nativeSnapshotAtLength(hwnd, length, timeout=timeout)


def _nativeSnapshotAtLength(hwnd, length, timeout=25):
    """Fetch a bounded native sample using a length already read this check."""
    buffer = ctypes.create_unicode_buffer(min(length, DOCUMENT_LIMIT) + 1)
    count = nativeMessage(hwnd, 0x000D, len(buffer), ctypes.addressof(buffer), timeout=timeout)  # WM_GETTEXT
    if length and not count:
        return None  # Some UIA-only editors do not implement WM_GETTEXT.
    return DocumentSnapshot(
        "native", length, blake2b(buffer.value.encode("utf-8", "surrogatepass")).digest(),
        length <= DOCUMENT_LIMIT,
    )


def nativeSelection(obj, length=None):
    return selectionEndpoints(_textEditHandle(obj), length)


class DocumentSnapshot(NamedTuple):
    backend: str
    length: int | None
    digest: bytes | webVerification.GroupedText | None
    complete: bool

    def emptyText(self):
        return self.length == 0 or (self.length == 1 and any(
            self.digest == (_flatDigest(ch, "") if self.backend == "ia2" else _valueDigest(self.backend, ch).digest)
            for ch in webVerification.EMPTY_MARKERS.values()
        ))

    def clearedBy(self, after):
        return (self.complete and 0 < self.length <= webVerification.FIELD_LIMIT
                and after.emptyText() and not self.emptyText())


def _valueDigest(backend, value):
    if not isinstance(value, str):
        raise NotImplementedError("Unsupported editor value")
    length = len(value)
    digest = _flatDigest(value[:DOCUMENT_LIMIT], value[-SAMPLE_SIZE:])
    return DocumentSnapshot(backend, length, digest, length <= DOCUMENT_LIMIT)


def _accessibleValue(accessible, check, child):
    return _valueDigest("value-msaa", accessible.accValue(child))


def _uiaValue(element, check):
    if uiaVerification._boolValue(element.GetCurrentPropertyValue(30043)) is not True:
        raise NotImplementedError("No UIA value pattern")
    check()
    if uiaVerification._boolValue(element.GetCurrentPropertyValue(30019)) is not False:
        raise ValueError("Protected editor")
    check()
    return _valueDigest("value-uia", element.GetCurrentPropertyValue(30045))


def valueSnapshot(obj):
    """Last-resort fresh value for ordinary edits lacking a text-range API.

    Value APIs do not support a maximum returned length. Only request them for
    readable EDITABLE controls and retain bounded hashes, never their names or
    placeholders, which can change without an edit.
    """
    if not canRead(obj):
        raise ValueError("Unreadable/protected editor")
    try:
        states = obj.states
    except Exception:
        states = set()
    if getattr(obj, "role", None) != controlTypes.Role.EDITABLETEXT and controlTypes.State.EDITABLE not in states and not uiaVerification.isEditable(obj):
        raise NotImplementedError("No editable value control")
    element = getattr(obj, "UIAElement", None)
    if element is not None:
        return readProvider(element, _uiaValue)
    accessible = getattr(obj, "IAccessibleObject", None)
    child = getattr(obj, "IAccessibleChildID", 0)
    if accessible is None or not isinstance(child, int):
        raise NotImplementedError("No readable value API")
    return readProvider(accessible, _accessibleValue, child)


def _documentText(ia2, check, previous, allowDigest):
    length = webVerification.ia2Length(ia2)
    if previous is not None and (length != previous or not allowDigest):
        return length, None, None
    check()
    prefix = webVerification.ia2Text(ia2, 0, min(length, DOCUMENT_LIMIT))
    check()
    tail = webVerification.ia2Text(ia2, length - SAMPLE_SIZE, length) if length > DOCUMENT_LIMIT else ""
    return length, prefix, tail


def _flatDigest(prefix, tail):
    return blake2b((prefix + "\0" + tail).encode("utf-8", "surrogatepass")).digest()


def _ia2Document(obj, ia2, previous=None, allowDigest=True):
    length, prefix, tail = readProvider(ia2, _documentText, previous, allowDigest)
    if prefix is None:
        return DocumentSnapshot("ia2", length, None, False)
    # Chromium also uses EditorTextInfo on plain fields. A complete, flat
    # IA2 string already covers the editor, including multibyte characters.
    flat = 1 < length <= DOCUMENT_LIMIT and _embeddedChromium(obj)
    compound = "\ufffc" in prefix or (not flat and webVerification.isCompoundEditor(obj))
    if compound:
        # A contenteditable parent can remain a single embedded-object
        # marker while text changes in one of its paragraphs.
        digest = webVerification.embeddedDigest(obj, prefix, tail, previous is not None)
    else:
        digest = _flatDigest(prefix, tail)
    return DocumentSnapshot("ia2", length, digest, length <= DOCUMENT_LIMIT and not compound)


def _uiaDocument(obj):
    return DocumentSnapshot(*uiaVerification.snapshot(obj, DOCUMENT_LIMIT, SAMPLE_SIZE))


def documentSnapshot(obj, preferred=None):
    """Fresh document ranges, never a stale/live selection bookmark."""
    if preferred and preferred.startswith("value-"):
        return valueSnapshot(obj)
    if preferred not in ("uia-direct", "ia2", "accessible"):
        try:
            native = nativeSnapshot(obj)
            if native is not None:
                return native
        except Exception:
            pass
    if getattr(obj, "UIAElement", None) is not None:
        try:
            return _uiaDocument(obj)
        except TimeoutError:
            raise  # Never re-enter the same busy provider through TextInfo.
        except Exception:
            # ValuePattern remains useful for UIA edits lacking TextPattern.
            try:
                return valueSnapshot(obj)
            except TimeoutError:
                raise
            except Exception:
                pass
    # Native IA2 text calls read a bounded range directly. Moving a compound
    # browser TextInfo by 65536 characters can otherwise loop once per character.
    ia2 = getattr(obj, "IAccessibleTextObject", None)
    if ia2 is not None:
        return _ia2Document(obj, ia2)
    try:
        info = obj.makeTextInfo(textInfos.POSITION_ALL)
    except Exception:
        return valueSnapshot(obj)
    uiaRange = getattr(info, "_rangeObj", None)
    if uiaRange is not None:
        result = readProvider(uiaRange, uiaVerification.rangeSnapshot, DOCUMENT_LIMIT, SAMPLE_SIZE)
        return DocumentSnapshot("accessible", *result[1:])
    elif isinstance(info, OffsetsTextInfo):
        bounded = info.copy()
        bounded.collapse()
        bounded.move(textInfos.UNIT_OFFSET, DOCUMENT_LIMIT + 1, endPoint="end")
        text = bounded.text
        complete = bounded.compareEndPoints(info, "endToEnd") == 0
        prefix = text[:DOCUMENT_LIMIT]
    else:
        # Unknown/compound providers get only the small local fallback below,
        # never a potentially expensive character-by-character document scan.
        return valueSnapshot(obj)
    # Fresh end-of-document sample also detects changes past the prefix limit.
    tail = ""
    if not complete:
        end = info.copy()
        end.collapse(end=True)
        unit = textInfos.UNIT_OFFSET if isinstance(end, OffsetsTextInfo) else textInfos.UNIT_CHARACTER
        end.move(unit, -SAMPLE_SIZE, endPoint="start")
        tail = end.text
    return DocumentSnapshot("accessible", None, _flatDigest(prefix, tail), complete)


class ScintillaHistory(NamedTuple):
    window: int
    document: int
    actions: int
    current: int

    def moved(self, after, action):
        if after is None or after[:2] != self[:2]:
            return False
        if action == "paste":
            # Inserting after an undo discards the old redo branch.
            return self.current < after.current == after.actions
        if after.actions != self.actions:
            return False
        return ((action == "undo" and after.current < self.current)
                or (action == "redo" and after.current > self.current))


def _scintillaHistory(obj):
    """Only scalar metadata; never dereference the opaque document identity."""
    try:
        if ((getattr(obj, "windowClassName", "") or "").lower() != "scintilla"
            or appName(obj) != "notepad++"):
            return None
        hwnd = obj.windowHandle
        if not hwnd or winUser.getGUIThreadInfo(0).hwndFocus != hwnd or _windowClass(hwnd) != "scintilla":
            return None
        deadline = monotonic() + INPUT_SELECTION_TIMEOUT / 1000

        def read(message):
            left = int((deadline - monotonic()) * 1000)
            if left <= 0:
                raise TimeoutError
            return nativeMessage(hwnd, message, timeout=left)

        document = read(2357)  # SCI_GETDOCPOINTER
        current = read(2798)  # SCI_GETUNDOCURRENT
        actions = read(2790)  # SCI_GETUNDOACTIONS
        if (document and 0 <= current <= actions <= 0x7FFFFFFF
            and current == read(2798) and document == read(2357)
            and winUser.getGUIThreadInfo(0).hwndFocus == hwnd):
            return ScintillaHistory(hwnd, document, actions, current)
    except Exception:
        pass
    return None


@dataclass
class Snapshot:
    document: object
    local: object
    pasteSelection: object = None
    value: object = None
    alternate: object = None
    formatting: object = None
    evidence: str = ""
    mode: str = ""
    scintilla: ScintillaHistory | None = None
    nativeHistory: tuple | None = None
    unconfirmedSelection: object = None
    deletionLength: int | None = None
    identical: bool = False
    collapsed: bool = False
    bounds: tuple | None = None
    expectedBounds: tuple | None = None
    singleLeaf: bool = False
    msaaCleared: bool = False
    resultLocal: tuple | None = None
    queuedLeaf: tuple | None = None
    leafCheck: object = None

    def largeSelectionEnd(self):
        span = self.unconfirmedSelection
        if isinstance(span, tuple) and len(span) == 3 and span[0] == "ia2" and span[2] - span[1] > webVerification.FIELD_LIMIT:
            return span[2]

    def tracksBounds(self):
        return bool(self.expectedBounds or self.mode == "restored" or self.largeSelectionEnd())

    def emptySource(self):
        if self.expectedBounds or self.mode:
            return
        doc = self.document
        if doc and doc.backend in ("ia2", "value-msaa") and (doc.complete or doc.length == 0):
            if doc.emptyText():
                return doc.backend
            return
        if isinstance(self.local, webVerification.LocalSample) and self.local.digest == webVerification.EMPTY_PARAGRAPH:
            return "local-ia2" if self.local.paragraph else "leaf"

    def wholePaste(self):
        """An actual insertion can seed a later Select All only if it filled the field."""
        if self.expectedBounds or not self.document or self.document.backend != "ia2":
            return False
        if isinstance(self.local, webVerification.LocalSample):
            if not self.local.paragraph or not self.local.extent:
                return False
            length, bounds = self.local.extent
            return bounds == (0, length) or self.local.emptyLine()
        return (self.document.length == 0 or self.unconfirmedSelection == ("ia2", 0, self.document.length)
                or self.document.length == 1 and self.local and self.local[1] in webVerification.EMPTY_MARKERS)

    def matchReplacement(self, source, action, *, restored=False, moved=False, selected=None):
        """Require the complete, unchanged field and the exact starting selection."""
        length, digest, paragraph = source
        selected = selected or (0, length)
        end = (selected[1],) * 2
        atEnd = (action == "undo" and not restored) or (action == "redo" and restored)
        start, finish = (end, selected) if atEnd else (selected, end)
        # Horizontal navigation can leave the caret inside the same field.
        # A moved Undo must still restore the exact full selection.
        if moved and action == "undo" and not restored and not paragraph and self.bounds:
            start = (self.bounds[0],) * 2
        if paragraph:
            if (not isinstance(self.local, webVerification.LocalSample) or not self.local.paragraph
                or self.local.extent != (length, start) or self.local.digest != digest):
                return False
        elif (not self.document or self.document.backend != "ia2" or self.document.length != length
              or self.bounds != start or self.local != (((0, max(length, SAMPLE_SIZE)),), digest)):
            return False
        if restored:
            # Repeated history may preserve both endpoints. Keep the
            # range for a comparison against the tracked replacement depth.
            self.mode = "restored"
        else:
            self.expectedBounds = finish
        return True

    def deletionOnly(self, after):
        """A non-text format can cause just the selected text to disappear."""
        return (self.deletionLength is not None and after is not None
                and self.document.backend == after.backend and self.deletionLength == after.length)

    def compareDocument(self, after):
        """Compare same-provider samples, including one captured by the next Paste."""
        previous, current = self.document.digest, after.digest
        # Generic and specialised readers share a content hash. A change
        # of reader, caret or selection alone is not a changed document.
        if isinstance(previous, webVerification.GroupedText) or isinstance(current, webVerification.GroupedText):
            changed = (self.document.length != after.length
                       or getattr(previous, "digest", previous) != getattr(current, "digest", current))
        else:
            changed = self.document != after
        if changed:
            self.evidence = after.backend
            self.resultLength = after.length
            if after.backend == "value-msaa":
                self.msaaCleared = self.document.clearedBy(after)
            return True
        if not isinstance(previous, webVerification.GroupedText):
            return None  # The original reader may have independent selection evidence.
        if not isinstance(current, webVerification.GroupedText) or previous.field != current.field:
            return False
        if previous.replaced(current, self.mode):
            self.evidence = "ia2"
            return True
        # A partial edit keeps the paragraph. Compare the inner range,
        # never the selection of the placeholder in the parent.
        if previous.extent and current.extent and previous.extent[0] == current.extent[0]:
            bounds = current.extent[1]
            if self.expectedBounds:
                self.bounds = bounds
            elif (self.mode == "paste" and self.pasteSelection == ("paragraph", *previous.extent[1])
                  and bounds == (previous.extent[1][1],) * 2):
                self.evidence = "ia2-selection"
                return True
        return False


def _readIA2(ia2, requireTime, action, span, previous=None, flatLeaf=None, wholeSelection=False):
    """Worker only. One length read and a fixed local digest, never an NVDA object."""
    length = webVerification.ia2Length(ia2)
    requireTime()
    if previous is not None and length != previous:
        return length, None, None
    prefix = ""
    if span is None and length:
        prefix = webVerification.ia2Text(ia2, 0, min(length, 64))
        requireTime()
        if "\ufffc" in prefix:
            return NotImplemented  # Embedded objects need the compound verifier.
    if action == "cut":
        return length, None, None
    selection = None
    try:
        selection = webVerification.ia2Endpoints(ia2, requireTime, length)
    except Exception:
        pass
    requireTime()
    if span is None:
        if length <= 64:
            # The entire field is already in the mandatory embedded-object probe.
            digest = blake2b(prefix.encode("utf-8", "surrogatepass")).digest()
            return length, (((0, SAMPLE_SIZE),), digest), selection
        offset = max(0, selection[0] - 128) if selection else 0
        # The optional context before a selection must not push the
        # selection itself over the bounded comparison limit.
        if selection and selection[1] - offset > webVerification.FIELD_LIMIT:
            offset = selection[0]
        end = max(offset + SAMPLE_SIZE, selection[1] if selection else 0)
        if wholeSelection and selection and selection[0] < selection[1] and length <= webVerification.FIELD_LIMIT:
            # The inverse comparison needs a complete digest even when
            # the selection starts beyond the first sample.
            offset, end = 0, max(length, SAMPLE_SIZE)
        if end - offset > webVerification.FIELD_LIMIT:
            # Keep both edge samples and use the remaining field budget
            # around the middle. Reuse these exact offsets after dispatch.
            middle = webVerification.FIELD_LIMIT - 2 * SAMPLE_SIZE
            center = offset + (end - offset - middle) // 2
            span = ((offset, offset + SAMPLE_SIZE), (center, center + middle), (end - SAMPLE_SIZE, end))
        else:
            span = ((offset, end),)
    try:
        digest = webVerification.ia2Digest(ia2, requireTime, length, span)
    except Exception:
        digest = None
    if flatLeaf and selection == (length, length) and digest and digest == flatLeaf[1]:
        try:
            if webVerification.flatCaretAtStart(ia2, requireTime, flatLeaf[0], length):
                selection = None
        except Exception:
            requireTime()  # Unsupported child metadata does not invalidate the root.
    return length, (span, digest), selection


def _readComboHistory(ia2, check, _action, document):
    # The popup appeared after dispatch. Use the original whole-field
    # comparison, never a caret-relative hash or the suggestion's text.
    length, prefix, tail = _documentText(ia2, check, document.length, document.complete)
    digest = _flatDigest(prefix, tail) if prefix is not None and "\ufffc" not in prefix else None
    return length, digest, webVerification.ia2Endpoints(ia2, check, length)


def ia2CheapSnapshot(obj, action, span=None, *, replacement=None, append=None):
    ia2 = getattr(obj, "IAccessibleTextObject", None)
    if ia2 is None:
        return None
    try:
        whole = action == "paste" and (bool(replacement) or not _embeddedChromium(obj))
        length, local, selection = readProvider(ia2, _readIA2, action, span, None, None, whole)
    except NotImplementedError:
        return None
    # An empty contenteditable can replace its placeholder leaf at Paste.
    # Compare the stable field; the result must no longer contain the marker.
    emptyLine = (action == "paste" and length == 1 and local and local[1] in webVerification.EMPTY_MARKERS
                 and _embeddedChromium(obj) and clipboardHasText())
    # At a verified flat end there is no replacement to classify. Avoid
    # constructing a child NVDA object before forwarding this append.
    knownEnd = (append and length == 1 and selection == (1, 1) and local
                and append == (1, local[1], False) and local[1] not in webVerification.EMPTY_MARKERS)
    singleLeaf = length <= 1 and not emptyLine and not knownEnd and getattr(obj, "firstChild", None) is not None
    if singleLeaf:
        if length != 1 or not local or local[1] in webVerification.EMPTY_MARKERS:
            return None
        # A selected, real character can have an interface-less text child.
        # Use the complete root sample and the ordinary IA2 inverse comparison.
        if replacement != (1, local[1], False) and not (
            action == "paste" and selection == (0, 1) and not _embeddedChromium(obj)
            and webVerification.isCompoundEditor(obj) and clipboardHasText()
        ):
            return None
    sample = Snapshot(DocumentSnapshot("ia2", length, None, False), local, mode=action, bounds=selection, singleLeaf=singleLeaf)
    if selection and action == "paste":
        if clipboardHasText():
            sample.pasteSelection = ("ia2", *selection)
        elif selection[0] < selection[1]:
            sample.deletionLength = length - (selection[1] - selection[0])
    return sample


def _ia2PasteProof(before, local, selection):
    # Never compare hashes at different offsets. An identical replacement
    # needs a nonempty selection collapsed exactly at its previous endpoint.
    old = before.local
    if not old or not local or old[0] != local[0] or old[1] is None or local[1] is None:
        return ""
    if old[1] != local[1]:
        return "ia2"
    selected = before.pasteSelection
    if selected and selected[1] < selected[2] and selection == (selected[2], selected[2]):
        return "ia2-selection"
    return ""


def _nativePasteRange(pattern, check):
    """Collect the text and selection in one bounded UIA request on a known provider."""
    document = DocumentSnapshot(*uiaVerification.rangeSnapshot(pattern.DocumentRange, check, DOCUMENT_LIMIT, SAMPLE_SIZE))
    if not document.complete:
        return document, None
    check()
    try:
        return document, uiaVerification._pasteSelection(pattern, check, DOCUMENT_LIMIT)
    except Exception:
        check()
        return document, None


def _captureText(obj, forPaste=False, action=None, primary=None, replacement=None, append=None):
    """Combine fresh bounded document verification with a local fallback."""
    if observationBlocked():
        return None
    started = monotonic()
    try:
        if excelVerification.isCell(obj):
            snapshot = excelVerification.capture(obj, action=action)
            if snapshot is not None:
                return snapshot
        office = officeVerification.capture(obj, forPaste=forPaste and clipboardHasText(), action=action)
        if office is not None:
            return office
    except Exception:
        # A missing/busy Office model must not disable generic edit support.
        pass
    if monotonic() - started > EDITOR_READ_BUDGET:
        return None
    try:
        if not canRead(obj):
            return None
    except Exception:
        return None
    document = primary
    if replacement:
        if replacement[2]:
            # Chromium can destroy the old paragraph on each turn. Resolve
            # the current one on the worker instead of walking stale children.
            local = webVerification.singleParagraph(obj, SAMPLE_SIZE, forPaste, current=True)
            if local is not None:
                return Snapshot(None, local)
        elif not forPaste:
            # History starts at the end. Compare the copied range, not a
            # new caret-relative window, in place of the full history read.
            return ia2CheapSnapshot(obj, action, ((0, max(SAMPLE_SIZE, replacement[0])),), replacement=replacement)
    if document is None and action == ("paste" if forPaste else "cut"):
        try:
            cheap = ia2CheapSnapshot(obj, action, replacement=replacement, append=append)
        except TimeoutError:
            return None
        if cheap is not None:
            return cheap
    # A non-text replacement needs the range as well as the value, even if
    # one of those providers alone was sufficient for a previous command.
    noTextPaste = forPaste and not clipboardHasText()
    preferred = None if noTextPaste else providerHints.get(obj)
    if forPaste and preferred in ("value-uia", "uia-direct") and _nativeChromeField(obj):
        if preferred == "uia-direct" and document is None:
            try:
                document, selected = uiaVerification.readPattern(obj, _nativePasteRange)
                if document.complete:
                    return Snapshot(document, None, selected)
            except TimeoutError:
                return None
            except Exception:
                pass
        else:
            preferred = None  # A value alone cannot verify identical replacement.
    try:
        if document is None:
            document = documentSnapshot(obj, preferred)
    except Exception as error:
        if isinstance(error, (webVerification.ProtectedTextError, TimeoutError)):
            return None
    if document is not None and isinstance(document.digest, webVerification.GroupedText):
        # The entire editable and its endpoints were sampled on the worker.
        # A compound TextInfo would revisit the same, possibly detached, leaves.
        sample = Snapshot(document, None, mode="" if noTextPaste else action or "")
        if sample.mode == "paste" and document.digest.extent:
            length, bounds = document.digest.extent
            if bounds[0] < bounds[1] and bounds != (0, length):
                sample.pasteSelection = ("paragraph", *bounds)
        return sample
    # A slow primary call must not be followed by more synchronous fallbacks.
    # This is a circuit breaker, not a timeout for the provider call itself.
    if monotonic() - started > EDITOR_READ_BUDGET:
        # The expensive call already happened. A valid result remains useful;
        # stop extra baseline work, not verification of the user's command.
        return Snapshot(document, None) if document is not None else None
    return _captureFallbacks(obj, document, preferred, forPaste, noTextPaste, started)


def _captureFallbacks(obj, document, preferred, forPaste, noTextPaste, started):
    """Collect independent UIA and value evidence within the original read budget."""
    value = alternate = None
    if (
        document is not None and document.backend == "native" and document.length == 0
        and getattr(obj, "UIAElement", None) is not None
        and monotonic() - started < FOLDER_READ_BUDGET
    ):
        # Some UIA-only Edit/RichEdit controls return zero to both WM_GETTEXT
        # messages, even with real text. Keep the native baseline, but also
        # record a bounded UIA baseline instead of declaring that empty read
        # complete and abandoning every other route.
        try:
            alternate = _uiaDocument(obj)
        except Exception:
            pass
    if (
        (document is None or not document.backend.startswith("value-"))
        and (document is None or document.length is None or document.length <= DOCUMENT_LIMIT)
        and (alternate is None or alternate.digest == blake2b(b"\0").digest())
        and (document is None or preferred != document.backend)
        and (not forPaste or document is None or document.backend != "accessible" or providerHints.tryValue(obj))
        and (not nativeEditorHandle(obj) or document is None or document.length == 0)
        and monotonic() - started < FOLDER_READ_BUDGET
    ):
        # A TextPattern can return a constant empty/stale range while the same
        # edit's ValuePattern/accValue updates correctly. Capture independent
        # evidence now, not after the command when the baseline is already lost.
        try:
            value = valueSnapshot(obj)
        except TimeoutError:
            return Snapshot(document, None, alternate=alternate) if document is not None else None
        except NotImplementedError:
            if forPaste and document is not None and document.backend == "accessible":
                providerHints.unsupportedValue(obj)
        except Exception:
            pass
    if monotonic() - started > EDITOR_READ_BUDGET:
        if document is None and value is None and alternate is None:
            return None
        return Snapshot(document, None, value=value, alternate=alternate)
    return _captureSelectionEvidence(obj, document, value, alternate, forPaste, noTextPaste, started)


def _selectedIA2Range(obj, document):
    """Accept a nonempty range only in the same length space as the captured text."""
    length, selected = readProvider(obj.IAccessibleTextObject, webVerification.ia2Selection)
    if length == document.length and selected and selected[0] < selected[1]:
        return selected


def _captureSelectionEvidence(obj, document, value, alternate, forPaste, noTextPaste, started):
    """Bind the original selection to its provider, with a bounded local fallback."""
    pasteSelection = deletionLength = None
    if forPaste and document is not None and document.backend == "native":
        try:
            if clipboardHasText():
                pasteSelection = nativeSelection(obj)
        except Exception:
            pass
    elif (noTextPaste and document is not None and document.complete
          and document.backend in ("ia2", "uia-direct")):
        # Rich-only clipboard data can legitimately replace text with a
        # shorter result. Reject just the original selection's removal.
        try:
            if document.backend == "ia2":
                selected = _selectedIA2Range(obj, document)
                if selected:
                    deletionLength = document.length - (selected[1] - selected[0])
            else:
                deletionLength = uiaVerification.deletionLength(obj, document.length)
            if deletionLength is not None:
                # Chromium's empty TextPattern can contain the field's label.
                # Use the actual Value when available. Keep one consistent
                # provider; two providers may publish the deletion in turn.
                if (document.backend == "uia-direct" and value is not None
                    and value.backend == "value-uia" and value.length == document.length):
                    document = value
                value = None
        except Exception:
            pass
    elif (forPaste and document is not None and document.complete
          and webVerification.isCompoundEditor(obj) and not _embeddedChromium(obj)):
        try:
            if clipboardHasText() and selectionState(obj, checkAll=True) == (False, True):
                # Compound root offsets can represent embedded paragraphs, not
                # actual character positions. Record full selection; compare
                # fresh compound endpoints after paste, never those root offsets.
                pasteSelection = ("compound-all",)
        except Exception:
            pass
    elif forPaste and document is not None and document.backend == "ia2" and document.complete:
        try:
            if clipboardHasText():
                selected = _selectedIA2Range(obj, document)
                if selected:
                    pasteSelection = ("ia2", *selected)
        except Exception:
            pass
    elif forPaste and document is not None and document.backend == "uia-direct" and monotonic() - started < EDITOR_READ_BUDGET:
        try:
            if clipboardHasText():
                pasteSelection = uiaVerification.capturePasteSelection(obj, DOCUMENT_LIMIT)
        except Exception:
            pass
    if document is not None and document.complete:
        return Snapshot(document, None, pasteSelection, value, alternate, deletionLength=deletionLength)
    local = None
    try:
        if _embeddedChromium(obj) and webVerification.isCompoundEditor(obj):
            # A replaced paragraph can leave the compound caret inaccessible.
            # Do not retry through TextInfo on NVDA's thread if IA2 failed.
            if document is None:
                return Snapshot(None, None, value=value, alternate=alternate) if value or alternate else None
            if document.backend == "ia2" and document.length == 1:
                local = webVerification.singleParagraph(obj, SAMPLE_SIZE, forPaste)
                return Snapshot(document, local, value=value, alternate=alternate)
        info = obj.makeTextInfo(textInfos.POSITION_SELECTION)
        selected = forPaste and webVerification.isCompound(info) and not getattr(info, "isCollapsed", True)
        if (selected and document is not None and clipboardHasText()
            and webVerification.isCompoundEditor(obj) and not _embeddedChromium(obj)):
            # Reuse the exact range below rather than resolving the selection
            # twice. Root offsets can represent paragraphs, not characters.
            try:
                whole = obj.makeTextInfo(textInfos.POSITION_ALL)
                if webVerification.coversTextInfo(info, whole):
                    pasteSelection = ("compound-all",)
            except Exception:
                pass
        info.collapse()
        if webVerification.isCompound(info):
            # Never move a compound range 128/512 characters one COM call at a
            # time. Sample the existing raw IA2 leaf at a fixed offset instead.
            local = webVerification.captureLocal(info, SAMPLE_SIZE)
            if local is not None:
                local.selected = selected
        else:
            unit = textInfos.UNIT_OFFSET if isinstance(info, OffsetsTextInfo) else textInfos.UNIT_CHARACTER
            info.move(unit, -128)
            bookmark = info.bookmark
            local = bookmark, textSample(obj, bookmark)
    except Exception:
        pass
    return Snapshot(document, local, pasteSelection, value, alternate) if document is not None or local is not None or value is not None else None


def capture(obj, forPaste=False, action=None, *, replacement=None, append=None):
    """Keep attachment, text and optional formatting proof independent."""
    if observationBlocked():
        return None
    app = appName(obj)
    isOutlook = app == "outlook"
    native = nativeEditorHandle(obj)
    formatting = (
        action in ("undo", "redo") and getattr(obj, "UIAElement", None) is not None
        and not native
    )
    if not isOutlook and not formatting:
        # The overwhelmingly common native Edit case needs two bounded window
        # messages, not Office discovery, capability probes and value fallbacks.
        primary = None
        if _textEditHandle(obj):
            if not canRead(obj):
                return None
            try:
                primary = nativeSnapshot(obj, timeout=NATIVE_TEXT_TIMEOUT)
            except Exception:
                primary = None
            if native and primary is None:
                return None  # Never fall back to UIA on a busy native editor.
            if native or (primary is not None and primary.complete and primary.length > 0):
                selected = None
                deletionLength = None
                if forPaste and native and not clipboardHasText():
                    proof = nativeSelectionProof(native)
                    if proof is None or proof[0] != primary.length:
                        return None
                    length, start, end = proof
                    if start < end:
                        deletionLength = length - (end - start)
                elif forPaste and (native or clipboardHasText()):
                    try:
                        if native:
                            proof = nativeSelectionProof(_textEditHandle(obj))
                            if proof is not None:
                                selected = proof[1], proof[2]
                                # A full RichEdit range can include its final paragraph
                                # mark. The text snapshot and insertion caret do not.
                                if (primary.length and proof == (primary.length + 1, 0, primary.length + 1)
                                    and _windowClass(native).startswith(("richedit", "windowsforms10.richedit"))):
                                    selected = 0, primary.length
                        else:
                            selected = nativeSelection(obj)
                    except Exception:
                        pass
                if native:
                    history = _notepadHistory(obj, action) if action in ("undo", "redo") else None
                    sample = Snapshot(primary, None, selected, mode=action or "", nativeHistory=history,
                                      deletionLength=deletionLength)
                    if selected and selected[0] < selected[1]:
                        try:
                            sample.nativeMark = (native, bool(nativeMessage(native, 0x00B8, timeout=INPUT_SELECTION_TIMEOUT)))
                        except Exception:
                            pass
                    return sample
                return Snapshot(primary, None, selected)
        sample = _captureText(obj, forPaste, action, primary, replacement, append)
        if (forPaste and isinstance(sample, Snapshot) and sample.pasteSelection is not None
            and sample.document.backend != "native"
            and (app in CHROMIUM_BROWSERS or _embeddedChromium(obj, app))):
            selected = sample.pasteSelection
            if sample.document.backend == "uia-direct" and _nativeChromeField(obj):
                sample.mode = "views"
            elif not (isinstance(selected, tuple) and len(selected) == 3 and selected[1] == selected[2]):
                # A page can reject Paste and collapse the selection.
                sample.unconfirmedSelection, sample.pasteSelection = selected, None
        if isinstance(sample, Snapshot) and action in EDIT_ACTIONS and not native:
            sample.scintilla = _scintillaHistory(obj)
            if sample.scintilla is not None:
                sample.mode = action
        return sample
    started = monotonic()
    outlook = outlookVerification.capture(obj, action or "paste") if isOutlook else None
    text = _captureText(obj, forPaste, action) if monotonic() - started < EDITOR_READ_BUDGET else None
    if formatting and monotonic() - started < 0.025 and not _nativeChromeField(obj):
        if isinstance(text, Snapshot):
            text.formatting = formatVerification.capture(obj)
        elif text is None and canRead(obj):
            attributes = formatVerification.capture(obj)
            if attributes is not None:
                text = Snapshot(None, None, formatting=attributes)
    if outlook is not None:
        outlook.text, outlook.textObj = text, obj
        return outlook
    return text


def _documentChange(obj, before, allowDigest):
    """True confirms, False vetoes, None permits independent fallback evidence."""
    after = None
    if before.document.backend == "native":
        hwnd = _textEditHandle(obj)
        if hwnd:
            length = nativeMessage(hwnd, 0x000E)
            if not 0 <= length <= 0x7FFFFFFF:
                raise ValueError("Invalid native text length")
            if length == before.deletionLength:
                return False
            if length != before.document.length:
                # A fresh length change is already sufficient evidence.
                before.evidence = "native"
                before.resultLength = length
                return True
            after = _nativeSnapshotAtLength(hwnd, length)
    elif before.document.backend == "ia2":
        # A fresh IA2 length change is sufficient evidence, exactly as
        # the native path already accepts. Same-length replacements
        # still fall through to the full digest below.
        ia2 = getattr(obj, "IAccessibleTextObject", None)
        if ia2 is not None:
            after = _ia2Document(obj, ia2, before.document.length, allowDigest)
            if after.length != before.document.length:
                if before.deletionOnly(after):
                    return False
                before.evidence = "ia2"
                before.resultLength = after.length
                return True
            if not allowDigest:
                return False
    if after is None:
        # Preserve the UIA/IA2 fallback when WM_GETTEXT is unsupported.
        after = documentSnapshot(obj, before.document.backend)
    if before.deletionOnly(after):
        return False
    if after.backend != before.document.backend:
        return None
    decision = before.compareDocument(after)
    if decision is not None:
        return decision
    if before.nativeHistory is not None:
        # An identical edit may change only the undo stacks. The
        # requested stack must have held an edit, and the opposite
        # must now hold one. A selection change alone is insufficient.
        old = before.nativeHistory
        current = _notepadHistory(obj, before.mode)
        if (current is not None and current[0] == old[0] and old[1] and current[2]
            and current != old):
            # With an empty stack neither direction can use a TOM
            # range on the next key. Leave the reader slot free.
            before.historyExhausted = not current[1]
            return True
    if before.pasteSelection is not None:
        if before.pasteSelection == ("compound-all",):
            if webVerification.collapsedAtEnd(obj):
                return True
        elif isinstance(before.pasteSelection, uiaVerification.PasteSelection):
            if uiaVerification.identicalReplacement(
                obj, before.pasteSelection, DOCUMENT_LIMIT, restored=before.mode == "undo",
            ):
                before.identical = True
                return True
        elif len(before.pasteSelection) == 3:
            _, start, end = before.pasteSelection
            length, selected = readProvider(obj.IAccessibleTextObject, webVerification.ia2Selection)
            if start < end and length == after.length and selected == (end, end):
                return True
        else:
            # Require a transition, not the modified flag left by a prior edit.
            hwnd = nativeEditorHandle(obj)
            if hwnd and getattr(before, "nativeMark", None) == (hwnd, False):
                end = before.pasteSelection[1]
                return bool(nativeMessage(hwnd, 0x00B8, timeout=INPUT_SELECTION_TIMEOUT)
                            and nativeSelection(obj) == (end, end))
            return False
    return None


def _ia2SampleChanged(obj, before, flatLeaf):
    try:
        length, local, selection = readProvider(
            obj.IAccessibleTextObject, _readIA2, before.mode, before.local[0] if before.local else 0,
            before.document.length, flatLeaf,
        )
    except Exception:
        return False
    if before.mode == "cut":
        changed = length < before.document.length
    else:
        if before.deletionLength == length:
            return False
        changed = length != before.document.length
        if not changed:
            before.evidence = _ia2PasteProof(before, local, selection)
            before.resultLocal = local if before.evidence == "ia2" else None
            if before.tracksBounds():
                before.bounds = selection if local == before.local else None
            old = before.unconfirmedSelection
            if old and old[0] == "ia2" and selection == (old[2], old[2]) and not before.evidence:
                # A rejected paste can also collapse a selection. This is
                # only a baseline for FUTURE growth, never a receipt.
                before.collapsed = True
            return bool(before.evidence)
    if changed:
        before.evidence = "ia2"
        before.resultLength = length
    return changed


def textChanged(obj, before, allowDigest=True, *, flatLeaf=None):
    if isinstance(before, Snapshot) and before.tracksBounds():
        # A failed retry must not reuse an earlier, unconfirmed transition.
        before.bounds = None
    if observationBlocked():
        return False
    if nativeEditorHandle(obj):
        if _protectedSource(obj):
            return False
    else:
        try:
            if controlTypes.State.PROTECTED in obj.states:
                return False
        except Exception:
            return False
    if isinstance(before, outlookVerification.OutlookSnapshot):
        if outlookVerification.changed(before):
            return True
        return before.text is not None and (
            obj == before.textObj or webVerification.sameEditableTarget(obj, before.textObj)
        ) and textChanged(obj, before.text, allowDigest=allowDigest)
    if isinstance(before, officeVerification.OfficeSnapshot):
        return officeVerification.changed(before)
    if isinstance(before, excelVerification.ExcelSnapshot):
        return excelVerification.isCell(obj) and excelVerification.changed(before)
    if not canRead(obj):
        return False
    if before.scintilla is not None:
        current = _scintillaHistory(obj)
        if current is None or current[:2] != before.scintilla[:2]:
            return False
        if before.scintilla.moved(current, before.mode):
            before.evidence = "scintilla-history"
            return True
    if before.document is not None and before.document.backend == "ia2" and before.document.digest is None:
        return _ia2SampleChanged(obj, before, flatLeaf)
    wholeParagraph = False
    if isinstance(before.local, webVerification.LocalSample):
        # The caret leaf is a bounded direct read. Try it before a compound
        # subtree/provider read that can exhaust the responsiveness budget.
        if before.expectedBounds or before.mode == "restored":
            changed = webVerification.localChanged(before.local, obj, replacement=True)
            if changed is False:
                before.bounds = before.local.extent[1]
        elif not before.local.paragraph and _embeddedChromium(obj):
            # Recheck the original leaf via the bounded reader. Resolving the
            # caret again here can stall inside MozillaCompoundTextInfo.
            changed = webVerification.localChanged(before.local)
        else:
            changed = webVerification.localChanged(before.local, obj)
        if changed:
            before.evidence = "local-ia2"
            return True
        # A complete unchanged paragraph already covered this subtree. An
        # unavailable/replaced node still needs the normal document fallback.
        wholeParagraph = before.local.paragraph and changed is False
    elif before.local is not None:
        try:
            bookmark, digest = before.local
            if textSample(obj, bookmark) != digest:
                before.evidence = "local"
                return True
        except Exception:
            pass
    if before.document is not None and not wholeParagraph:
        try:
            decision = _documentChange(obj, before, allowDigest)
            if decision is not None:
                return decision
        except (TimeoutError, webVerification.ProtectedTextError):
            return False
        except Exception:
            if before.local is None and before.value is None and before.alternate is None and before.formatting is None:
                raise
    if before.alternate is not None:
        try:
            afterAlternate = _uiaDocument(obj)
            if afterAlternate != before.alternate:
                before.evidence = afterAlternate.backend
                return True
        except Exception:
            pass
    if before.value is not None:
        try:
            afterValue = valueSnapshot(obj)
            if afterValue.backend == before.value.backend and afterValue != before.value:
                before.evidence = afterValue.backend
                if afterValue.backend == "value-msaa":
                    before.msaaCleared = before.value.clearedBy(afterValue)
                return True
        except Exception:
            pass
    # The local sample was already tried once, before the document read.
    return formatVerification.changed(before.formatting)
