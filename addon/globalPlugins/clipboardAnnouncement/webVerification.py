# SPDX-License-Identifier: GPL-2.0-or-later
"""Web document identity and bounded, exact-editor verification.

No DOM automation, whole-page traversal, character-by-character movement,
or persistent text. Text reads stay inside the edit control;
owning-document checks use only bounded ancestor identity metadata.
"""
from dataclasses import dataclass
from hashlib import blake2b
from time import monotonic
import re
import unicodedata

import api
import controlTypes
import textInfos
from . import uiaVerification
from .clipboardUIA import readProvider
from .comWindows import rootWindow, workerReference
from .scheduling import REPEAT_VIEW
from .security import observationBlocked
from .verificationPolicy import OFFICE_APPS, appName


NODE_LIMIT = 16
DEPTH_LIMIT = 4
TEXT_LIMIT = 8192
NODE_TEXT_LIMIT = 2048
READ_BUDGET = 0.04
FIELD_LIMIT = 4096
CONTEXT_PARENT_LIMIT = 6
# Chromium exposes some empty editables as a BR or a zero-width placeholder.
EMPTY_MARKERS = {blake2b(ch.encode("utf-8")).digest(): ch for ch in ("\n", "\u200b")}
EMPTY_PARAGRAPH = blake2b(repr((1, "\n")).encode("utf-8")).digest()


class ProtectedTextError(ValueError):
    """Do not fall back to an aggregate value containing protected text."""


@dataclass(frozen=True)
class WebContext:
    interceptor: object
    root: object
    key: tuple


def _ancestorDocument(obj):
    """Nearest owning document for ARIA applications without browse mode.

    Identity metadata only: never inspect siblings, text, values or selections.
    Reuse NVDA's bound focus ancestry where possible, rather than COM traversal.
    """
    if not getattr(obj, "IA2UniqueID", None) and getattr(obj, "UIAElement", None) is None:
        return None
    started = monotonic()
    parents = None
    getAncestors = getattr(api, "getFocusAncestors", None)
    if callable(getAncestors) and api.getFocusObject() is obj:
        parents = iter(reversed(getAncestors()))
        if api.getFocusObject() is not obj:
            return None
    process = obj.processID
    current = obj
    for depth in range(CONTEXT_PARENT_LIMIT):
        if (monotonic() - started > READ_BUDGET or current is None
            or current.processID != process or controlTypes.State.PROTECTED in current.states):
            return None
        if current.role == controlTypes.Role.DOCUMENT:
            return current if monotonic() - started <= READ_BUDGET else None
        if depth + 1 == CONTEXT_PARENT_LIMIT:
            break
        current = next(parents, None) if parents is not None else getattr(current, "parent", None)
    return None


def context(obj):
    """NVDA's owning web document, not a guessed neighboring text control.

    Used for clipboard ownership only. A canvas/group with this context is NOT
    thereby readable, editable, selected, or evidence that an edit succeeded.
    """
    try:
        if controlTypes.State.PROTECTED in obj.states:
            return None
        interceptor = getattr(obj, "treeInterceptor", None)
        root = getattr(interceptor, "rootNVDAObject", None)
        if interceptor is not None and (root is None or not interceptor.isReady):
            return None  # A known loading/broken context must not be bypassed.
        if root is None or root.role != controlTypes.Role.DOCUMENT:
            root = _ancestorDocument(obj)
            interceptor = None
        if root is None:
            return None
        if controlTypes.State.PROTECTED in root.states or root.processID != obj.processID:
            return None
        window = getattr(root, "windowHandle", 0)
        if not root.processID or not window:
            return None
        unique = getattr(root, "IA2UniqueID", None)
        if unique:
            key = (root.processID, window, "ia2", unique)
        else:
            element = getattr(root, "UIAElement", None)
            if element is None or uiaVerification.cachedBoolProperty(root, 30019) is not False:
                return None
            runtime = tuple(element.GetRuntimeId())
            if not runtime:
                return None
            key = (root.processID, window, "uia", runtime)
        return WebContext(interceptor, root, key)
    except Exception:
        return None  # No document identity means native feedback is retained.


def _protectedForIdentity(obj):
    """Protection for an identity check without waking a busy provider.

    IA2/native states are local calls and stay authoritative. A pure UIA
    object uses NVDA's current-cycle cache; anything other than an explicit
    "not protected" is treated as protected so an empty cache can never turn
    a password field into proof.
    """
    if getattr(obj, "UIAElement", None) is not None and not getattr(obj, "IA2UniqueID", None):
        return uiaVerification.cachedBoolProperty(obj, 30019) is not False
    return controlTypes.State.PROTECTED in obj.states


def sameContext(obj, before, *, allowUnknown=False):
    try:
        if obj.processID != before.key[0]:
            return False
        sameRoot = obj is before.root
        if not sameRoot and _protectedForIdentity(obj):
            return False
        interceptor = getattr(obj, "treeInterceptor", None)
        if interceptor is not None and interceptor is before.interceptor and interceptor.isReady and interceptor.rootNVDAObject is before.root:
            root = before.root
            if root.processID != before.key[0] or root.windowHandle != before.key[1]:
                return False
            if sameRoot:
                # This exact browse root passed the baseline protection check.
                # An empty cache may reuse that result; explicit protection wins.
                states = _cachedProperty(root, "states") or ()
                if (controlTypes.State.PROTECTED in states
                    or (before.key[2] == "uia" and uiaVerification.cachedBoolProperty(root, 30019) is True)):
                    return False
            elif _protectedForIdentity(root):
                return False
            # Keep the frozen document ID even if a provider reuses a wrapper.
            # These are identity metadata only, never text/selection queries.
            if before.key[2] == "ia2":
                return root.IA2UniqueID == before.key[3]
            # The same interceptor/root wrapper already binds this exact
            # element. Re-reading its runtime ID here can block NVDA's main
            # thread behind a stalled provider, which froze NVDA in Notepad.
            return True
        current = context(obj)
        return (None if allowUnknown else False) if current is None else current.key == before.key
    except Exception:
        return None if allowUnknown else False


def cutContext(obj, before):
    """Retain unavailable identity as None, never as Cut proof."""
    return sameContext(obj, before, allowUnknown=True)


_COPY_COMPLETED = re.compile(r"(?:copied (?:the )?(?:selection|selected text|selected content|text) to (?:the )?clipboard|(?:selection|selected text|selected content|text) copied to (?:the )?clipboard)")


_CUT_COMPLETED = re.compile(r"(?:cut (?:the )?(?:selection|selected text|selected content|text) to (?:the )?clipboard|(?:selection|selected text|selected content|text) cut to (?:the )?clipboard)")


def completedAction(text):
    """Exact completion reports only, never command labels or partial errors."""
    if not isinstance(text, str) or not text or len(text) > 160:
        return None
    label = "".join(ch for ch in text if unicodedata.category(ch) not in ("Cc", "Cf"))
    label = " ".join(label.casefold().split()).rstrip(".!…").strip()
    if _COPY_COMPLETED.fullmatch(label) or label in (
        "تم نسخ التحديد إلى الحافظة", "تم نسخ التحديد الى الحافظة",
        "تم نسخ النص إلى الحافظة", "تم نسخ النص الى الحافظة",
    ):
        return "copy"
    if _CUT_COMPLETED.fullmatch(label) or label in (
        "تم قص التحديد إلى الحافظة", "تم قص التحديد الى الحافظة",
        "تم قص النص إلى الحافظة", "تم قص النص الى الحافظة",
    ):
        return "cut"
    return None


def isCopyCompleted(text):
    return completedAction(text) == "copy"


def _cachedProperty(obj, name):
    """Read only NVDA's current-cycle value; never wake an accessibility provider."""
    getter = getattr(getattr(type(obj), name, None), "fget", None)
    return getattr(obj, "__dict__", {}).get(name, getattr(obj, "_propertyCache", {}).get(getter))


def fastCopyIdentity(obj):
    """Use only cached accessibility identity on the input hook."""
    states = _cachedProperty(obj, "states")
    if states is None or controlTypes.State.PROTECTED in states:
        return None
    role = _cachedProperty(obj, "role")
    if role not in (controlTypes.Role.DOCUMENT, controlTypes.Role.EDITABLETEXT):
        return None
    attributes = _cachedProperty(obj, "IA2Attributes")
    if (role == controlTypes.Role.EDITABLETEXT and isinstance(attributes, dict)
        and attributes.get("id") == "urlbar-input" and getattr(obj, "windowClassName", "") == "MozillaWindowClass"):
        return ("urlbar-input",)
    unique = _cachedProperty(obj, "IA2UniqueID")
    if unique and getattr(obj, "IAccessibleChildID", None) == 0:
        return ("ia2", unique)
    return None


def _sourceKey(obj):
    """Freeze the exact source for a single failed-context recovery attempt."""
    try:
        if controlTypes.State.PROTECTED in obj.states or not obj.processID or not obj.windowHandle:
            return None
        unique = getattr(obj, "IA2UniqueID", None)
        if unique:
            return obj.processID, obj.windowHandle, "ia2", unique
        element = getattr(obj, "UIAElement", None)
        if element is not None and uiaVerification.cachedBoolProperty(obj, 30019) is False:
            runtime = tuple(element.GetRuntimeId())
            if runtime:
                return obj.processID, obj.windowHandle, "uia", runtime
    except Exception:
        pass
    return None


def trackClipboard(pending, mouseTime):
    try:
        protected = controlTypes.State.PROTECTED in pending.obj.states
    except Exception:
        protected = False
    if protected:
        # Never require or read a document context for protected text. Copy
        # uses the same owner/window path as a cross-origin frame.
        pending.webContext = None
        pending.webContextRequired = False
        pending.webOrigin = _sourceKey(pending.obj)
    else:
        scope = context(pending.obj)
        origin = _sourceKey(pending.obj)
        required = scope is not None or isCompoundEditor(pending.obj) or getattr(pending.obj, "treeInterceptor", None) is not None
        if scope is None and origin is None and not required:
            return
        pending.webContext = scope
        pending.webContextRequired = required
        pending.webOrigin = origin
        pending.webRecoveryTried = False
    pending.webMouseTime = mouseTime
    if pending.action == "cut":
        pending.webCutSent = pending.webCutCompleted = False


def _currentInput(plugin, pending, generation=None):
    return bool(
        not plugin._terminated and not observationBlocked() and not plugin._inputHelpActive()
        and pending.generation == plugin._inputGeneration
        and (generation is None or generation == pending.generation)
        and getattr(pending, "webMouseTime", None) == plugin._officeMouseTime()
    )


def recoverContext(plugin, pending):
    """One bounded retry at an existing check/report, never a new timer/wait.

    A missing document cannot be borrowed from a replacement focus wrapper.
    Revalidate the frozen source, input and protection on both sides of the read.
    The normal context resolver retains every ancestor/process/protection bound.
    """
    scope = getattr(pending, "webContext", None)
    if scope is not None or not getattr(pending, "webOrigin", None) or pending.webRecoveryTried:
        return scope
    pending.webRecoveryTried = True
    focus = api.getFocusObject()
    if (focus is not pending.obj or getattr(focus, "sleepMode", False)
        or not _currentInput(plugin, pending) or _sourceKey(focus) != pending.webOrigin):
        return None
    scope = context(focus)
    if (scope is not None and api.getFocusObject() is focus
        and _sourceKey(focus) == pending.webOrigin and _currentInput(plugin, pending)):
        pending.webContext = scope
        return scope
    return None


def sameSource(pending, focus):
    """The same frozen web source key, without requiring a document context."""
    origin = getattr(pending, "webOrigin", None)
    return origin is not None and _sourceKey(focus) == origin


def _sameOrigin(pending, focus, source=None):
    origin = getattr(pending, "webOrigin", None)
    return bool(origin and focus is pending.obj and _sourceKey(focus) == origin
        and (source is None or _sourceKey(source) == origin))


def matchesClipboardSource(plugin, pending, source=None, generation=None):
    """Allow cancellation without a document, but never suppression/proof."""
    if pending is None or pending.action not in ("copy", "cut") or not _currentInput(plugin, pending, generation):
        return False
    focus = api.getFocusObject()
    if getattr(focus, "sleepMode", False):
        return False
    scope = recoverContext(plugin, pending)
    if scope is not None:
        matched = sameContext(focus, scope) and (source is None or sameContext(source, scope))
    else:
        matched = _sameOrigin(pending, focus, source)
    return bool(matched and api.getFocusObject() is focus and _currentInput(plugin, pending, generation))


def clipboardNotification(plugin, text, source=None, generation=None, aborted=False):
    """Own only a completed web Copy/Cut whose success we actually announced.

    Called at native web-feedback boundaries, never from a general speech or
    ui.message filter. No speech waits and no browser/document text is read.
    """
    action = completedAction(text)
    if not aborted and action is None:
        return False
    confirmation = plugin._officeConfirmation
    pending = plugin._pending or (confirmation[0] if confirmation is not None else None)
    if pending is None or (not aborted and pending.action != action):
        return False
    if not matchesClipboardSource(plugin, pending, source, generation):
        # A transient document lookup must not let native speech through and
        # then announce the same live command later. Exact source identity is
        # sufficient to ABANDON our attempt, never to mute/verify that report.
        if (plugin._live(pending) and _currentInput(plugin, pending, generation)
            and _sameOrigin(pending, api.getFocusObject(), source)):
            plugin._cancelExpected(pending, "native-web-report-kept")
        return False
    focus = api.getFocusObject()
    if aborted:
        plugin._cancelExpected(pending, "application-aborted")
        if plugin._officeConfirmation is not None and plugin._officeConfirmation[0] is pending:
            plugin._clearConfirmation()
        return False  # Keep native errors even if clipboard formats appeared.
    if getattr(pending, "webContext", None) is None:
        if plugin._live(pending):
            plugin._cancelExpected(pending, "native-web-report-kept")
        return False  # Never mute native speech using only a focused-source ID.
    if pending.action == "cut":
        if not pending.webCutSent:
            return False  # An older/re-entrant event cannot prove an unsent Cut.
        pending.webCutCompleted = True
    if plugin._live(pending):
        # Cut additionally needs this exact completion. Deferred source removal
        # is allowed ONLY with current, coherent, owned clipboard metadata.
        try:
            if pending.action == "cut":
                plugin._confirmWebCut(pending)
            else:
                plugin._check(pending, fromEvent=True)
        except Exception:
            plugin._cancelExpected(pending, "native-web-report-kept")
            return False  # A failed verifier must not leave a late success armed.
    confirmation = plugin._officeConfirmation
    if (confirmation is None or confirmation[0] is not pending or monotonic() > confirmation[1]
        or plugin._pending is not None or not pending.lastClipboardSequence):
        # If independent proof was unavailable, let this native report win and
        # prevent a later duplicate add-on success for the same operation.
        if plugin._live(pending):
            plugin._cancelExpected(pending, "native-web-report-kept")
        return False
    return bool(
        pending.lastClipboardSequence == plugin._winapi.GetClipboardSequenceNumber()
        and pending.generation == plugin._inputGeneration
        and (generation is None or generation == plugin._inputGeneration)
        and pending.webMouseTime == plugin._officeMouseTime()
        and api.getFocusObject() is focus and not plugin._terminated
        and not observationBlocked() and not plugin._inputHelpActive()
    )


def editableTarget(obj):
    """Normalize an editable browser child to its nearest focusable editor.

    Do not climb into a read-only page/document or change Office's target.
    """
    try:
        if appName(obj) in OFFICE_APPS:
            return obj
        current = obj
        candidate = obj
        pid = getattr(obj, "processID", 0)
        for _ in range(4):
            try:
                states = current.states
            except Exception:
                states = set()
            if controlTypes.State.PROTECTED in states:
                return obj
            role = getattr(current, "role", None)
            if controlTypes.State.EDITABLE not in states and role in tuple(
                getattr(controlTypes.Role, name, None) for name in ("BUTTON", "LINK", "COMBOBOX", "LISTITEM", "TABLECELL")
            ):
                if role == getattr(controlTypes.Role, "COMBOBOX", None) and current is obj and uiaVerification.isEditable(current):
                    return current
                break
            editable = (
                controlTypes.State.EDITABLE in states
                or role == controlTypes.Role.EDITABLETEXT
                or uiaVerification.isEditable(current)
            )
            if editable:
                candidate = current
                if controlTypes.State.FOCUSABLE in states or (
                    current is obj and (role == controlTypes.Role.EDITABLETEXT
                                        or getattr(current, "UIAElement", None) is not None)
                ):
                    return current
            elif role == controlTypes.Role.DOCUMENT:
                break
            parent = getattr(current, "parent", None)
            if parent is None or getattr(parent, "processID", 0) != pid:
                break
            try:
                parentStates = parent.states
            except Exception:
                parentStates = set()
            if controlTypes.State.PROTECTED in parentStates:
                return obj
            # Transparent grouping/text wrappers may sit between the focused
            # leaf and its editor. Inspect bounded ancestry, but return only
            # an explicitly editable candidate, never the generic wrapper.
            current = parent
        return candidate
    except Exception:
        return obj


def sameEditableTarget(focus, target):
    try:
        if getattr(focus, "processID", 0) != getattr(target, "processID", 0):
            return False
        current = editableTarget(focus)
        if current == target:
            return True
        currentElement = getattr(current, "UIAElement", None)
        targetElement = getattr(target, "UIAElement", None)
        if currentElement is not None and targetElement is not None:
            key = tuple(targetElement.GetRuntimeId())
            if key and key == tuple(currentElement.GetRuntimeId()):
                oldWindow = getattr(target, "windowHandle", 0)
                newWindow = getattr(current, "windowHandle", 0)
                return not (oldWindow and newWindow and oldWindow != newWindow)
        oldID = getattr(target, "IA2UniqueID", None)
        return bool(
            oldID and oldID == getattr(current, "IA2UniqueID", None)
            and getattr(target, "windowHandle", 0) == getattr(current, "windowHandle", 0)
        )
    except Exception:
        return False


def coversTextInfo(selected, document):
    return (selected.compareEndPoints(document, "startToStart") == 0
            and selected.compareEndPoints(document, "endToEnd") == 0)


def virtualSelectionState(obj, checkAll=False, *, expectedInterceptor=None):
    """The actual NVDA browse-mode selection, without reading page contents."""
    try:
        if appName(obj) in OFFICE_APPS:
            return None
        if controlTypes.State.PROTECTED in obj.states:
            return None
        interceptor = getattr(obj, "treeInterceptor", None)
        if interceptor is None or not interceptor.isReady or interceptor.passThrough:
            return None
        if expectedInterceptor is not None:
            if interceptor is not expectedInterceptor:
                return None
        else:
            root = getattr(interceptor, "rootNVDAObject", None)
            if root is not None and root is not obj:
                # Without a native browse script, a focused child may own its
                # own selection rather than the document's virtual selection.
                return None
        selected = interceptor.makeTextInfo(textInfos.POSITION_SELECTION)
        collapsed = selected.isCollapsed
        allSelected = False
        if checkAll and not collapsed:
            document = interceptor.makeTextInfo(textInfos.POSITION_ALL)
            allSelected = coversTextInfo(selected, document)
        return collapsed, allSelected
    except Exception:
        return None


def ia2Length(text):
    length = text.nCharacters
    if type(length) is not int or not 0 <= length <= 0x7FFFFFFF:
        raise ValueError("Invalid IA2 text length")
    return length


def _fieldHasCaret(field, check, window):
    """Worker only: the window's visible editing caret must be inside this field."""
    import oleacc

    check()
    caret = oleacc.AccessibleObjectFromWindow(rootWindow(window), -8)  # OBJID_CARET
    check()
    if (not caret or caret.accRole(0) != oleacc.ROLE_SYSTEM_CARET
        or caret.accState(0) & 0x20018001):
        return False
    check()
    x, y, width, height = field.accLocation(0)
    check()
    cx, cy, cw, ch = caret.accLocation(0)
    return x <= cx < cx + cw <= x + width and y <= cy < cy + ch <= y + height


def _comboOption(field, check, window, *, history=False):
    """Return only a selected, virtually focused MSAA option, never its value."""
    from comInterfaces.IAccessible2Lib import IAccessible2, IA2_STATE_EDITABLE

    check()
    active = field.accFocus
    if not active or isinstance(active, int):
        return None
    option = active.QueryInterface(IAccessible2)
    check()
    state = option.accState(0)
    if state & 0x20018007 != 6 or option.accRole(0) != 34 or option.windowHandle != window:
        return None
    # Linked lists can expose FOCUSABLE even on a virtual option. Only
    # a history key sent from the original field can use this fallback.
    if state & 0x100000:
        if not history or option.states & IA2_STATE_EDITABLE or not _fieldHasCaret(field, check, window):
            return None
    return option.uniqueID


def comboSample(field, check, window, editorID, optionID, span, sample):
    """Worker only. An expanded field and its virtual option must still own the edit."""
    import ctypes
    from comInterfaces.IAccessible2Lib import IAccessibleText, IA2_STATE_EDITABLE

    state = field.accState(0)
    if (state & 0x20018045 or state & 0x40100600 != 0x40100200 or field.accRole(0) != 46
        or field.uniqueID != editorID or field.windowHandle != window or not field.states & IA2_STATE_EDITABLE
        or _comboOption(field, check, window, history=getattr(span, "backend", None) == "ia2") != optionID):
        raise ValueError("No matching virtual focus")
    check()
    text = field.QueryInterface(IAccessibleText)
    # An unfocused sibling sharing the popup returns S_FALSE and offset 0.
    # The normal property loses that distinction from a real caret at zero.
    caret = ctypes.c_long(-1)
    if text._IAccessibleText__com__get_caretOffset(ctypes.byref(caret)) != 0 or caret.value < 0:
        raise ValueError("No field caret")
    check()
    result = sample(text, check, "paste", span)
    check()
    if result is NotImplemented or not result[2] or caret.value not in result[2] or field.accState(0) != state:
        raise ValueError("Unstable combo")
    return result


def _paragraphNode(field, index):
    """Resolve the live child as IA2 without automatic IDispatch type discovery."""
    from comInterfaces.IAccessible2Lib import IAccessible2

    # comtypes can spend the entire before-key budget discovering a type
    # library for accChild. Request the same child with an explicit out parameter.
    getChild = getattr(field, "_IAccessible__com__get_accChild", None)
    if getChild is None:
        return field.accChild(index).QueryInterface(IAccessible2)
    from ctypes import POINTER, byref
    from comtypes.automation import IDispatch, VARIANT

    child = POINTER(IDispatch)()
    getChild(VARIANT(index), byref(child))
    if not child:
        raise NotImplementedError
    return child.QueryInterface(IAccessible2)


def _recordFirstField(field, text, check, run, whole, size, length, currentParagraph, marker):
    try:
        check()
        state = field.accState(0)
        # A suggestion may already own virtual focus when the
        # first insertion arrives. Bind both reads to the same
        # non-focusable option, and only sample the original field.
        popup = None
        if (not state & 0x20018045 and run.combo and state & 0x40100600 == 0x40100200):
            popup = _comboOption(field, check, run.target[REPEAT_VIEW])
        if state & 0x20018045 == 4 or popup:
            value = ia2Text(text, 0, size)
            check()
            if (not currentParagraph and not popup and size <= NODE_LIMIT and value == "\ufffc" * size):
                source, bounds = _wholeField(field, check, FIELD_LIMIT)
                if source[2] and bounds == (source[0],) * 2:
                    whole.value = source
            # An old one-character placeholder can survive at
            # either edge, never between two newly inserted lines.
            elif ("\ufffc" not in value and not (marker and marker in (value[0], value[-1]))
                and ia2Endpoints(text, check, size) == (size, size) and length() == size
                and (not popup or _comboOption(field, check, run.target[REPEAT_VIEW]) == popup)):
                data = repr((size, value)) if currentParagraph else value
                whole.value = size, blake2b(data.encode("utf-8", "surrogatepass")).digest(), currentParagraph
    except Exception:
        check()  # An optional fingerprint must not disable ordinary repeats.


def _firstPageChange(initial, wake, check, length, first, field, text, run, whole, *, marker, currentParagraph):
    # The renderer can finish while NVDA's first check is queued. Arm
    # repeats only *after* a fresh result, never on the original size.
    # The first command still has its own normal verification. Selection
    # collapse alone establishes a baseline, never a success.
    before, end, (span, digest) = initial
    delays = (0.008, 0.012, 0.020, 0.032, 0.048, 0.060, 0.040)
    if whole and end is None and (not before or marker):
        # A silent first insertion can land between the 120 and 300 ms
        # retries, just before Select All. Only the existing worker waits.
        delays += (0.025,) * 16
    for delay in delays:
        size = length()
        check()
        if size is None or size != before:
            return first(size, size is not None)
        if marker and not currentParagraph and end is None and size == 1 and text.caretOffset == 1:
            # One real character can replace Chromium's empty line without
            # changing the length. Freeze it before the next Select All.
            check()
            if field.accState(0) & 0x20018045 != 4:
                return length, None, False
            value = ia2Text(text, 0, 1)
            if (value != "\ufffc" and value not in EMPTY_MARKERS.values()
                and ia2Endpoints(text, check, 1) == (1, 1) and length() == 1):
                check()
                whole.value = 1, blake2b(value.encode("utf-8", "surrogatepass")).digest(), False
                return length, 1, True
        if end is not None and ia2Endpoints(text, check, size) == (end, end):
            # A changed selection of equal length may finish while
            # the main thread is busy. Freeze the comparison before
            # another paste can supply the first command's evidence.
            if length() != size:
                continue
            changed = digest is not None and ia2Digest(text, check, size, span) != digest
            if length() == size:
                return first(size, changed)
        if getattr(run, "flatAppend", False) and not run.combo:
            # A rejected first paste must not queue later keys behind it.
            # Keep the first real change for the ordinary verifier. Only
            # distinct transitions after that baseline count as repeats.
            if not run.awaitingAppend:
                if ia2Endpoints(text, check, size) != (size, size):
                    return length, None, False
                if length() != size:
                    continue
                run.awaitingAppend = True
            if not run.issued and not wake.wait(delay):
                continue
            # A late first change still owns the original comparison.
            # Stay available while the same burst accepts native input.
            while monotonic() - run.last <= 0.4:
                wake.clear()
                size = length()
                check()
                if size is None or size != before:
                    return first(size, size is not None)
                wake.wait(0.008 if monotonic() - run.last < 0.035 else 0.020)
            break
        elif wake.wait(delay):
            break
    return length, None, False


def pageLengths(editor, local, run=None):
    """Bind one focused IA2 input or one fixed paragraph, never its surrounding document."""
    leaf = local.obj if isinstance(local, LocalSample) else editor
    whole = getattr(run, "whole", None)
    currentParagraph = isinstance(local, LocalSample) and local.paragraph and (leaf is editor or whole is not None)
    marker = None
    if whole:
        if currentParagraph and local.emptyLine():
            marker = "\n"
        elif isinstance(local, tuple):
            marker = EMPTY_MARKERS.get(local[1])
    if currentParagraph:
        leaf = editor
    if (getattr(editor, "IAccessibleChildID", 0) or not getattr(editor, "IA2UniqueID", None)
        or leaf.windowHandle != editor.windowHandle or leaf.processID != editor.processID):
        return None
    root = workerReference(editor.IAccessibleObject)
    child = workerReference(leaf.IAccessibleObject) if leaf is not editor else None
    body = workerReference(leaf.IAccessibleTextObject)
    identity = editor.processID, editor.IA2UniqueID

    def resolve(check, wake, initial):
        field, text = root(), body()
        node = child() if child else None
        if currentParagraph:
            from comInterfaces.IAccessible2Lib import IAccessibleText

            check()
            if field.accState(0) & 0x20018045 != 4:
                raise ValueError("No focused paragraph")
            if field.accChildCount != 1:
                # A paste can replace the empty paragraph with several. A
                # single paragraph length cannot track repeats in that case.
                if whole and initial is None:
                    source, bounds = _wholeField(field, check, local.size)
                    if source[2] and bounds == (source[0],) * 2:
                        whole.value = source
                return None, None, False
            node = _paragraphNode(field, 1)
            if node.accRole(0) != 20:
                raise ValueError("No single paragraph")
            text = node.QueryInterface(IAccessibleText)

        def length():
            check()
            state = field.accState(0)
            if state & 0x20018041 or (node is not None and node.accState(0) & 0x20000001):
                return None
            # Only the combo from the original edit can lend virtual focus.
            # Its popup can open before the first post-key baseline.
            if (run is not None and not run.ready and not run.combo and node is None
                and state & 0x40100000 == 0x40100000 and field.accRole(0) == 46):
                run.combo = identity
            if state & 4:
                check()
                return ia2Length(text)
            if not (run and run.combo and state & 0x40100600 == 0x40100200):
                return None
            # The IA2 focus can move before NVDA dispatches gainFocus.
            # Validate the actual option on this worker, independently of
            # that event. Only measure the originally bound field.
            check()
            size = ia2Length(text)
            if run.ready and size == run.baseline:
                return size
            popup = _comboOption(field, check, run.target[REPEAT_VIEW])
            check()
            if (not popup or not size or text.caretOffset != size or text.nSelections
                or field.accState(0) != state):
                # A provider can publish the new size before the caret.
                # Retry within the existing budget; never credit a partial read.
                return run.baseline
            # The renderer may replace the active descendant on every edit.
            # NVDA's queued focus can still identify an earlier verified
            # option. Publish IDs only, scoped to this burst and editor.
            if popup not in run.options:
                run.options = (*run.options[-11:], popup)
            return size

        def first(size, changed):
            # The repeat worker already has the exact field and its first
            # post-key size. No new main-thread read, wait or clipboard data.
            if whole and size and size <= FIELD_LIMIT:
                _recordFirstField(field, text, check, run, whole, size, length, currentParagraph, marker)
            return length, size, changed

        if initial is None:
            return first(length(), False)
        return _firstPageChange(
            initial, wake, check, length, first, field, text, run, whole,
            marker=marker, currentParagraph=currentParagraph,
        )
    return resolve


def ia2Text(ia2, start, end):
    if start >= end:
        return ""
    value = ia2.text(start, end)
    # IA2 offsets on Windows are UTF-16 code units. A truncated (but
    # nonempty) response must not masquerade as a different document.
    if not isinstance(value, str) or len(value.encode("utf-16-le", "surrogatepass")) != 2 * (end - start):
        raise ValueError("Incomplete IA2 range")
    return value


def ia2Digest(text, check, length, span):
    """Compare exactly the same bounded ranges after the caret has moved."""
    digest = blake2b()
    for start, end in span:
        check()
        part = ia2Text(text, start, min(length, end))
        digest.update(part.encode("utf-8", "surrogatepass"))
    return digest.digest()


def ia2Endpoints(text, check, length, *, reverse=False):
    check()
    count = text.nSelections
    check()
    if count == 1:
        selection = text.Selection
        start, end = selection(0) if callable(selection) else selection[0]
        if reverse:
            start, end = sorted((start, end))
        if start == end:
            check()
            if text.caretOffset != end:
                return None
    elif count == 0:
        start = end = text.caretOffset
    else:
        return None
    if type(start) is int and type(end) is int and 0 <= start <= end <= length:
        return start, end
    return None


def ia2Selection(text, check, editor=False, protected=False):
    """Protected fields and whole documents expose endpoints only."""
    length = ia2Length(text)
    if editor and not protected and length:
        check()
        if "\ufffc" in ia2Text(text, 0, min(length, 64)):
            raise NotImplementedError
    return length, ia2Endpoints(text, check, length, reverse=protected)


def browserSelection(text, check, editor):
    try:
        return ia2Selection(text, check, editor)
    except NotImplementedError:
        if ia2Length(text) == 1 and ia2Text(text, 0, 1) == "\ufffc" and _emptyParagraphBreak(text, check):
            return False  # Do not let TextInfo count the placeholder as content.
        raise


def _emptyParagraphBreak(text, check):
    """Only a single BR exposed as whitespace, never a selected object or grid."""
    from comInterfaces.IAccessible2Lib import IAccessible2, IAccessibleText, IA2_STATE_EDITABLE

    check()
    field = text.QueryInterface(IAccessible2)
    if (field.accState(0) & 0x20018045 != 4 or field.accRole(0) != 42
        or not field.states & IA2_STATE_EDITABLE or field.accChildCount != 1):
        return False
    check()
    paragraph = _paragraphNode(field, 1)
    if (paragraph.accRole(0) != 20 or paragraph.accState(0) & 0x20018001
        or paragraph.windowHandle != field.windowHandle or paragraph.accChildCount != 1):
        return False
    check()
    line = paragraph.QueryInterface(IAccessibleText)
    if ia2Length(line) != 1:
        return False
    check()
    child = _paragraphNode(paragraph, 1)
    return (child.accRole(0) == 59 and not child.accState(0) & 0x20018001
            and not child.accChildCount and child.windowHandle == field.windowHandle
            and ia2Text(line, 0, 1) == "\n" and field.accState(0) & 0x20018045 == 4)


def nativeDocumentSelected(obj, *, expectedRoot=None):
    """An independent IA2 whole-document proof, without retrieving any text."""
    try:
        if controlTypes.State.PROTECTED in obj.states:
            return False
        if expectedRoot is not None:
            interceptor = getattr(obj, "treeInterceptor", None)
            if interceptor is None or not interceptor.isReady or interceptor.passThrough or interceptor.rootNVDAObject is not expectedRoot:
                return False
            root = expectedRoot
        elif getattr(obj, "role", None) == controlTypes.Role.DOCUMENT:
            root = obj
        elif getattr(obj, "role", None) == getattr(controlTypes.Role, "STATICTEXT", None):
            scope = context(obj)
            root = scope.root if scope is not None else None
        else:
            return False  # A control may own only its field selection.
        if (root is None or root.role != controlTypes.Role.DOCUMENT or root.processID != obj.processID
            or not getattr(root, "IA2UniqueID", None) or controlTypes.State.PROTECTED in root.states):
            return False
        length, selected = readProvider(root.IAccessibleTextObject, ia2Selection)
        return length > 0 and selected == (0, length)
    except Exception:
        return False


def _embeddedText(ia2, check, remaining):
    length = ia2Length(ia2)
    amount = min(length, NODE_TEXT_LIMIT, remaining)
    endAmount = min(128, remaining - amount) if length > amount else 0
    check()
    text = ia2Text(ia2, 0, amount)
    check()
    end = ia2Text(ia2, max(0, length - endAmount), length)
    return length, text, end, amount + endAmount


def _fieldMismatch(field, window, identity):
    """Reject an unsafe or unfocused field before checking its identity."""
    return field.accState(0) & 0x20018045 != 4 or field.windowHandle != window or field.uniqueID != identity


def _partsDigest(parts):
    return blake2b(repr(parts).encode("utf-8", "surrogatepass")).digest()


def _inlineBranch(field, line, check, window, identity, count):
    """Hash the same depth-first sequence as embeddedDigest in one worker turn."""
    from comInterfaces.IAccessible2Lib import IAccessibleText

    paragraph = _embeddedText(line.QueryInterface(IAccessibleText), check, TEXT_LIMIT)
    if paragraph[:3] != (count, "\ufffc" * count, ""):
        return NotImplemented
    # Inline runs can be direct children of the editable. The root prefix
    # is outside the subtree budget and must not be hashed a second time.
    if line is field:
        parts = [paragraph[1], ""]
        remaining, level = TEXT_LIMIT, 1
    else:
        parts = ["\ufffc", "", (1, *paragraph[:3])]
        remaining, level = TEXT_LIMIT - paragraph[3], 2
    for index in range(1, count + 1):
        if not remaining:
            break
        check()
        run = _paragraphNode(line, index)
        if run.accState(0) & 0x20018001:
            return False
        if run.accRole(0) != 42 or run.windowHandle != window or run.accChildCount != 1:
            return NotImplemented
        check()
        leaf = _paragraphNode(run, 1)
        if leaf.accState(0) & 0x20018001:
            return False
        if leaf.accRole(0) != 41 or leaf.windowHandle != window or leaf.accChildCount:
            return NotImplemented
        for depth, node in ((level, run), (level + 1, leaf)):
            check()
            content = _embeddedText(node.QueryInterface(IAccessibleText), check, remaining)
            parts.append((depth, *content[:3]))
            remaining -= content[3]
            if not remaining:
                break
    if line.accChildCount != count or _fieldMismatch(field, window, identity):
        return False
    return _partsDigest(parts)


def _plainBranch(field, check, window, identity, markers=1):
    """Hash one paragraph or its direct runs without navigating NVDA wrappers."""
    from comInterfaces.IAccessible2Lib import IAccessibleText, IA2_STATE_EDITABLE

    if _fieldMismatch(field, window, identity):
        return False
    role = field.accRole(0)
    if role not in (20, 42) or not field.states & IA2_STATE_EDITABLE or field.accChildCount != markers:
        return NotImplemented
    check()
    if markers > 1:
        if role != 20:
            return NotImplemented
        return _inlineBranch(field, field, check, window, identity, markers)
    line = _paragraphNode(field, 1)
    if line.accState(0) & 0x20000001:
        return False
    if line.accRole(0) != 20 or line.windowHandle != window:
        return NotImplemented
    count = line.accChildCount
    if role == 20 and 1 < count and 1 + 2 * count <= NODE_LIMIT:
        return _inlineBranch(field, line, check, window, identity, count)
    if count != 1:
        return NotImplemented
    check()
    leaf = _paragraphNode(line, 1)
    if leaf.accState(0) & 0x20000001:
        return False
    leafRole = leaf.accRole(0)
    if role == 20 and leafRole == 42:
        # After a merge, the last formatted run still has its own text leaf.
        return _inlineBranch(field, line, check, window, identity, count)
    if leafRole not in (41, 59) or leaf.windowHandle != window or leaf.accChildCount:
        return NotImplemented
    check()
    paragraph = _embeddedText(line.QueryInterface(IAccessibleText), check, TEXT_LIMIT)
    check()
    content = _embeddedText(leaf.QueryInterface(IAccessibleText), check, TEXT_LIMIT - paragraph[3])
    if field.accState(0) & 0x20018045 != 4:
        return False
    if paragraph != content:
        return NotImplemented
    parts = ["\ufffc", "", (1, *paragraph[:3]), (2, *content[:3])]
    return _partsDigest(parts)


@dataclass(frozen=True)
class GroupedText:
    digest: bytes
    field: tuple
    runs: tuple
    position: str
    extent: tuple | None = None
    textLeaf: int | None = None

    def replaced(self, other, action):
        if self.field != other.field:
            return False
        # A manual selection may leave its paragraph in place while the
        # editor replaces just the text leaf. A fold retains both IDs.
        if not set(self.runs).isdisjoint(other.runs) and not (
            self.runs == other.runs and self.textLeaf and other.textLeaf and self.textLeaf != other.textLeaf
        ):
            return False
        if action == "undo":
            return self.position == "end" and other.position == "all"
        return action in ("paste", "redo") and self.position == "all" and other.position == "end"


def _groupLeaves(node, count, check, window, directBreak, allowBreak):
    """Validate textless children. Only a single text leaf can supply a replacement ID."""
    from comInterfaces.IAccessible2Lib import IAccessibleText

    # A middle paste can split one leaf into prefix, insertion and suffix.
    # Only interface-less leaves add nothing to the subtree hash.
    single = None
    for index in range(1, count + 1):
        check()
        leaf = _paragraphNode(node, index)
        state = leaf.accState(0)
        lineBreak = state == 0x10040 and allowBreak and leaf.accRole(0) == 59
        if not lineBreak:
            if state & (0x20000001 if directBreak else 0x20018001):
                raise ProtectedTextError
            if directBreak or leaf.accRole(0) != 42:
                raise NotImplementedError
            if count == 1:
                single = leaf
        if leaf.windowHandle != window or leaf.accChildCount:
            raise NotImplementedError
        try:
            leaf.QueryInterface(IAccessibleText)
        except Exception as error:
            if getattr(error, "hresult", None) != -2147467262:  # E_NOINTERFACE
                raise
        else:
            raise NotImplementedError
    if count > 1 and node.accChildCount != count:
        raise ProtectedTextError("Unavailable paragraph")
    return single


def _groupSpan(run, check, length):
    """A selection can disappear after nSelections; keep the text but discard all position evidence."""
    try:
        return ia2Endpoints(run, check, length, reverse=True), False
    except Exception as error:
        if getattr(error, "hresult", None) != -2147024809:  # E_INVALIDARG
            raise
        return None, True


def _groupedBranch(field, check, window, identity, markers, expectedRoot=None):
    """Complete IA2 groups, including a single empty line left by an edit."""
    from comInterfaces.IAccessible2Lib import IAccessibleText, IA2_STATE_EDITABLE

    if _fieldMismatch(field, window, identity):
        return False
    role = field.accRole(0)
    if ((role != 20 and not (role == 42 and markers == 1))
        or not field.states & IA2_STATE_EDITABLE or field.accChildCount != markers):
        return NotImplemented
    parts = [expectedRoot or "\ufffc" * markers, ""]
    directBreak = expectedRoot == "\n"
    keys = []
    total, remaining = 0, NODE_LIMIT
    extent = textLeaf = None
    lostRange = False

    def visit(node, depth, last):
        nonlocal total, remaining, extent, textLeaf, lostRange
        check()
        if depth and node.accState(0) & 0x20018001:
            raise ProtectedTextError
        count = node.accChildCount if depth else markers
        if (depth and (node.accRole(0) != 20 or node.windowHandle != window)) or not 0 < count <= remaining:
            raise NotImplementedError
        remaining -= count
        run = node.QueryInterface(IAccessibleText)
        length = ia2Length(run)
        if not 0 < length <= NODE_TEXT_LIMIT:
            raise NotImplementedError
        check()
        value = ia2Text(run, 0, length)
        if depth:
            parts.append((depth, length, value, ""))
        elif expectedRoot is not None and value != expectedRoot:
            # A new root and an old prefix cannot prove an edit. Only the
            # post-key comparison can retry; keep the initial walk available.
            raise ProtectedTextError("Unstable root")
        span, lost = _groupSpan(run, check, length)
        lostRange = lostRange or lost
        selected = span == (0, length)
        end = not lostRange and span is None and not run.nSelections
        if value == "\ufffc" * count and depth < 2:
            if last:
                end = span == (count - 1, count - 1)
            for i in range(1, count + 1):
                check()
                whole, collapsed = visit(_paragraphNode(node, i), depth + 1, last and i == count)
                selected, end = selected and whole, end and collapsed
            if depth and node.accChildCount != count:
                raise NotImplementedError
            return selected, end
        total += length
        key = node.uniqueID
        if (not depth and not directBreak) or not key or key in keys or total > FIELD_LIMIT or "\ufffc" in value:
            raise NotImplementedError
        if count != 1 and (markers != 1 or depth != 1):
            raise NotImplementedError
        allowBreak = markers == count == 1 and depth <= 1 and value == "\n" and span == (0, 0)
        leaf = _groupLeaves(node, count, check, window, directBreak, allowBreak)
        keys.append(key)
        if markers == 1 and depth == 1 and span is not None and (count > 1 or leaf is not None):
            # The root's sole object marker hides offsets inside this line.
            extent = length, span
            if leaf is not None and span in ((0, length), (length, length)):
                try:
                    textLeaf = leaf.uniqueID
                except Exception:
                    check()  # The paragraph comparison is independent of this optional ID.
        return selected, span == (length, length) if last else end

    try:
        selected, end = visit(field, 0, True)
    except ProtectedTextError:
        return False
    except Exception as error:
        # A child disappeared. Retry on the next check, never walk detached objects.
        if getattr(error, "hresult", None) in (-2147024809, -2147220995):  # E_INVALIDARG, CO_E_OBJNOTCONNECTED
            return False
        raise
    # A single paragraph can also be replaced as a unit. Its text,
    # selection direction and changed node ID obey the same checks.
    if not keys:
        return NotImplemented
    check()
    if field.accChildCount != markers or _fieldMismatch(field, window, identity):
        return False
    if directBreak:
        # The root already contains the break. Its interface-less child
        # contributes no text or replacement evidence to the general walk.
        return _partsDigest(parts)
    if lostRange:
        selected = end = False
        extent = textLeaf = None
    return GroupedText(_partsDigest(parts), (window, identity), tuple(keys),
                       "all" if selected else "end" if end else "", extent, textLeaf)


def embeddedDigest(obj, prefix, tail, rechecking=False):
    """Hash a deterministic bounded subtree when IA2 root text embeds children.

    A time-budget overrun raises instead of returning a variable partial digest:
    different timing must never masquerade as a text change. Node/byte bounds
    are fixed; identical tree/content with new COM wrappers hashes identically.
    """
    started = monotonic()
    plain = (getattr(obj, "windowClassName", "") or "").lower() == "chrome_renderwidgethosthwnd"
    if (0 < len(prefix) <= NODE_LIMIT // 2
        and (prefix == "\ufffc" * len(prefix) or rechecking and not plain and prefix == "\n")
        and not tail and isCompoundEditor(obj)
        and not getattr(obj, "IAccessibleChildID", 0) and getattr(obj, "IA2UniqueID", None)
        and getattr(obj, "IAccessibleObject", None) is not None):
        try:
            branch, args = (_plainBranch, ()) if plain else (_groupedBranch, (prefix if rechecking else None,))
            digest = readProvider(obj.IAccessibleObject, branch, obj.windowHandle, obj.IA2UniqueID, len(prefix), *args)
        except NotImplementedError:
            pass  # Mixed content still needs the general subtree walk.
        else:
            if digest is False:
                raise ProtectedTextError("Unavailable paragraph")
            return digest
    parts = [prefix, tail]
    remaining = TEXT_LIMIT
    stack = [(getattr(obj, "firstChild", None), 1)]
    visited = 0
    while stack and visited < NODE_LIMIT:
        if monotonic() - started > READ_BUDGET:
            raise RuntimeError("Slow browser text provider")
        node, depth = stack.pop()
        if node is None:
            continue
        visited += 1
        if controlTypes.State.PROTECTED in node.states:
            raise ProtectedTextError("Protected descendant")
        ia2 = getattr(node, "IAccessibleTextObject", None)
        if ia2 is not None:
            length, text, end, used = readProvider(ia2, _embeddedText, remaining)
            remaining -= used
            parts.append((depth, length, text, end))
        sibling = getattr(node, "next", None)
        if sibling is not None:
            stack.append((sibling, depth))
        if depth < DEPTH_LIMIT:
            child = getattr(node, "firstChild", None)
            if child is not None:
                stack.append((child, depth + 1))
        if remaining <= 0:
            break
    if monotonic() - started > READ_BUDGET:
        raise RuntimeError("Slow browser text provider")
    return _partsDigest(parts)


def isCompoundEditor(obj):
    """Recognize NVDA's compound IA2 model without constructing/moving ranges."""
    cls = getattr(obj, "TextInfo", None)
    return any(
        base.__name__ == "MozillaCompoundTextInfo"
        or (base.__name__ == "EditorTextInfo" and base.__module__ == "NVDAObjects.IAccessible.chromium")
        for base in getattr(cls, "__mro__", ())
    )


def isCompound(info):
    return hasattr(info, "_startObj") and hasattr(info, "_start")


def collapsedAtEnd(obj):
    """Fresh selection collapsed at the compound document's actual endpoint.

    No selected text retrieval, character movement or stale leaf bookmark.
    Can also match regenerated paragraphs after identical full replacement.
    """
    try:
        selected = obj.makeTextInfo(textInfos.POSITION_SELECTION)
        if not selected.isCollapsed:
            return False
        document = obj.makeTextInfo(textInfos.POSITION_ALL)
        return selected.compareEndPoints(document, "endToEnd") == 0
    except Exception:
        return False


def _localText(ia2, check, offset, size):
    length = ia2Length(ia2)
    start = min(max(0, offset), length)
    check()
    text = ia2Text(ia2, start, min(length, start + size))
    return length, text


def rawSample(info, size):
    """Read within ONE raw IA2 leaf, without moving a compound TextInfo."""
    if not isCompound(info):
        return None
    obj = info._startObj
    ia2 = getattr(obj, "IAccessibleTextObject", None)
    offset = getattr(info._start, "_startOffset", None)
    if ia2 is None or not isinstance(offset, int):
        return None
    if controlTypes.State.PROTECTED in obj.states:
        raise ProtectedTextError("Protected text")
    return readProvider(ia2, _localText, offset, size)[1]


@dataclass
class LocalSample:
    obj: object
    offset: int
    size: int
    digest: bytes
    selected: bool = False
    collapsed: bool = False
    paragraph: bool = False
    extent: tuple | None = None
    runs: tuple = ()
    queuedLeaf: tuple | None = None
    leafCheck: object = None

    def emptyLine(self):
        # Chromium exposes an empty <p><br></p> as one LF, not zero text.
        return self.paragraph and self.digest == EMPTY_PARAGRAPH


def _unit(length, value):
    """An append to the original full field must contain two identical copies."""
    half = len(value) // 2
    if not half or length % 2 or value[:half] != value[half:]:
        raise ValueError("Not a repeated insertion")
    return length // 2, value[:half]


def _paragraphs(field, check, count, *, inlineOnly=False):
    """Compare whole paragraphs or contiguous inline text runs, never a mixture."""
    from comInterfaces.IAccessible2Lib import IAccessibleText

    parts = []
    runs = []
    role = None
    total = count - 1  # One separator per paragraph boundary.
    selected = collapsed = True
    for index in range(1, count + 1):
        check()
        node = _paragraphNode(field, index)
        if node.accState(0) & 0x20018001:
            raise ProtectedTextError("Unavailable paragraph")
        current = node.accRole(0)
        if role is None:
            role = current
            if role == 42:
                total = 0  # Adjacent inline runs have no paragraph separators.
            elif role != 20 or inlineOnly:
                raise NotImplementedError
        if current != role:
            raise NotImplementedError
        if role == 42:
            key = node.uniqueID
            if not key or key in runs or node.windowHandle != field.windowHandle:
                raise NotImplementedError
            runs.append(key)
        check()
        text = node.QueryInterface(IAccessibleText)
        length = ia2Length(text)
        total += length
        if not length or total > FIELD_LIMIT:
            raise NotImplementedError
        check()
        value = ia2Text(text, 0, length)
        if "\ufffc" in value:
            raise NotImplementedError
        parts.append(value)
        bounds = ia2Endpoints(text, check, length)
        selected = selected and bounds == (0, length)
        collapsed = collapsed and bounds is not None and bounds[0] == bounds[1]
    check()
    if field.accChildCount != count:
        raise NotImplementedError
    end = collapsed and bounds == (length, length)
    bounds = (0, total) if selected else (total, total) if end else None
    if runs:
        return _partsDigest(("inline", parts)), (total, bounds), tuple(runs)
    return _partsDigest(parts), (total, bounds)


def _paragraph(field, check, identity, size, selection, doubled=False, merged=False, *, focused=False, markers=None):
    from comInterfaces.IAccessible2Lib import IAccessibleText

    if not focused:
        state = field.accState(0)
        if state & 0x20000041 or (identity is None and state & 0x18004 != 4):
            return NotImplemented
    count = field.accChildCount
    if focused and count != (markers or 1):
        return NotImplemented
    if count != 1:
        if identity is None and selection and not doubled and 1 < count <= NODE_LIMIT:
            if not focused:
                root = field.QueryInterface(IAccessibleText)
                if ia2Length(root) != count or ia2Text(root, 0, count) != "\ufffc" * count:
                    return NotImplemented
            result = _paragraphs(field, check, count)
            if not focused and field.accState(0) & 0x20018045 != 4:
                return NotImplemented
            return result
        return NotImplemented
    check()
    node = _paragraphNode(field, 1)
    if identity is not None and node.uniqueID != identity:
        return NotImplemented
    if node.accState(0) & 0x20000001:
        if focused:
            raise ProtectedTextError("Unavailable paragraph")
        return NotImplemented
    role = node.accRole(0)
    if role == 41 and identity is None and selection and not focused and not doubled:
        # A full-line paste can remove the paragraph wrapper. During an
        # exact replacement comparison, sample the same line at the root
        # so Undo can restore the wrapper without changing the text hash.
        if node.accChildCount or node.windowHandle != field.windowHandle:
            return NotImplemented
        node = field
    elif role != 20:
        return NotImplemented
    check()
    text = node.QueryInterface(IAccessibleText)
    limit = FIELD_LIMIT if identity is None or selection else size
    length, value = _localText(text, check, 0, limit)
    if (identity is None and selection and not doubled and (not focused or markers)
        and (1 < length <= NODE_LIMIT or merged and length == 1)
        and value == "\ufffc" * length and node.accChildCount == length):
        result = _paragraphs(node, check, length, inlineOnly=True)
        if field.accState(0) & 0x20018045 != 4:
            return NotImplemented
        return result
    if not 0 < length <= limit or "\ufffc" in value:
        return NotImplemented
    bounds = ia2Endpoints(text, check, length) if selection else None
    if doubled:
        length, value = _unit(length, value)
    digest = _partsDigest((length, value))
    return digest, (length, bounds)


def _wholeField(field, check, size, doubled=False, *, single=None):
    """One focused edit, flat or composed of plain paragraphs. No text leaves the reader."""
    from comInterfaces.IAccessible2Lib import IAccessibleText

    text = field.QueryInterface(IAccessibleText)
    length = ia2Length(text)
    if length > FIELD_LIMIT:
        raise NotImplementedError
    check()
    value = ia2Text(text, 0, length)
    paragraph = 0 < length <= NODE_LIMIT and value == "\ufffc" * length
    if paragraph:
        # Every whole-field request checks the root state before and after
        # this read. Avoid a third cross-process state query in the middle.
        line = single if length == 1 and single is not None else _paragraph(
            field, check, None, size, True, doubled, focused=True, markers=length,
        )
        if line is NotImplemented:
            raise NotImplementedError
        digest, (length, bounds) = line[:2]
    else:
        if "\ufffc" in value:
            raise NotImplementedError
        bounds = ia2Endpoints(text, check, length)
        if doubled:
            length, value = _unit(length, value)
        digest = blake2b(value.encode("utf-8", "surrogatepass")).digest()
    check()
    if field.accState(0) & 0x20018045 != 4:
        raise NotImplementedError
    return (length, digest, paragraph), bounds


def _protectedPosition(field, window, identity, check):
    """Read only lengths and endpoints, with the protected identity checked on both sides."""
    from comInterfaces.IAccessible2Lib import IAccessibleText, IA2_STATE_EDITABLE

    check()
    if (field.accState(0) & 0x20018045 != 0x20000004 or field.windowHandle != window
        or field.uniqueID != identity or not field.states & IA2_STATE_EDITABLE):
        raise NotImplementedError
    text = field.QueryInterface(IAccessibleText)
    length = ia2Length(text)
    bounds = ia2Endpoints(text, check, length, reverse=True)
    check()
    if (not bounds or ia2Length(text) != length or field.accState(0) & 0x20018045 != 0x20000004
        or field.windowHandle != window or field.uniqueID != identity):
        raise NotImplementedError
    return length, bounds


def _deletionSample(field, window, identity, check, size, cancelled, retryEvent=None):
    """Capture one complete ordinary field, or retry a vanished range after a fresh edit event."""
    from comtypes import COMError
    from comtypes.hresult import E_INVALIDARG
    from comInterfaces.IAccessible2Lib import IAccessibleText, IA2_STATE_EDITABLE

    check()
    if ((cancelled and cancelled.is_set()) or _fieldMismatch(field, window, identity)
        or field.accRole(0) not in (42, 46) or not field.states & IA2_STATE_EDITABLE):
        raise NotImplementedError
    check()
    text = field.QueryInterface(IAccessibleText)
    length = ia2Length(text)
    if length > FIELD_LIMIT:
        raise NotImplementedError
    check()
    try:
        value = ia2Text(text, 0, length)
    except COMError as error:
        if retryEvent and error.hresult == E_INVALIDARG and retryEvent.is_set():
            return None
        raise
    if value == "\ufffc" and field.accChildCount == 1:
        node = _paragraphNode(field, 1)
        if node.accRole(0) != 20 or node.accState(0) & 0x20000001:
            raise NotImplementedError
        check()
        text = node.QueryInterface(IAccessibleText)
        length, value = _localText(text, check, 0, size)
        if length > size:
            raise NotImplementedError
    if "\ufffc" in value:
        raise NotImplementedError
    bounds = ia2Endpoints(text, check, length, reverse=True)
    check()
    if (cancelled and cancelled.is_set()) or field.accState(0) & 0x20018045 != 4 or not bounds:
        raise NotImplementedError
    if value in EMPTY_MARKERS.values() and bounds == (0, 0):
        value = ""
    return value.encode("utf-16-le", "surrogatepass"), bounds


def watchDeletion(editor, reader, size, sent=None, cancelled=None, selection=None, changed=None, *, protected=False):
    """Compare only endpoints for protected fields. Ordinary fields also require an exact digest."""
    resolve = workerReference(editor.IAccessibleObject)
    window, identity = editor.windowHandle, editor.IA2UniqueID

    def read(check):
        field = resolve()
        if selection:
            start, end, expected, original = selection
        elif protected:
            original, (start, end) = _protectedPosition(field, window, identity, check)
            if start >= end or (sent is not None and sent.is_set()):
                return
            expected = original - (end - start)
        else:
            before, (start, end) = _deletionSample(field, window, identity, check, size, cancelled)
            if start >= end:
                return
            # IA2 indices are UTF-16 units, even for surrogate pairs.
            expected = blake2b(before[:2 * start] + before[2 * end:]).digest()
            original = blake2b(before).digest()
            del before
        if sent is None:
            return start, end, expected, original
        if not sent.wait(0.080):
            return
        # A previously frozen selection also needs a fresh event from this
        # editor. Reading before it can race Chromium replacing the IA2 range.
        if not changed.wait(0.150):
            return
        for delay in (0, 0.012, 0.030, 0.060):
            if cancelled.wait(delay):
                return
            if protected:
                current, bounds = _protectedPosition(field, window, identity, check)
            else:
                value, bounds = (
                    _deletionSample(field, window, identity, check, size, cancelled, changed if delay == 0 else None)
                    or _deletionSample(field, window, identity, check, size, cancelled)
                )
                current = blake2b(value).digest()
                del value
            if current != original:
                return current == expected and bounds == (start, start)
            if bounds != (start, end):
                return  # A selection-only change ended this observation.

    return reader.submit(read, timeout=0.020 if sent is None else 0.198)


def undoFromEmpty(editor, size, backend, *, reader):
    """Poll a late Undo on its original provider outside the input path."""
    child = getattr(editor, "IAccessibleChildID", 0)

    def read(field, check):
        if field.accState(0) & 0x20018045 != 4:
            raise NotImplementedError
        check()
        single = None
        if backend == "value-msaa":
            value = field.accValue(child)
            check()
            if not isinstance(value, str):
                raise NotImplementedError
            if value and value not in EMPTY_MARKERS.values():
                return backend, None
            if value == "\n":
                # The root marker alone doesn't cover the actual caret.
                line = _paragraph(field, check, None, size, True, focused=True)
                check()
                if field.accState(0) & 0x20018045 != 4:
                    raise NotImplementedError
                if line is not NotImplemented:
                    digest, (_, bounds) = line
                    return "", bounds if digest == EMPTY_PARAGRAPH and bounds == (0, 0) else None
        elif backend in ("local-ia2", "leaf") and not child:
            # Resolve the live paragraph before reading any aggregate value.
            # A matching whole value saves a second trip through the root
            # text interface. Neither an old leaf nor a caret alone suffices.
            single = _paragraph(field, check, None, size, True, focused=True)
            check()
            if single is not NotImplemented and single[0] == EMPTY_PARAGRAPH:
                if field.accState(0) & 0x20018045 != 4:
                    raise NotImplementedError
                try:
                    value = field.accValue(0)
                except Exception:
                    value = None
                check()
                if value:
                    if value != "\n" or field.accState(0) & 0x20018045 != 4:
                        return "", None
                    bounds = single[1][1]
                    return "", bounds if bounds == (0, 0) else None
        (length, digest, paragraph), bounds = _wholeField(field, check, size, single=single)
        if not length or (length == 1 and (digest in EMPTY_MARKERS or digest == EMPTY_PARAGRAPH)):
            return "", bounds if bounds == (0, 0) else None
        if backend == "ia2" or (backend == "local-ia2" and paragraph):
            return backend, None
        return "", None

    resolve = workerReference(editor.IAccessibleObject)
    return reader.submit(lambda check: read(resolve(), check), timeout=0.020)


def flatCaretAtStart(text, check, key, length):
    """Worker only: a root-end fold can leave the same static leaf at zero."""
    from comInterfaces.IAccessible2Lib import IAccessible2, IAccessibleText

    check()
    root = text.QueryInterface(IAccessible2)
    if root.accChildCount != 1:
        return False
    check()
    leaf = _paragraphNode(root, 1)
    if leaf.uniqueID != key or leaf.accRole(0) != 41 or leaf.accChildCount:
        return False
    check()
    return ia2Selection(leaf.QueryInterface(IAccessibleText), check) == (length, (0, 0))


def _textLeaf(field, window, identity, length, collapsed, check, withCaret=False, bounds=None):
    """Identify the only static child of an already verified editable root."""
    from comInterfaces.IAccessible2Lib import IAccessibleText

    if field.accChildCount != 1:
        return
    check()
    parent = field
    child = _paragraphNode(field, 1)
    # A paragraph may retain its ID while the text node below it changes.
    if child.accRole(0) == 20:
        if (child.windowHandle != window or child.accState(0) & 0x20018001
            or child.accChildCount != 1):
            return
        check()
        parent = child
        child = _paragraphNode(parent, 1)
    if (child.accRole(0) != 41 or child.windowHandle != window
        or child.accState(0) & 0x20000001 or child.accChildCount):
        return
    key = child.uniqueID
    check()
    expected = bounds if bounds is not None else (length if collapsed else 0, length)
    if not key or ia2Selection(parent.QueryInterface(IAccessibleText), check) != (length, expected):
        return
    offset = None
    if withCaret:
        # The root normalizes both directions to the same endpoints. The
        # static child can still identify the active end of that exact range.
        try:
            check()
            text = child.QueryInterface(IAccessibleText)
            if ia2Selection(text, check) == (length, expected):
                check()
                offset = text.caretOffset
        except Exception:
            check()  # The ordinary ID comparison is independent of the caret.
    if not _fieldMismatch(field, window, identity):
        return (key, offset) if withCaret else key


def _editableRootRole(field, window, identity):
    """Validate the focused root before either post-Copy or history sampling."""
    from comInterfaces.IAccessible2Lib import IA2_STATE_EDITABLE

    if _fieldMismatch(field, window, identity):
        return None
    # A focused contenteditable can be an editable grouping (20).
    role = field.accRole(0)
    return role if role in (20, 42, 46) and field.states & IA2_STATE_EDITABLE else None


def selectedLeaf(editor, reader, length, *, collapsed=False, withCaret=False, bounds=None):
    """One static text child with the expected exact endpoints. No text read."""
    resolve = workerReference(editor.IAccessibleObject)
    window, identity = editor.windowHandle, editor.IA2UniqueID

    def read(check):
        field = resolve()
        check()
        if _editableRootRole(field, window, identity) is None:
            return
        return _textLeaf(field, window, identity, length, collapsed, check, withCaret, bounds)

    return reader.submit(read, timeout=0.080)


def copiedSelection(editor, reader, size, *, includeRole=False, includeLeaf=False, withCaret=False, afterCut=False):
    """One post-Copy read. A previous replacement can request a fresh node ID."""
    resolve = workerReference(editor.IAccessibleObject)
    window, identity = editor.windowHandle, editor.IA2UniqueID

    def read(check):
        field = resolve()
        check()
        role = _editableRootRole(field, window, identity)
        if role is None:
            return
        check()
        source, bounds = _wholeField(field, check, size)
        if afterCut and bounds and 0 <= bounds[0] < bounds[1] <= source[0] and bounds != (0, source[0]):
            # The digest covers the field, not just the restored range.
            return source, role, None, bounds
        if not source[0] or bounds != (0, source[0]):
            return
        if not (withCaret or includeLeaf and not source[2] and role in (20, 42)):
            return (source, role) if includeRole else source
        try:
            leaf = _textLeaf(field, window, identity, source[0], False, check, withCaret)
            if leaf and not withCaret:
                leaf = (leaf, None)
        except Exception:
            check()  # An unsupported child must not discard a valid digest.
            leaf = None
        return source, role, leaf

    return reader.submit(read, timeout=0.080)


def singleParagraph(editor, size, forPaste, *, current=False):
    """Bind a known paragraph or recheck the full editable after its children were replaced."""
    try:
        if current:
            digest, extent, *runs = readProvider(editor.IAccessibleObject, _paragraph, None, size, True)
            bounds = extent[1]
            return LocalSample(editor, 0, size, digest, selected=bool(bounds and bounds[0] != bounds[1]),
                               paragraph=True, extent=extent, runs=runs[0] if runs else ())
        node = editor.firstChild
        if (not node or not node.IA2UniqueID
            or node.processID != editor.processID or node.windowHandle != editor.windowHandle
            or controlTypes.State.PROTECTED in node.states):
            return None
        digest, extent = readProvider(editor.IAccessibleObject, _paragraph, node.IA2UniqueID, size, forPaste)
        bounds = extent[1]
        selected = bool(bounds and bounds[0] != bounds[1])
        return LocalSample(node, 0, size, digest, selected=selected, paragraph=True, extent=extent)
    except TimeoutError:
        raise  # Keep the existing document; do not re-enter a busy provider via TextInfo.
    except Exception:
        return None


def localDigest(obj, offset, size):
    if controlTypes.State.PROTECTED in obj.states:
        raise ProtectedTextError("Protected text")
    length, text = readProvider(obj.IAccessibleTextObject, _localText, offset, size)
    return _partsDigest((length, text))


def captureLocal(info, size):
    try:
        obj = info._startObj
        offset = max(0, info._start._startOffset - 128)
        return LocalSample(obj, offset, size, localDigest(obj, offset, size))
    except Exception:
        return None


def localChanged(before, editor=None, *, replacement=False):
    try:
        obj = before.obj
        if before.paragraph:
            if editor.processID != obj.processID or editor.windowHandle != obj.windowHandle:
                return None
            # Chromium can merge a fully selected set of formatted runs into
            # one run. A folded selection alone does not replace those runs.
            merged = replacement and before.selected and len(before.runs) > 1
            digest, extent, *runs = readProvider(
                editor.IAccessibleObject, _paragraph, None if obj is editor else obj.IA2UniqueID,
                before.size, replacement or (before.selected and not before.collapsed), False, merged,
            )
            bounds = extent[1]
            if runs and len(runs[0]) == 1:
                length = before.extent[0]
                if runs[0][0] in before.runs or extent != (length, (length, length)):
                    return None
            if replacement and digest == before.digest:
                # A cancelled paste can fold the selection to the same end.
                # Require freshly replaced runs as well as the exact endpoints.
                if before.runs and (not runs or not set(before.runs).isdisjoint(runs[0])):
                    return None
                before.extent = extent
            if bounds and bounds[0] == bounds[1]:
                before.collapsed = True
            return digest != before.digest
        if editor is not None:
            # NVDA may retain the old wrapper while Chromium replaces its COM
            # interface. Refresh from the current caret only for the exact same
            # text leaf; caret movement to another paragraph is not evidence.
            try:
                info = editor.makeTextInfo(textInfos.POSITION_SELECTION)
                current = info._startObj
                oldID = getattr(obj, "IA2UniqueID", None)
                if (
                    oldID is not None
                    and oldID == getattr(current, "IA2UniqueID", None)
                    and getattr(obj, "processID", 0) == getattr(current, "processID", 0)
                    and getattr(obj, "windowHandle", 0) == getattr(current, "windowHandle", 0)
                ):
                    obj = current
                    if before.selected and info.isCollapsed:
                        before.collapsed = True
            except Exception:
                pass
        return localDigest(obj, before.offset, before.size) != before.digest
    except Exception:
        return None
