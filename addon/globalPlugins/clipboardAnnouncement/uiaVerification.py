# SPDX-License-Identifier: GPL-2.0-or-later
"""Read-only, bounded direct UIA text support for windowless/WebView editors.

Use only the current editor's own pattern. Short-lived Value subscriptions
are restricted to the focused native Chrome address bar.
"""
from hashlib import blake2b
from dataclasses import dataclass

import UIAHandler

from .clipboardUIA import coversDocument, readProvider
from .comWindows import workerReference


def _boolValue(value):
    """Accept VARIANT_BOOL and explicit numeric BOOL bridges, not sentinels."""
    if isinstance(value, bool):
        return value
    if type(value) is int and value in (0, 1, -1):
        return bool(value)
    return None


def boolProperty(element, identifier):
    return readProvider(element, _boolProperty, identifier)[0]


def _boolProperty(element, check, identifier):
    return (_boolValue(element.GetCurrentPropertyValue(identifier)),)


def cachedBoolProperty(obj, identifier):
    """Reuse NVDA's current-cycle UIA snapshot; never fetch or refresh one.

    Reading states prefetches protection into a separate cached element in both
    supported NVDA endpoints. The base UIAElement need not cache this property.
    Missing/unsupported cache data is unknown, not a default False or a reason
    to query the potentially busy provider again.
    """
    try:
        cache = getattr(obj, "_coreCycleUIAPropertyCacheElementCache", None)
        element = cache.get(identifier) if isinstance(cache, dict) else None
        if element is None:
            element = getattr(obj, "UIAElement", None)
        if element is None:
            return None
        return _boolValue(element.GetCachedPropertyValueEx(identifier, True))
    except Exception:
        return None


def isEditable(obj):
    try:
        element = getattr(obj, "UIAElement", None)
        return element is not None and readProvider(element, _editable)
    except Exception:
        return False


def _editable(element, check):
    if _boolValue(element.GetCurrentPropertyValue(30019)) is not False:
        return False
    check()
    controlType = element.GetCurrentPropertyValue(30003)
    if controlType == 50004:
        return True
    if controlType not in (50025, 50003):
        return False
    check()
    if _boolValue(element.GetCurrentPropertyValue(30043)) is not True:
        return False
    check()
    return _boolValue(element.GetCurrentPropertyValue(30046)) is False


def readPattern(obj, operation, *args, protected=False):
    """Run the whole range operation on one worker; never use a live NVDA getter there."""
    element = getattr(obj, "UIAElement", None)
    if element is None:
        raise NotImplementedError("No UIA element")
    pattern = getattr(obj, "__dict__", {}).get("UIATextPattern")
    resolve = workerReference(pattern) if pattern is not None else None
    return readProvider(element, _readPattern, resolve, operation, args, protected)[0]


def _readPattern(element, check, resolve, operation, args, protected):
    if not protected and _boolValue(element.GetCurrentPropertyValue(30019)) is not False:
        raise ValueError("Password editor")
    check()
    pattern = resolve() if resolve is not None else element.GetCurrentPattern(10014).QueryInterface(
        UIAHandler.IUIAutomationTextPattern,
    )
    check()
    return (operation(pattern, check, *args),)


def snapshot(obj, limit, sampleSize):
    return readPattern(obj, _snapshot, limit, sampleSize)


def watchAddress(resolve, check, run, deliver):
    """Listen only to this unprotected Omnibox's Value, for one active burst."""
    from ctypes import c_long
    from queue import Queue
    from comtypes import COMObject
    from comtypes.automation import VT_BSTR, VT_EMPTY
    from comtypes.client import CreateObject

    element = resolve()
    if (element.CurrentClassName != "OmniboxViewViews" or element.CurrentIsPassword
        or not element.CurrentHasKeyboardFocus):
        return
    check()
    client = CreateObject(UIAHandler.CUIAutomation8, interface=UIAHandler.IUIAutomation2)
    client.ConnectionTimeout = client.TransactionTimeout = 300
    cache = client.CreateCacheRequest()
    for prop in (30008, 30019):  # HasKeyboardFocus, IsPassword
        cache.AddProperty(prop)
    samples = Queue(maxsize=64)

    class Handler(COMObject):
        _com_interfaces_ = [UIAHandler.IUIAutomationPropertyChangedEventHandler]

        def HandlePropertyChangedEvent(self, sender, prop, value):
            try:
                if (prop == 30045 and value.vt == VT_BSTR and run.ready and run.observed < run.issued
                    and sender.CachedHasKeyboardFocus and not sender.CachedIsPassword):
                    text = value.value
                    sample = len(text) if run.action == "paste" else blake2b((text + "\0").encode("utf-8", "surrogatepass")).digest()
                    samples.put_nowait(sample)
                    run.wake.set()
            except Exception:
                pass
            finally:
                value.vt = VT_EMPTY  # UIA owns the VARIANT, as in NVDA's handler.

    handler = Handler().QueryInterface(UIAHandler.IUIAutomationPropertyChangedEventHandler)
    check()
    client.AddPropertyChangedEventHandlerNativeArray(element, 1, cache, handler, (c_long * 1)(30045), 1)
    try:
        # A duplicate notification has the same length or digest and earns no receipt.
        run.watch(check, lambda: samples.get_nowait() if not samples.empty() else run.baseline, deliver)
    finally:
        client.RemovePropertyChangedEventHandler(element, handler)


def deletionLength(obj, length):
    """How many characters would remain if only the selection were deleted?"""
    return readPattern(obj, _deletionLength, length)


def _deletionLength(pattern, check, length):
    ranges = pattern.GetSelection()
    if ranges.length != 1:
        return None
    selected = ranges.GetElement(0)
    if selected.CompareEndpoints(0, selected, 1) >= 0:
        return None
    check()
    document = pattern.DocumentRange
    if coversDocument(selected, document):
        return 0
    check()
    text = selected.GetText(length + 1)
    return length - len(text) if isinstance(text, str) and 0 < len(text) <= length else None


def _snapshot(pattern, check, limit, sampleSize):
    document = pattern.DocumentRange
    return rangeSnapshot(document, check, limit, sampleSize)


def rangeSnapshot(document, check, limit, sampleSize):
    check()
    text = document.GetText(limit + 1)
    if not isinstance(text, str):
        raise ValueError("UIA did not return text")
    complete = len(text.encode("utf-16-le", "surrogatepass")) // 2 <= limit
    tail = ""
    if not complete:
        check()
        # Move endpoints in independent native ranges, never the selection or
        # NVDA's live bookmark. This is two bulk calls, not per-character loops.
        end = document.Clone()
        end.MoveEndpointByRange(0, document, 1)
        end.MoveEndpointByUnit(0, 0, -sampleSize)  # Start, TextUnit.Character
        tail = end.GetText(sampleSize)
        if not isinstance(tail, str):
            raise ValueError("UIA did not return tail text")
    digest = blake2b((text[:limit] + "\0" + tail).encode("utf-8", "surrogatepass")).digest()
    return "uia-direct", len(text) if complete else None, digest, complete


def selectionState(obj, checkAll=False, *, protected=False):
    return readPattern(obj, _selectionState, checkAll, protected=protected)


def _selectionState(pattern, check, checkAll):
    ranges = pattern.GetSelection()
    if ranges.length != 1:
        return None
    selected = ranges.GetElement(0)
    collapsed = selected.CompareEndpoints(0, selected, 1) == 0
    allSelected = False
    if checkAll and not collapsed:
        check()
        document = pattern.DocumentRange
        allSelected = coversDocument(selected, document)
    return collapsed, allSelected


@dataclass
class PasteSelection:
    start: object
    end: object
    selectedTextDigest: bytes
    allSelected: bool = False


def capturePasteSelection(obj, limit=65536):
    """Independent endpoint anchors for full OR partial identical replacement.

    Read a bounded original selection, not clipboard data. The surrounding
    document must also be unchanged before this supplementary proof is used.
    """
    return readPattern(obj, _pasteSelection, limit)


def _pasteSelection(pattern, check, limit):
    ranges = pattern.GetSelection()
    if ranges.length != 1:
        return None
    selected = ranges.GetElement(0)
    if selected.CompareEndpoints(0, selected, 1) == 0:
        return None
    document = pattern.DocumentRange
    if coversDocument(selected, document):
        # Preserve the original fresh-endpoint proof even if a provider moves
        # live clones during replacement. Full documents need NO selected-text
        # retrieval here, including documents larger than the sample limit.
        return PasteSelection(None, None, b"", allSelected=True)
    check()
    text = selected.GetText(limit + 1)
    if not isinstance(text, str) or not text or len(text.encode("utf-16-le", "surrogatepass")) // 2 > limit:
        return None
    check()
    start, end = selected.Clone(), selected.Clone()
    start.MoveEndpointByRange(1, start, 0)
    end.MoveEndpointByRange(0, end, 1)
    return PasteSelection(workerReference(start), workerReference(end), blake2b(text.encode("utf-8", "surrogatepass")).digest())


def identicalReplacement(obj, before, limit=65536, *, restored=False):
    if not isinstance(before, PasteSelection):
        return False
    try:
        return readPattern(obj, _identical, before, limit, restored)
    except Exception:
        return False


def _identical(pattern, check, before, limit, restored=False):
    ranges = pattern.GetSelection()
    if ranges.length != 1:
        return False
    current = ranges.GetElement(0)
    order = current.CompareEndpoints(0, current, 1)
    if order > 0 or (order < 0) != restored:
        return False
    check()
    if before.allSelected:
        document = pattern.DocumentRange
        return (current.CompareEndpoints(1, document, 1) == 0
                and (not restored or current.CompareEndpoints(0, document, 0) == 0))
    # Reversed or collapsed anchors do not prove the original range.
    start, end = before.start(), before.end()
    if (start.CompareEndpoints(0, end, 0) >= 0 or current.CompareEndpoints(1, end, 0) != 0
        or (restored and current.CompareEndpoints(0, start, 0) != 0)):
        return False
    retained = start.Clone()
    retained.MoveEndpointByRange(1, end, 0)
    check()
    text = retained.GetText(limit + 1)
    return (
        isinstance(text, str)
        and len(text.encode("utf-16-le", "surrogatepass")) // 2 <= limit
        and blake2b(text.encode("utf-8", "surrogatepass")).digest() == before.selectedTextDigest
    )
