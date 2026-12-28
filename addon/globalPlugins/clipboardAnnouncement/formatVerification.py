# SPDX-License-Identifier: GPL-2.0-or-later
"""Optional, bounded UIA formatting evidence for Undo/Redo only.

Never select text, read full formatting runs, or call EditTextInfo's formatting
fallback: some native implementations temporarily change the real selection.
"""

from dataclasses import dataclass
from time import monotonic
from math import isfinite

import UIAHandler

from . import uiaVerification
from .clipboardUIA import readResolved
from .comWindows import workerReference


ATTRIBUTES = ("UIA_FontSizeAttributeId", "UIA_FontWeightAttributeId", "UIA_IsItalicAttributeId", "UIA_UnderlineStyleAttributeId")


def validAttribute(value):
    return type(value) in (int, bool) or (type(value) is float and isfinite(value))


@dataclass
class FormatSnapshot:
    anchor: object
    values: tuple


def capture(obj):
    if getattr(obj, "UIAElement", None) is None:
        return None
    try:
        return uiaVerification.readPattern(obj, _capture, monotonic())
    except Exception:
        return None


def _capture(pattern, check, started):
    ranges = pattern.GetSelection()
    if ranges.length != 1:
        return None
    check()
    anchor = ranges.GetElement(0).Clone()
    # Anchor the first real character in the ORIGINAL selection. A caret
    # moving to a differently formatted paragraph is not formatting proof.
    anchor.MoveEndpointByRange(1, anchor, 0)
    anchor.ExpandToEnclosingUnit(0)  # TextUnit.Character, independent range.
    values = []
    for name in ATTRIBUTES:
        if monotonic() - started > 0.012:
            break
        identifier = getattr(UIAHandler, name, None)
        if identifier is None:
            continue
        check()
        value = anchor.GetAttributeValue(identifier)
        if validAttribute(value):
            values.append((identifier, value))
    return FormatSnapshot(workerReference(anchor), tuple(values)) if values else None


def changed(before):
    if before is None:
        return False
    try:
        return readResolved(before.anchor, _changed, before.values)
    except Exception:
        return False


def _changed(anchor, check, values):
    for identifier, value in values:
        check()
        after = anchor.GetAttributeValue(identifier)
        # COM sentinels and unavailable providers are not document edits.
        if validAttribute(after) and after != value:
            return True
    return False
