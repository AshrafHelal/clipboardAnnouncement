# SPDX-License-Identifier: GPL-2.0-or-later
"""Bounded, read-only checks using Office object models already exposed by NVDA.

Never launch Office, acquire another document, or modify content/selection.
Only independent range copies are bounded; retained text is hashed.
"""

from dataclasses import dataclass
from hashlib import blake2b
from time import monotonic
from math import isfinite

import controlTypes
from .verificationPolicy import appName


LIMIT = 2048


def context(obj):
    name = appName(obj)
    if name in ("winword", "outlook"):
        window = getattr(obj, "WinwordWindowObject", None)
        if window is not None:
            doc = window.document
            return "word", (getattr(obj, "windowHandle", 0), doc.fullName), window
    elif name == "powerpnt":
        window = getattr(obj, "documentWindow", None) or obj
        model = getattr(window, "ppObjectModel", None)
        if model is not None:
            return "powerpoint", (getattr(window, "windowHandle", 0), model.presentation.fullName), model
    return None


def digest(text):
    return blake2b(text.encode("utf-8", "surrogatepass")).digest()


@dataclass
class OfficeSnapshot:
    backend: str
    key: tuple
    model: object
    anchor: object
    reading: tuple
    pasteSelection: object = None
    formatting: object = None


def formatValues(anchor, names=None):
    """Three scalar properties at one ORIGINAL character, never select it."""
    original = anchor[2].duplicate
    original.collapse(1)  # wdCollapseStart
    original.moveEnd(1, 1)  # wdCharacter, independent range only.
    font = original.font
    started = monotonic()
    for name in names or ("bold", "italic", "size"):
        if names is None and monotonic() - started > 0.010:
            break
        value = getattr(font, name)
        if type(value) in (int, float, bool) and value not in (-9999999, 9999999, 9999998) and (type(value) is not float or isfinite(value)):
            # wdUndefined/wdToggle and unavailable values are not evidence.
            yield name, value


def readings(backend, model, anchor):
    if backend == "word":
        # A fresh story from the current selection avoids cached/live bookmarks
        # and handles headers/text boxes as well as the main document.
        storyType, start, original = anchor
        selected = model.selection.range
        if selected.storyType != storyType or not selected.inStory(original):
            raise ValueError("Word story changed")
        story = selected.duplicate
        story.expand(6)  # wdStory; only expands the independent range.
        yield story.end - story.start
        sample = story.duplicate
        start = max(story.start, min(start, story.end))
        sample.setRange(start, min(story.end, start + LIMIT))
        yield digest(sample.text)
        yield story.inlineShapes.count
        yield model.document.shapes.count
        return
    slideID, frame, start = anchor
    if slideID is None:
        yield model.presentation.slides.count
        return
    slide = model.view.slide
    if slide.slideID != slideID:
        raise ValueError("PowerPoint slide changed")
    yield model.presentation.slides.count
    yield slide.shapes.count
    if frame is None:
        return
    text = frame.textRange
    length = text.length
    yield length
    start = min(start, length)
    yield digest(text.characters(start + 1, min(length - start, LIMIT)).text if start < length else "")


def capture(obj, forPaste=False, action=None):
    if controlTypes.State.PROTECTED in getattr(obj, "states", set()):
        return None
    try:
        ctx = context(obj)
        if ctx is None:
            return None
        backend, key, model = ctx
        states = getattr(obj, "states", set())
        if controlTypes.State.READONLY in states:
            return None
        if backend == "word":
            selected = model.selection.range
            anchor = selected.storyType, max(0, selected.start - 128), selected.duplicate
        else:
            # Text frames have editable-text role; other objects use structural
            # counts without enumerating every shape/slide.
            frame = getattr(obj, "ppObject", None) if getattr(obj, "role", None) == controlTypes.Role.EDITABLETEXT else None
            if model.selection.type == 1:  # Slide thumbnails/sorter.
                anchor = None, None, 0
            else:
                start = max(0, model.selection.textRange.start - 129) if frame is not None else 0
                anchor = model.view.slide.slideID, frame, start
        selection = (selected.start, selected.end) if backend == "word" and forPaste else None
        before = OfficeSnapshot(backend, key, model, anchor, tuple(readings(backend, model, anchor)), selection)
        if backend == "word" and action in ("undo", "redo"):
            try:
                before.formatting = tuple(formatValues(anchor))
            except Exception:
                pass
        return before
    except Exception:
        return None


def changed(before):
    if any(value != old for old, value in zip(before.reading, readings(before.backend, before.model, before.anchor))):
        return True
    if before.pasteSelection is not None:
        start, end = before.pasteSelection
        selected = before.model.selection.range
        # Identical-text replacement is only inferred for a non-empty selection
        # with text clipboard metadata, ending collapsed at the original end.
        if start != end and selected.start == selected.end == end:
            return True
    if before.formatting:
        try:
            after = dict(formatValues(before.anchor, [name for name, _ in before.formatting]))
            return any(name in after and after[name] != value for name, value in before.formatting)
        except Exception:
            pass
    return False


def sameTarget(obj, before):
    try:
        ctx = context(obj)
        if ctx is None:
            return None  # Unavailable/busy is not proof of a different target.
        if ctx[:2] != (before.backend, before.key):
            return False
        if before.backend == "word":
            selected = ctx[2].selection.range
            return selected.storyType == before.anchor[0] and bool(selected.inStory(before.anchor[2]))
        if before.anchor[0] is None:
            return True  # Structural slide-count checks remain in this window.
        if ctx[2].view.slide.slideID != before.anchor[0]:
            return False
        frame = before.anchor[1]
        if frame is not None:
            current = getattr(obj, "ppObject", None)
            return current is not None and current.parent.ID == frame.parent.ID
        return True
    except Exception:
        return None


def selectionState(obj):
    try:
        ctx = context(obj)
        if ctx is None:
            return None
        backend, _, model = ctx
        if backend == "word":
            selected = model.selection.range
            story = selected.duplicate
            story.expand(6)
            return selected.start == selected.end, selected.start == story.start and selected.end == story.end and story.end > story.start
        selected = model.selection
        if selected.type == 2:  # ppSelectionShapes
            total = model.view.slide.shapes.count
            count = selected.shapeRange.count
            return count == 0, total > 0 and count == total
        if selected.type == 1:  # ppSelectionSlides
            total = model.presentation.slides.count
            count = selected.slideRange.count
            return count == 0, total > 0 and count == total
        # Text selection is handled by NVDA's TextInfo fallback.
    except Exception:
        pass
    return None
