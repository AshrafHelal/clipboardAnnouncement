# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify Google Sheets' Select All from the Name box and range status."""

import re
import unicodedata
from hashlib import blake2b
from typing import NamedTuple
from urllib.parse import urlsplit

from .uiaVerification import _boolValue


_CELL = r"\$?([a-z]{1,3})\$?([1-9]\d{0,7})"
_RANGE = rf"{_CELL}\s*(?::|\bto\b|\bthrough\b|إلى|حتى)\s*{_CELL}"
_ADDRESS = re.compile(rf"(?:{_RANGE}|{_CELL})")
_FROM_FIRST_ROW = re.compile(r"1:([1-9][0-9]{0,7})")
# The range status is localized by the Sheets UI. Accept the completed
# selection words the name box can be paired with, in either word order.
_STATUS = (
    r"(?:selected|محدد|محددة|تم تحديد|ausgewählt|sélectionné|sélectionnée|"
    r"seleccionado|seleccionada|selezionato|selezionata|выделено|выделен|"
    r"selecionado|selecionada|geselecteerd|zaznaczone|zaznaczony|"
    r"選択済み|選択|選取|選取範圍)"
)
_RANGE_SELECTED = re.compile(rf"(?:{_RANGE}\s*{_STATUS}|{_STATUS}\s*{_RANGE})")
_ENDPOINT = re.compile(rf"(?:^| ){_CELL}$")
_AMBIGUOUS = re.compile(rf"(?<![\w$])(?:{_CELL}|selected|deselected|unselected|through|not|failed|cancelled|canceled)\b")
_ARABIC_MARKS = dict.fromkeys(range(0x064B, 0x0653), None)
_ARABIC_MARKS[0x0670] = None


class Selection(NamedTuple):
    document: tuple
    address: tuple
    confirmed: bool
    freshStatus: bool = False

    @property
    def repeatable(self):
        return len(self.address) == 4 or self.address[0] == "rows"

    def changed(self, before):
        return (
            self.confirmed and (len(self.address) == 4 or (
                self.address[0] == "rows" and before.address[0] != "rows"
            ))
            and self.document == before.document and self.address != before.address
        )


def _annotatedRange(label):
    # Sheets can describe each endpoint before its address. Only accept the
    # completed English status, with exactly one unambiguous pair of endpoints.
    if not label.endswith(" selected"):
        return None
    left, separator, right = label.removesuffix(" selected").partition(" through ")
    if not separator:
        return None
    coordinates = ()
    for part in (left, right):
        match = _ENDPOINT.search(part)
        if not match or _AMBIGUOUS.search(part, 0, match.start()):
            return None
        coordinates += match.groups()
    return coordinates


def _coordinates(label, status=False):
    if not isinstance(label, str) or len(label) > (2048 if status else 100):
        return None
    if status:
        # Sheets may add Arabic vowel marks around the status word.
        label = unicodedata.normalize("NFKC", label).translate(_ARABIC_MARKS)
        label = " ".join(label.casefold().split()).rstrip(".!…")
    else:
        label = label.casefold().strip()
        rows = _FROM_FIRST_ROW.fullmatch(label)
        if rows:
            # Distinct from a cell pair: Ctrl+A again can deselect the sheet.
            return ("rows", "1", rows[1])
    match = (_RANGE_SELECTED if status else _ADDRESS).fullmatch(label)
    if match is not None:
        coordinates = tuple(value for value in match.groups() if value is not None)
    elif status:
        coordinates = _annotatedRange(label)
    else:
        return None
    if coordinates is None:
        return None
    return coordinates[:2] if len(coordinates) == 4 and coordinates[:2] == coordinates[2:] else coordinates


def readSelection(client, process, readStatus, requireTime, *, statusProof=None):
    """Use only the focused Sheets document, never worksheet values."""
    requireTime()
    focus = client.GetFocusedElement()
    if not focus or focus.GetCurrentPropertyValueEx(30002, True) != process:
        return None
    requireTime()
    if _boolValue(focus.GetCurrentPropertyValueEx(30019, True)) is not False:
        return None
    requireTime()
    focusedID = tuple(focus.GetRuntimeId())
    walker = client.RawViewWalker
    document = focus
    for _ in range(16):
        requireTime()
        if document.GetCurrentPropertyValueEx(30003, True) == 50030:  # Document
            break
        requireTime()
        document = walker.GetParentElement(document)
        if not document:
            return None
    else:
        return None
    result = _documentSelection(client, document, readStatus, requireTime, statusProof)
    requireTime()
    if not focusedID or tuple(client.GetFocusedElement().GetRuntimeId()) != focusedID:
        return None
    requireTime()
    return result


def _documentKey(document, url):
    if not isinstance(url, str):
        return None
    target = urlsplit(url if "://" in url else "https://" + url)
    if target.scheme != "https" or target.hostname != "docs.google.com" or not target.path.startswith("/spreadsheets/d/"):
        return None
    documentID = tuple(document.GetRuntimeId())
    if not documentID:
        return None
    return documentID, blake2b(url.encode("utf-8", "surrogatepass")).digest()


def _sheetStatus(label):
    if not isinstance(label, str) or len(label) >= 100:
        return None
    label = unicodedata.normalize("NFKC", label).translate(_ARABIC_MARKS)
    label = " ".join(label.casefold().split()).rstrip(".!…")
    if label in ("all cells selected", "تم تحديد كل الخلايا", "تم تحديد جميع الخلايا"):
        return True
    if label in ("all cells deselected", "تم إلغاء تحديد كل الخلايا", "تم إلغاء تحديد جميع الخلايا"):
        return False
    return None


def statusEventSource(source, label, before, process):
    """Freeze only the sender identity and exact range from a new UIA event."""
    if source.processID != process:
        return ()
    element = source.UIAElement
    if label is None:
        if element.GetCachedPropertyValueEx(30003, True) != 50020:  # Status text itself.
            return ()
        label = element.GetCachedPropertyValueEx(30005, True)
    if before.address[0] == "rows":
        if _sheetStatus(label) is not True:
            return ()
    elif _coordinates(label, status=True) != before.address:
        return ()
    return tuple(element.GetRuntimeId())


def _documentSelection(client, document, readStatus, requireTime, statusProof):
    def prop(element, identifier):
        requireTime()
        return element.GetCurrentPropertyValueEx(identifier, True)

    url = prop(document, 30045)  # Chromium Document Value is its URL.
    requireTime()
    key = _documentKey(document, url)
    if key is None:
        return None

    condition = client.CreatePropertyCondition
    nameBoxCondition = client.CreateAndCondition(condition(30011, "t-name-box"), condition(30003, 50004))
    requireTime()
    nameBox = document.FindFirst(4, nameBoxCondition)
    if not nameBox or _boolValue(prop(nameBox, 30019)) is not False:
        return None
    address = _coordinates(prop(nameBox, 30045))
    if address is None:
        return None
    confirmed = freshStatus = False
    if readStatus and (len(address) == 4 or address[0] == "rows"):
        statusSources = statusProof[1] if statusProof is not None and address == statusProof[0] else ()
        confirmed, freshStatus = _rangeStatus(client, document, address, requireTime, statusSources)
    requireTime()
    if _coordinates(prop(nameBox, 30045)) != address or prop(document, 30045) != url:
        return None
    requireTime()
    return Selection(key, address, confirmed, freshStatus)


def _rangeStatus(client, document, address, requireTime, statusSources):
    condition = client.CreatePropertyCondition
    liveCondition = client.CreateOrCondition(condition(30135, 1), condition(30135, 2))
    textCondition = condition(30003, 50020)  # Text nodes only.
    requireTime()
    panes = document.FindAll(4, liveCondition)
    confirmed = fresh = False
    for paneIndex in range(min(panes.Length, 16)):
        requireTime()
        pane = panes.GetElement(paneIndex)
        labels = pane.FindAll(2, textCondition)
        for labelIndex in range(min(labels.Length, 4)):
            requireTime()
            status = labels.GetElement(labelIndex)
            label = status.GetCurrentPropertyValueEx(30005, True)
            if address[0] == "rows":
                # A row span alone doesn't prove a full-sheet selection.
                # Never reuse this status for another Ctrl+A on the same span.
                selected = _sheetStatus(label)
                if selected is False:
                    return False, False
                if selected is not True:
                    continue
            elif _coordinates(label, status=True) != address:
                continue
            confirmed = True
            if statusSources and not fresh:
                # Match the sender in this document. For a whole sheet,
                # continue checking for an explicit deselection veto.
                try:
                    fresh = tuple(status.GetRuntimeId()) in statusSources or tuple(pane.GetRuntimeId()) in statusSources
                except Exception:
                    pass
            if address[0] != "rows" and (fresh or not statusSources):
                return True, fresh
    return confirmed, fresh
