# SPDX-License-Identifier: GPL-2.0-or-later
"""Read-only, bounded Excel cell verification through NVDA's existing objects."""

from dataclasses import dataclass
from hashlib import blake2b

import controlTypes
import UIAHandler
from .verificationPolicy import appName


SIDE = 4
XL_CUT = 2


def isCell(obj):
    return (
        appName(obj) == "excel"
        and getattr(obj, "role", None) in (controlTypes.Role.TABLECELL, controlTypes.Role.LINK)
        and controlTypes.State.PROTECTED not in obj.states
    )


def nativeCell(obj):
    cell = getattr(obj, "excelCellObject", None)
    if cell is None:
        selection = getattr(obj, "excelRangeObject", None)
        if selection is not None:
            cell = selection.Item(1)
    return cell


def _sheetKey(sheet):
    return sheet.Parent.FullName, sheet.CodeName


def nativeKey(cell, sheet=None):
    if sheet is None:
        sheet = cell.Worksheet
    return (*_sheetKey(sheet), cell.Row, cell.Column)


def _historyEntry(commands, identifier, requireTime):
    # Excel's Standard toolbar exposes the multi-level Undo dropdown. Asking
    # for control 128 without its type can return an unrelated menu control.
    control = commands.Item("Standard").FindControl(6, identifier)
    requireTime()
    if control is None or control.Id != identifier:
        return None
    if not control.Enabled:
        return 0, ""
    count = control.ListCount
    if type(count) is not int or count < 1:
        return None
    requireTime()
    top = control.List(1)
    return (count, top) if isinstance(top, str) else None


def _pasteHistory(commands, requireTime):
    entry = _historyEntry(commands, 128, requireTime)
    if entry is None:
        return None
    count, top = entry
    if not count:
        return 0, False
    label = commands.GetLabelMso("Paste")
    if not isinstance(label, str) or not label.strip():
        return None
    return count, top.replace("&", "").strip().casefold() == label.replace("&", "").strip().casefold()


def _historyStacks(commands, requireTime):
    stacks = []
    for identifier in (128, 129):  # Undo and Redo.
        requireTime()
        entry = _historyEntry(commands, identifier, requireTime)
        if entry is None:
            return None
        count, top = entry
        if count and not top:
            return None
        stacks.append((count, fingerprint(top) if count else None))
    return tuple(stacks)


def readCommandState(hwnd, cellKey, history, requireTime, *, historyAction=None):
    """Read command state for the exact Excel window in a worker apartment."""
    from comtypes.automation import IDispatch
    from comtypes.client.dynamic import Dispatch
    from oleacc import AccessibleObjectFromWindow

    window = Dispatch(AccessibleObjectFromWindow(hwnd, -16, IDispatch))  # OBJID_NATIVEOM
    requireTime()
    # Range.Row and Column already identify the first cell of the first
    # area. Keep the independent post-read fence without two Item calls.
    key = nativeKey(window.RangeSelection)
    if cellKey:
        if historyAction is not None:
            # Excel can move the active cell when applying another cell's edit.
            if key[0] != cellKey[0]:
                return None
        elif key != cellKey:
            return None
    requireTime()
    if historyAction is not None:
        state = _historyStacks(window.Application.CommandBars, requireTime)
    elif history:
        state = _pasteHistory(window.Application.CommandBars, requireTime)
    else:
        mode = window.Application.CutCopyMode
        state = (int(mode),) if mode in (0, 1, XL_CUT) else None
    requireTime()
    if state is None or nativeKey(window.RangeSelection) != key:
        return None
    requireTime()
    return key, *state


def commandTargetMatches(snapshot, key):
    if isinstance(snapshot, ExcelSnapshot):
        if snapshot.backend == "native":
            return key == snapshot.key
        _, _, row, column = snapshot.key
        if type(row) is int and type(column) is int:
            return key[-2:] == (row + 1, column + 1)
    return True  # The exact grid window and native cell are checked separately.


def pasteHistoryChanged(before, after):
    return (
        before is not None and after is not None and before[0] == after[0]
        and after[2] and after[1] == before[1] + 1
    )


def editHistoryChanged(action, before, after):
    if before is None or after is None or before[0][0] != after[0][0]:
        return False
    source, destination = (1, 2) if action == "undo" else (2, 1)
    return (
        before[source][0] > 0 and after[source][0] == before[source][0] - 1
        and after[destination][0] == before[destination][0] + 1
        and after[destination][1] == before[source][1]
    )


def sameSampleChanged(before, after):
    if (before.backend != after.backend or before.key != after.key
        or before.formulaProperty != after.formulaProperty or not before.fingerprints or not after.fingerprints):
        return False
    if before.backend == "native":
        return before.fingerprints != after.fingerprints
    # Only the anchor cell is guaranteed to be present in both UIA samples.
    count = 1 if before.formulaProperty is None else 2
    return before.fingerprints[:count] != after.fingerprints[:count]


def uiaItem(obj):
    return obj.UIAElement.GetCurrentPattern(UIAHandler.UIA_GridItemPatternId).QueryInterface(
        UIAHandler.IUIAutomationGridItemPattern,
    )


def uiaContext(obj):
    try:
        item = uiaItem(obj)
        grid = item.CurrentContainingGrid
        runtimeID = tuple(grid.GetRuntimeId())
        if runtimeID:
            return ("grid", runtimeID, item.CurrentRow, item.CurrentColumn), grid
    except Exception:
        pass
    runtimeID = tuple(obj.UIAElement.GetRuntimeId())
    if not runtimeID:
        raise ValueError("Excel cell has no stable UIA identity")
    return ("cell", runtimeID, None, None), None


@dataclass
class ExcelSnapshot:
    backend: str
    key: tuple
    targets: tuple
    formulaProperty: int | None
    fingerprints: tuple
    formatting: tuple = ()


def readings(snapshot):
    if snapshot.backend == "native":
        # Lazy reads let changed() stop on the first observed difference.
        area = snapshot.targets[0]
        yield area.Value2
        yield area.Formula
    else:
        # Always current properties, not NVDA's cached .value (which can also
        # deliberately return None when more than one cell is selected).
        for element in snapshot.targets:
            value = element.GetCurrentPropertyValue(UIAHandler.UIA_ValueValuePropertyId)
            # Unsupported UIA properties can return COM sentinel objects. Their
            # changing Python representations must never count as cell edits.
            if not isinstance(value, str):
                raise ValueError("Excel did not expose a readable cell value/formula")
            yield value
            if snapshot.formulaProperty is not None:
                formula = element.GetCurrentPropertyValue(snapshot.formulaProperty)
                if not isinstance(formula, str):
                    raise ValueError("Excel did not expose a readable cell formula")
                yield formula


def fingerprint(value):
    return blake2b(repr(value).encode("utf-8", "surrogatepass")).digest()


def changed(snapshot):
    if not snapshot.targets:
        return False  # Native paste history only; the old cell was stale.
    # Values are checked before formulas; the UIA destination precedes its
    # neighbors. Unchanged values still check formulas and every original sample.
    if any(
        fingerprint(value) != before
        for before, value in zip(snapshot.fingerprints, readings(snapshot))
    ):
        return True
    if snapshot.formatting:
        try:
            return tuple(formatValues(snapshot)) != snapshot.formatting
        except Exception:
            pass
    return False


def _columnName(number):
    name = ""
    while number > 0:
        number, digit = divmod(number - 1, 26)
        name = chr(65 + digit) + name
    return name


def capture(obj, action=None):
    if not isCell(obj):
        return None
    cell = nativeCell(obj)
    if cell is not None:
        sheet = cell.Worksheet
        key = nativeKey(cell, sheet)
        row, column = key[-2:]
        lastRow = min(row + SIDE - 1, sheet.Rows.Count)
        lastColumn = min(column + SIDE - 1, sheet.Columns.Count)
        # Resolve the exact bounded rectangle on the frozen sheet in one
        # call. A pair of Cells proxies is much costlier across processes.
        try:
            area = sheet.Range(f"{_columnName(column)}{row}:{_columnName(lastColumn)}{lastRow}")
        except Exception:
            area = sheet.Range(sheet.Cells(row, column), sheet.Cells(lastRow, lastColumn))
        snapshot = ExcelSnapshot("native", key, (area,), None, ())
    else:
        key, gridElement = uiaContext(obj)
        targets = [obj.UIAElement]
        # Sample three additional cells rather than enumerating a possibly
        # enormous selection. If grid access is unavailable, keep the cell.
        try:
            grid = gridElement.GetCurrentPattern(UIAHandler.UIA_GridPatternId).QueryInterface(
                UIAHandler.IUIAutomationGridPattern,
            )
            row, column = key[-2:]
            if row is None or column is None:
                raise ValueError("No grid coordinates for adjacent cell samples")
            lastRow, lastColumn = grid.CurrentRowCount - 1, grid.CurrentColumnCount - 1
            seen = {(row, column)}
            for dr, dc in ((0, 1), (1, 0), (1, 1)):
                r = min(row + dr, lastRow)
                c = min(column + dc, lastColumn)
                if (r, c) not in seen:
                    targets.append(grid.GetItem(r, c))
                    seen.add((r, c))
        except Exception:
            pass
        props = getattr(obj, "_UIAExcelCustomProps", None)
        formula = props.cellFormula.id if props is not None else None
        snapshot = ExcelSnapshot("uia", key, tuple(targets), formula, ())
    try:
        snapshot.fingerprints = tuple(fingerprint(value) for value in readings(snapshot))
    except Exception:
        if snapshot.backend != "uia" or len(snapshot.targets) == 1:
            raise
        snapshot.targets = (obj.UIAElement,)
        snapshot.fingerprints = tuple(fingerprint(value) for value in readings(snapshot))
    if action in ("undo", "redo") and snapshot.backend == "native":
        try:
            snapshot.formatting = tuple(formatValues(snapshot))
        except Exception:
            pass
    return snapshot


def formatValues(snapshot):
    # The fixed, at-most-4x4 sample, not an entire worksheet or current selection.
    area = snapshot.targets[0]
    for value in (area.NumberFormat, area.Font.Bold, area.Font.Italic):
        if value is not None and type(value) not in (str, bool, int, float):
            raise ValueError("Unsupported Excel format value")
        yield value


def sameSheet(obj, original):
    try:
        if appName(obj) != "excel" or getattr(obj, "processID", 0) != getattr(original, "processID", 0):
            return False
        current, old = nativeCell(obj), nativeCell(original)
        if current is not None and old is not None:
            return _sheetKey(current.Worksheet) == _sheetKey(old.Worksheet)
        return uiaContext(obj)[0][:2] == uiaContext(original)[0][:2]
    except Exception:
        return False


def _rangeBounds(area):
    return area.Row, area.Column, area.Rows.Count, area.Columns.Count


def _pivotTable(cell):
    try:
        return cell.PivotTable
    except Exception:
        return None  # Excel raises for cells outside a PivotTable.


def _protectedRegion(application, sheet, selected, bounds, count):
    # Protected worksheets can reject CurrentRegion. A filled rectangle
    # surrounded by an empty border is conclusive without reading values.
    row, column, height, width = bounds
    if count <= 1 or count != height * width or not sheet.ProtectContents:
        return
    functions = application.WorksheetFunction
    if functions.CountA(selected) != count:
        return
    first = f"{_columnName(max(1, column - 1))}{max(1, row - 1)}"
    last = f"{_columnName(min(sheet.Columns.Count, column + width))}{min(sheet.Rows.Count, row + height)}"
    if functions.CountA(sheet.Range(f"{first}:{last}")) != count:
        return
    current = application.Selection
    if (current.Areas.Count == 1 and _sheetKey(current.Worksheet) == _sheetKey(sheet)
        and _rangeBounds(current) == bounds):
        return False, True


def selectionState(obj):
    """Verify the whole worksheet, PivotTable report, or current region."""
    if appName(obj) != "excel":
        return None
    try:
        cell = nativeCell(obj)
        if cell is not None:
            application = cell.Application
            selected = application.Selection
            sheet = cell.Worksheet
            sheetKey = _sheetKey(sheet)
            if _sheetKey(selected.Worksheet) != sheetKey:
                return None
            count = selected.CountLarge
            total = sheet.Cells.CountLarge
            if type(count) not in (int, float) or count < 1:
                return None
            if count == total:
                return False, True
            if selected.Areas.Count != 1:
                return count <= 1, False
            # An active cell alone is not an explicit range selection.
            if count == 1:
                explicit = getattr(obj, "excelRangeObject", None)
                if (explicit is None or _sheetKey(explicit.Worksheet) != sheetKey
                    or _rangeBounds(explicit) != _rangeBounds(selected)):
                    return True, False
            bounds = _rangeBounds(selected)
            pivot = _pivotTable(cell)
            if not pivot and getattr(obj, "excelCellObject", None) is None:
                # ExcelSelection uses its first cell as a proxy. The real
                # active cell may identify a pivot when that corner is blank.
                try:
                    pivot = _pivotTable(application.ActiveCell)
                except Exception:
                    pass
            if pivot:
                # TableRange1 is the whole report without report filters;
                # TableRange2 includes them. DataBodyRange is only part of it.
                for name in ("TableRange1", "TableRange2"):
                    try:
                        report = getattr(pivot, name)
                        if (count == report.CountLarge and bounds == _rangeBounds(report)
                            and _sheetKey(report.Worksheet) == sheetKey):
                            return False, True
                    except Exception:
                        pass
                return False, False
            try:
                region = cell.CurrentRegion
            except Exception:
                return _protectedRegion(application, sheet, selected, bounds, count)
            return False, count == region.CountLarge and bounds == _rangeBounds(region)
        element = getattr(obj, "UIAElement", None)
        if element is not None:
            _, grid = uiaContext(obj)
            pattern = grid.GetCurrentPattern(UIAHandler.UIA_GridPatternId).QueryInterface(UIAHandler.IUIAutomationGridPattern)
            selection = grid.GetCurrentPattern(10034).QueryInterface(UIAHandler.IUIAutomationSelectionPattern2)
            count = selection.CurrentItemCount
            total = pattern.CurrentRowCount * pattern.CurrentColumnCount
            return count == 0, total > 0 and count == total
    except Exception:
        pass
    return None


def sameTarget(obj, snapshot, *, staleKey=None):
    """A stale key is valid only for the original wrapper of a verified Cut."""
    try:
        if not isCell(obj):
            return False
        if snapshot.backend == "native":
            cell = nativeCell(obj)
            return cell is not None and nativeKey(cell) in (snapshot.key, staleKey)
        return uiaContext(obj)[0] == snapshot.key
    except Exception:
        return False
