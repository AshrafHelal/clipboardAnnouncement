# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify attachments in the active Outlook Classic window.

No CreateObject, message save/send, focus juggling, mail enumeration, body read,
or access to NVDA's lazy nativeOm getter. Only an existing running application
is queried. Copy uses the attachment selection, not the message's attachments.
"""

from dataclasses import dataclass
from time import monotonic

import controlTypes

from .comWindows import identity, objectWindow, rootWindow
from .editContext import _user32
from .fileOperations import MAX_FILE_PROOF_ITEMS
from .security import observationBlocked
from .verificationPolicy import appName


_retryAfter = {}
_runningApplication = None


def selectedAttachments(app, root, sequence, check):
    """Worker only. Resolve Outlook in this apartment, never borrow its main-thread proxy."""
    from comHelper import getActiveObject
    from datetime import timezone
    import ntpath
    from pathlib import PureWindowsPath

    if _user32.GetForegroundWindow() != root or _user32.GetClipboardSequenceNumber() != sequence:
        return
    # UIAccess cannot reliably see Outlook's running object directly. Use
    # NVDA's existing application binding on this worker when available.
    binding = app if getattr(app, "helperLocalBindingHandle", None) else None
    application = getActiveObject("Outlook.Application", dynamic=True, appModule=binding)
    check()
    window = application.ActiveWindow()
    if objectWindow(window) != root:
        return
    check()
    selection = window.AttachmentSelection
    count = selection.Count
    if not 0 < count <= MAX_FILE_PROOF_ITEMS:
        return
    names = {}
    tags = tuple("http://schemas.microsoft.com/mapi/proptag/0x" + tag for tag in ("0E200003", "30070040", "30080040"))
    for index in range(1, count + 1):
        check()
        item = selection.Item(index)
        if item.Type != 1:  # olByValue, not a link or an embedded message.
            return
        name = item.FileName
        path = PureWindowsPath(name)
        reserved = ntpath.isreserved(name) if hasattr(ntpath, "isreserved") else path.is_reserved()
        if not name or path.name != name or name.endswith((" ", ".")) or ":" in name or reserved or path in names:
            return
        # A stored attachment can report PR_ATTACH_SIZE (including MAPI
        # overhead). Outlook exports its creation and modification times in
        # UTC rounded to whole minutes. Neither is required for selection.
        times = None
        try:
            size = item.Size
        except Exception:
            size = None
        if type(size) is not int or size < 0:
            size = None
        if size:
            check()
            try:
                stored, created, modified = item.PropertyAccessor.GetProperties(tags)
                if stored == size:
                    times = tuple(
                        int((value.replace(tzinfo=timezone.utc).timestamp() + 30) // 60) * 60_000_000_000
                        for value in (created, modified)
                    )
            except Exception:
                pass
        names[path] = (ntpath.normcase(name), size, times)
    if _user32.GetForegroundWindow() == root and _user32.GetClipboardSequenceNumber() == sequence:
        return tuple(names.values())


def existingApplication(obj):
    global _runningApplication
    app = getattr(obj, "appModule", None)
    if app is None:
        return None
    # Do not getattr(app, 'nativeOm'): its lazy getter may display a waiting
    # dialog, pump messages, and move focus for a whole second.
    existing = vars(app).get("nativeOm")
    if existing is not None:
        return existing
    pid = getattr(obj, "processID", 0)
    if _runningApplication is not None and _runningApplication[0] == pid:
        return _runningApplication[1]
    if monotonic() < _retryAfter.get(pid, 0):
        return None
    _retryAfter.clear()  # At most one failed app hint; no process-ID accumulation.
    _retryAfter[pid] = monotonic() + 3.0
    try:
        from comtypes.client import GetActiveObject

        application = GetActiveObject("Outlook.Application", dynamic=True)
        _runningApplication = (pid, application)
        return application
    except Exception:
        return None


@dataclass
class ComposeContext:
    key: tuple
    application: object
    window: object
    item: object


@dataclass
class OutlookSnapshot:
    context: ComposeContext
    count: int
    action: str
    text: object = None
    textObj: object = None


def context(obj, application=None):
    if observationBlocked() or appName(obj) != "outlook":
        return None
    if controlTypes.State.PROTECTED in getattr(obj, "states", set()):
        return None
    application = existingApplication(obj) if application is None else application
    if application is None:
        return None
    try:
        root = rootWindow(getattr(obj, "windowHandle", 0))
        window = application.ActiveWindow()
        if not root or objectWindow(window) != root:
            return None
        try:
            item = window.CurrentItem  # Inspector, including unsaved messages.
        except Exception:
            item = window.ActiveInlineResponse  # Explorer reading-pane reply.
        if item is None or bool(item.Sent):
            return None
        itemID = identity(item)
        if not itemID:
            return None
        return ComposeContext((getattr(obj, "processID", 0), root, itemID), application, window, item)
    except Exception:
        return None


def capture(obj, action="paste"):
    ctx = context(obj)
    if ctx is None:
        return None
    try:
        count = ctx.item.Attachments.Count
        if type(count) is int and count >= 0:
            return OutlookSnapshot(ctx, count, action, textObj=obj)
    except Exception:
        pass
    return None


def sameTarget(obj, before):
    if getattr(obj, "processID", 0) != before.context.key[0] or rootWindow(getattr(obj, "windowHandle", 0)) != before.context.key[1]:
        return False
    ctx = context(obj, before.context.application)
    return ctx.key == before.context.key if ctx is not None else None


def changed(before):
    try:
        if identity(before.context.item) != before.context.key[-1]:
            return False
        count = before.context.item.Attachments.Count
        if type(count) is not int or count < 0:
            return False
        # Copying data to a read-only message, a rejected paste, or an unrelated
        # attachment removal is not successful paste evidence.
        if before.action == "paste":
            return count > before.count
        if before.action == "cut":
            return count < before.count
        return count != before.count
    except Exception:
        return False


def clear():
    global _runningApplication
    _retryAfter.clear()
    _runningApplication = None
