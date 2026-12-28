# SPDX-License-Identifier: GPL-2.0-or-later
"""Shared command limits, clipboard metadata and focused editor identity."""

import ctypes
from ctypes import wintypes
import os
from time import monotonic

import api
import controlTypes
import inputCore

from . import webVerification
from . import uiaVerification
from .comWindows import INPUT_SELECTION_TIMEOUT, _windowClass, nativeMessage
from .webVerification import _cachedProperty as _cachedNVDAProperty
from .verificationPolicy import DELAYS, FOLDER_READ_BUDGET, OFFICE_APPS, appName
from .clipboardMonitor import ClipboardFormats
from .security import observationBlocked


try:
    import winUser
except ImportError:
    winUser = None


_user32 = ctypes.WinDLL("user32", use_last_error=True)
_user32.GetClipboardSequenceNumber.argtypes = []
_user32.GetClipboardSequenceNumber.restype = wintypes.DWORD
_user32.GetClipboardOwner.argtypes = []
_user32.GetClipboardOwner.restype = wintypes.HWND
_clipboardInUse = _user32.GetOpenClipboardWindow
_clipboardInUse.argtypes = []
_clipboardInUse.restype = wintypes.HWND
_user32.AddClipboardFormatListener.argtypes = [wintypes.HWND]
_user32.AddClipboardFormatListener.restype = wintypes.BOOL
_user32.RemoveClipboardFormatListener.argtypes = [wintypes.HWND]
_user32.RemoveClipboardFormatListener.restype = wintypes.BOOL
_user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
_user32.IsClipboardFormatAvailable.restype = wintypes.BOOL
_user32.GetPriorityClipboardFormat.argtypes = [ctypes.POINTER(wintypes.UINT), ctypes.c_int]
_user32.GetPriorityClipboardFormat.restype = ctypes.c_int
_user32.GetUpdatedClipboardFormats.argtypes = [ctypes.POINTER(wintypes.UINT), wintypes.UINT, ctypes.POINTER(wintypes.UINT)]
_user32.GetUpdatedClipboardFormats.restype = wintypes.BOOL
_user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
_user32.RegisterClipboardFormatW.restype = wintypes.UINT
_user32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
_user32.GetWindowLongW.restype = wintypes.LONG
_user32.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
_user32.GetAncestor.restype = wintypes.HWND
_user32.IsWindow.argtypes = [wintypes.HWND]
_user32.IsWindow.restype = wintypes.BOOL
_user32.IsWindowVisible.argtypes = [wintypes.HWND]
_user32.IsWindowVisible.restype = wintypes.BOOL
_user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
_user32.GetWindowThreadProcessId.restype = wintypes.DWORD
_user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, ctypes.c_size_t, ctypes.c_ssize_t]
_user32.PostMessageW.restype = wintypes.BOOL


_WinEvent = ctypes.WINFUNCTYPE(
    None, wintypes.HANDLE, wintypes.DWORD, wintypes.HWND, wintypes.LONG, wintypes.LONG, wintypes.DWORD, wintypes.DWORD,
)
_user32.SetWinEventHook.argtypes = [
    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE, _WinEvent, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
]
_user32.SetWinEventHook.restype = wintypes.HANDLE
_user32.UnhookWinEvent.argtypes = [wintypes.HANDLE]
_user32.UnhookWinEvent.restype = wintypes.BOOL


SUCCESS = {
    "copy": "تم النسخ",
    "cut": "تم القص",
    "paste": "تم اللصق",
    "undo": "تم التراجع",
    "redo": "تمت الإعادة",
    "selectAll": "تم تحديد الكل",
}
TYPED_SUCCESS = {
    "copy": {"file": "تم نسخ عنصر", "text": "تم نسخ نص"},
    "cut": {"file": "تم قص عنصر", "text": "تم قص نص"},
}
CLIPBOARD_UPDATE_ACTIONS = ("copy", "cut")
# Chromium-family browsers expose the same UIA document/name-box tree. The
# Sheets verifier still requires the exact docs.google.com document, so this
# gate only avoids probing unrelated applications.
CHROMIUM_BROWSERS = frozenset((
    "chrome", "msedge", "brave", "vivaldi", "opera", "chromium", "thorium",
))
BROWSER_APPS = CHROMIUM_BROWSERS | frozenset(("firefox", "waterfox", "librewolf"))
EDIT_ACTIONS = ("paste", "undo", "redo")
CONTENT_ACTIONS = EDIT_ACTIONS + ("cut",)
NOTEPAD_COMMANDS = {
    "cut": ("control+x", 0x0300),  # WM_CUT
    "undo": ("control+z", 0x00C7),  # EM_UNDO
    "redo": ("control+y", 0x0454),  # EM_REDO
}
# Normal input first checks through NVDA's immediate main-thread queue.
# If not yet verified, timed checks run at about 1, 10, 30, 80, 200, 500 ms.
# Direct compatibility scripts also check immediately after forwarding.
# File transfers and Explorer's undo queue routinely outlive 500 ms.
# Only an active command uses these sparse, finite retries (60 seconds total).
FOLDER_DELAYS = DELAYS + (1000, 2500, 4000, 5000, 7000, 10000, 15000, 15000)
SELECTION_DELAYS = DELAYS + (500, 1000)
EDITOR_DELAYS = SELECTION_DELAYS
FOLDER_EVENT_INTERVAL = 0.05
FOLDER_EVENT_LIMIT = 12
EDITOR_EVENT_LIMIT = 16
EDITOR_EVENT_INTERVAL = 0.02
SHEETS_BEFORE_KEY = 0.030
NATIVE_TEXT_TIMEOUT = 10  # Milliseconds per Win32 text query for a native baseline.
NATIVE_SELECTION_DELAYS = (50,)  # Initial check plus one retry, never the long timer chain.
NATIVE_SELECT_UIA_TIMEOUT = 1.0  # Off-thread UIA proof; never blocks NVDA's main thread.
NATIVE_SELECT_RETRY_DELAYS = (250, 500)  # Let a large editor apply Ctrl+A before the next UIA proof.
SAMPLE_SIZE = 512


def clipboardState():
    """Read coherent metadata without touching the clipboard lock.

    GetClipboardOwner is a non-blocking metadata query. CountClipboardFormats
    opens the clipboard and can wait behind another application's lock, which
    was the observed freeze point in 1.0. The second result indicates an owner,
    not a format count. The worker can still identify an empty generation.
    """
    sequence = _user32.GetClipboardSequenceNumber()
    pid = wintypes.DWORD()
    owner = _user32.GetClipboardOwner()
    if owner:
        _user32.GetWindowThreadProcessId(owner, ctypes.byref(pid))
    currentSequence = _user32.GetClipboardSequenceNumber()
    if currentSequence != sequence:
        # An old owner's PID and a newer clipboard generation are not evidence
        # of this command. Wait for an ordinary later check, without retries or
        # reading clipboard content on this call.
        return currentSequence, 0, 0
    return sequence, 1 if owner else 0, pid.value


def clipboardHasText():
    """Metadata only; no delayed rendering or clipboard content retrieval."""
    return bool(_user32.IsClipboardFormatAvailable(13) or _user32.IsClipboardFormatAvailable(1))


def _formatIDs(sequence):
    """Format identifiers only, fenced by generation. An unavailable list is not empty."""
    if sequence and not _clipboardInUse():
        ids = (wintypes.UINT * ClipboardFormats.LIMIT)()
        count = wintypes.UINT()
        if (_user32.GetUpdatedClipboardFormats(ids, len(ids), ctypes.byref(count))
            and count.value <= len(ids) and _user32.GetClipboardSequenceNumber() == sequence):
            return tuple(ids[:count.value])
    return None


def clipboardSourcePIDs(obj):
    """Only the editor and its native host, not every browser/app process.

    WebView renderers and their host can have different clipboard-owner PIDs.
    Derive the host from this editor's window, never from process names.
    """
    pids = {getattr(obj, "processID", 0), os.getpid()}
    try:
        element = getattr(obj, "UIAElement", None)
        if element is not None:
            pids.add(element.CurrentProcessId)
    except Exception:
        pass
    hwnd = getattr(obj, "windowHandle", 0)
    if not hwnd:
        # A genuinely windowless NVDA child may not inherit a handle. Limit
        # host resolution to four existing ancestors, not a desktop search.
        started = monotonic()
        ancestor = obj
        try:
            for _ in range(4):
                if monotonic() - started > FOLDER_READ_BUDGET:
                    break
                ancestor = getattr(ancestor, "parent", None)
                if ancestor is None:
                    break
                hwnd = getattr(ancestor, "windowHandle", 0)
                if hwnd:
                    break
        except Exception:
            pass
    if hwnd:
        for window in (hwnd, _user32.GetAncestor(hwnd, 2)):
            if window:
                pid = wintypes.DWORD()
                _user32.GetWindowThreadProcessId(window, ctypes.byref(pid))
                pids.add(pid.value)
    return frozenset(pid for pid in pids if isinstance(pid, int) and pid > 0)


def inputHelpActive():
    return bool(inputCore.manager and inputCore.manager.isInputHelpActive)


def _browserField(obj):
    # Input hook: use only a cached role or the already constructed NVDA
    # editor overlay. A document/grid is not an editable field.
    role = _cachedNVDAProperty(obj, "role")
    if (role == controlTypes.Role.COMBOBOX and controlTypes.State.EDITABLE in (_cachedNVDAProperty(obj, "states") or ())
        and (getattr(obj, "windowClassName", "") or "").lower() == "chrome_renderwidgethosthwnd"):
        return True
    return role == controlTypes.Role.EDITABLETEXT or any(
        (base.__name__ == "Editor" and base.__module__ in (
            "NVDAObjects.IAccessible.chromium", "NVDAObjects.IAccessible.ia2Web",
        )) or (base.__name__ == "EditableText" and base.__module__ == "editableText")
        for base in type(obj).__mro__
    )


def _embeddedChromium(obj, app=None):
    """A renderer hosted in a desktop app can run the same page handlers."""
    if (getattr(obj, "windowClassName", "") or "").lower() != "chrome_renderwidgethosthwnd":
        return False
    if app is None:
        app = appName(obj)
    return app not in OFFICE_APPS and app != "explorer"


def _nativeChromeField(obj, *, addressOnly=False, cachedOnly=False):
    """A Chrome Views edit in the focused frame, never a page or its renderer."""
    try:
        hwnd = obj.windowHandle
        element = obj.UIAElement
        return bool(
            hwnd and api.getFocusObject() is obj
            and obj.windowClassName.lower() == "chrome_widgetwin_1"
            and hwnd == _user32.GetForegroundWindow() == winUser.getGUIThreadInfo(0).hwndFocus
            and element.CachedControlType == 50004 and element.CachedFrameworkId == "Chrome"
            and (element.CachedClassName == "OmniboxViewViews" or (
                not addressOnly and element.CachedClassName == "Textfield"
                and obj.appModule.appName.lower() in CHROMIUM_BROWSERS
            ))
            and not (_cachedNVDAProperty(obj, "treeInterceptor") if cachedOnly else getattr(obj, "treeInterceptor", None))
        )
    except Exception:
        return False


_SHORTCUTS = {
    frozenset(("control",)): {"c": "copy", "x": "cut", "v": "paste", "z": "undo", "y": "redo", "a": "selectAll"},
    frozenset(("control", "shift")): {"z": "redo", "v": "paste"},
    frozenset(("shift",)): {"delete": "cut"},  # Caller excludes permanent delete in Explorer.
}


def gestureAction(gesture):
    """Recognize physical shortcuts even when another NVDA script wins lookup.

    Observation must not depend on our wrapper being the selected script.
    Extra modifiers and non-keyboard gestures deliberately do not match.
    """
    for identifier in getattr(gesture, "identifiers", ()):
        device, separator, keys = identifier.lower().partition(":")
        if not separator or (device != "kb" and not device.startswith("kb(")):
            continue
        parts = keys.split("+")
        commands = _SHORTCUTS.get(frozenset(parts[:-1]))
        if commands and parts[-1] in commands:
            return commands[parts[-1]]
    return None


def _horizontalNavigation(gesture, vk):
    return vk in (35, 36, 37, 39) and any(
        key in gesture.identifiers for key in ("kb:leftArrow", "kb:rightArrow", "kb:home", "kb:end")
    )


def _nativeEditorClass(name):
    return name == "edit" or name.startswith(("richedit", "windowsforms10.edit.", "windowsforms10.richedit"))


def nativeEditorHandle(obj):
    try:
        name = (getattr(obj, "windowClassName", "") or "").lower()
    except Exception:
        return 0
    if _nativeEditorClass(name):
        return getattr(obj, "windowHandle", 0)
    return 0


def _nativeSelectForeground(focus, hwnd, process):
    """Match a native selection to its control, including a windowless NVDA wrapper."""
    try:
        if getattr(focus, "processID", 0) != process or winUser.getGUIThreadInfo(0).hwndFocus != hwnd:
            return 0
        foreground = _user32.GetForegroundWindow()
        if not foreground or _user32.GetAncestor(hwnd, 2) != foreground:
            return 0
        current = getattr(focus, "windowHandle", 0)
        if current in (0, hwnd, foreground) or current == _user32.GetAncestor(hwnd, 1):
            return foreground
    except Exception:
        pass
    return 0


def _staleRenderer(obj):
    # NVDA can retain a closed WebView as its focus. Check the native
    # window before even asking the old accessibility object for states.
    if not _embeddedChromium(obj):
        return False
    view = getattr(obj, "windowHandle", 0)
    root = _user32.GetAncestor(view, 2) if view else None
    return not root or root != _user32.GetForegroundWindow()


def _rendererFocused(view, foreground):
    if not view or not foreground or _user32.GetAncestor(view, 2) != foreground:
        return False
    focused = winUser.getGUIThreadInfo(0).hwndFocus
    if focused == view:
        return True
    # WebView2 can focus the renderer's immediate Chromium frame inside
    # a native host. Require the same thread, never a sibling frame.
    if (not focused or (focused != foreground and focused != _user32.GetAncestor(view, 1))
        or _windowClass(focused) != "chrome_widgetwin_1"
        or _windowClass(view) != "chrome_renderwidgethosthwnd"):
        return False
    thread = _user32.GetWindowThreadProcessId(view, None)
    return bool(thread and thread == _user32.GetWindowThreadProcessId(focused, None))


def _notepadEditor(obj):
    hwnd = nativeEditorHandle(obj)
    if (hwnd and appName(obj) == "notepad"
        and _windowClass(hwnd) == "richeditd2dpt" and _nativeSelectForeground(obj, hwnd, obj.processID)):
        return hwnd
    return 0


def _notepadHistory(obj, action):
    """Availability of the requested stack, then its opposite. Never query text."""
    try:
        hwnd = _notepadEditor(obj)
        if not hwnd:
            # Standard RichEdit 2.0+ also supports both history queries. A
            # delayed value event from the preceding edit must not prove a
            # second Undo/Redo dispatched against an already empty stack.
            hwnd = nativeEditorHandle(obj)
            if (not hwnd or _windowClass(hwnd) not in ("richedit20w", "richedit20a", "richedit50w")
                or winUser.getGUIThreadInfo(0).hwndFocus != hwnd):
                return None
        undo = nativeMessage(hwnd, 0x00C6, timeout=INPUT_SELECTION_TIMEOUT)  # EM_CANUNDO
        redo = nativeMessage(hwnd, 0x0455, timeout=INPUT_SELECTION_TIMEOUT)  # EM_CANREDO
        if undo in (0, 1) and redo in (0, 1):
            return (hwnd, undo, redo) if action == "undo" else (hwnd, redo, undo)
    except Exception:
        pass
    return None


def _edtbxThreadChild(obj):
    # Only an independent identity check. No provider call or text read.
    try:
        host = _cachedNVDAProperty(obj, "windowHandle")
        thread = _user32.GetWindowThreadProcessId(host, None) if host else 0
        if thread:
            info = winUser.getGUIThreadInfo(thread)
            child = info.hwndFocus
            if (child and info.hwndActive and info.hwndActive == _user32.GetForegroundWindow()
                and _user32.GetAncestor(host, 2) == info.hwndActive
                and _user32.GetAncestor(child, 1) == host
                and _user32.GetWindowThreadProcessId(child, None) == thread):
                return child
    except Exception:
        pass
    return 0


def _edtbxHandle(obj, *, requireFocused=False):
    """The real text control behind Excel's Find/Replace EDTBX wrapper."""
    if (getattr(obj, "windowClassName", "") or "").lower() != "edtbx":
        return 0
    hwnd = getattr(obj, "windowHandle", 0)
    process = getattr(obj, "processID", 0)
    try:
        focused = winUser.getGUIThreadInfo(0).hwndFocus if winUser is not None else 0
        if focused:
            name = _windowClass(focused)
            pid = wintypes.DWORD()
            _user32.GetWindowThreadProcessId(focused, ctypes.byref(pid))
            if (name == "edtbx" or _nativeEditorClass(name)) and pid.value == process:
                return focused
    except Exception:
        pass
    if requireFocused:
        return 0  # The host alone cannot validate a previously focused child.
    if hwnd and (name := _windowClass(hwnd)) and (name == "edtbx" or _nativeEditorClass(name)):
        return hwnd
    return 0


def _textEditHandle(obj):
    return nativeEditorHandle(obj) or _edtbxHandle(obj)


def _isTextEditor(obj):
    """True for a focused text field, never for the surrounding grid/document."""
    try:
        target = webVerification.editableTarget(obj)
        role = getattr(target, "role", None)
        if role == controlTypes.Role.EDITABLETEXT:
            return True
        return bool(
            role == getattr(controlTypes.Role, "COMBOBOX", None)
            and controlTypes.State.EDITABLE in target.states
        )
    except Exception:
        return False


def _nativeReadable(obj, hwnd, forSelection):
    """Never query a busy native editor's live UIA states on the input path."""
    try:
        style = _user32.GetWindowLongW(hwnd, -16)
    except Exception:
        return False
    # Unknown window, ES_PASSWORD, or ES_READONLY for editing commands.
    return bool(style and not style & (0x0020 if forSelection else 0x0820)
                and controlTypes.State.PROTECTED not in (_cachedNVDAProperty(obj, "states") or ())
                and uiaVerification.cachedBoolProperty(obj, 30019) is not True)


def _protectedSource(obj):
    """True for a password/protected field; never reads its content."""
    hwnd = _textEditHandle(obj)
    if hwnd:
        return not _nativeReadable(obj, hwnd, True)
    try:
        if controlTypes.State.PROTECTED in obj.states:
            return True
    except Exception:
        pass
    return getattr(obj, "UIAElement", None) is not None and uiaVerification.cachedBoolProperty(obj, 30019) is True


def canRead(obj, forSelection=False):
    if observationBlocked():
        return False
    hwnd = nativeEditorHandle(obj)
    if hwnd:
        return _nativeReadable(obj, hwnd, forSelection)
    try:
        states = obj.states
    except Exception:
        if getattr(obj, "UIAElement", None) is None:
            return False
        states = set()
    if controlTypes.State.PROTECTED in states:
        return False
    if not forSelection and getattr(controlTypes.State, "READONLY", None) in states:
        # A read-only browser page may stream/change text independently of a
        # paste key. Read-only controls never supply editing-command proof.
        return False
    element = getattr(obj, "UIAElement", None)
    if element is not None:
        try:
            if uiaVerification.boolProperty(element, 30019) is not False:
                return False
        except Exception:
            # A failed password query cannot establish a safe UIA read.
            return False
    # Modern Notepad exposes a DOCUMENT role without an EDITABLE state.
    return controlTypes.State.EDITABLE in states or getattr(obj, "role", None) in (
        controlTypes.Role.EDITABLETEXT, controlTypes.Role.DOCUMENT,
    ) or uiaVerification.isEditable(obj)
