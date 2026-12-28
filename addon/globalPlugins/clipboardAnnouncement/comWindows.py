# SPDX-License-Identifier: GPL-2.0-or-later
"""COM/window identity helpers and apartment-safe provider references."""

import ctypes
from ctypes import wintypes
from time import monotonic

import comtypes
from comtypes import COMMETHOD, GUID, HRESULT, IUnknown


class IOleWindow(IUnknown):
    _iid_ = GUID("{00000114-0000-0000-C000-000000000046}")
    _methods_ = [
        COMMETHOD([], HRESULT, "GetWindow", (["out"], ctypes.POINTER(wintypes.HWND), "window")),
        COMMETHOD([], HRESULT, "ContextSensitiveHelp", (["in"], wintypes.BOOL, "enter")),
    ]


_user32 = ctypes.WinDLL("user32", use_last_error=True)
_user32.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
_user32.GetAncestor.restype = wintypes.HWND
_user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
_user32.GetClassNameW.restype = ctypes.c_int
_user32.SendMessageTimeoutW.argtypes = [
    wintypes.HWND, wintypes.UINT, ctypes.c_size_t, ctypes.c_ssize_t,
    wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_size_t),
]
_user32.SendMessageTimeoutW.restype = ctypes.c_ssize_t
_user32.IsChild.argtypes = [wintypes.HWND, wintypes.HWND]
_user32.IsChild.restype = wintypes.BOOL
_user32.IsWindowVisible.argtypes = [wintypes.HWND]
_user32.IsWindowVisible.restype = wintypes.BOOL


def rootWindow(hwnd):
    return int(_user32.GetAncestor(hwnd, 2) or hwnd or 0)


def pointer(obj):
    # Both comtypes dynamic.Dispatch and lazybind.Dispatch wrap _comobj.
    return getattr(obj, "_comobj", obj)


class _IAgileReference(IUnknown):
    _iid_ = GUID("{C03F6A43-65A4-9818-987E-E0B810D2A6F2}")
    _methods_ = [COMMETHOD([], HRESULT, "Resolve",
        (["in"], ctypes.POINTER(GUID), "iid"),
        (["out"], ctypes.POINTER(ctypes.c_void_p), "result"))]


_agileReference = getattr(ctypes.OleDLL("ole32"), "RoGetAgileReference", None)
if _agileReference is not None:
    _agileReference.argtypes = [
        ctypes.c_int, ctypes.POINTER(GUID), ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(_IAgileReference)),
    ]


def workerReference(provider):
    """Resolve the exact interface in the worker's apartment, never borrow its pointer."""
    raw = pointer(provider)
    if not isinstance(raw, IUnknown):
        return lambda: provider  # Plain Python adapter, no COM pointer.
    if _agileReference is None:
        raise NotImplementedError
    interface = type(raw)
    reference = ctypes.POINTER(_IAgileReference)()
    _agileReference(0, ctypes.byref(interface._iid_), raw, ctypes.byref(reference))

    def resolve():
        return ctypes.cast(reference.Resolve(ctypes.byref(interface._iid_)), interface)

    return resolve


def identity(obj):
    try:
        unknown = pointer(obj).QueryInterface(comtypes.IUnknown)
        return ctypes.cast(unknown, ctypes.c_void_p).value
    except Exception:
        return None


def objectWindow(obj):
    try:
        return int(pointer(obj).QueryInterface(IOleWindow).GetWindow() or 0)
    except Exception:
        try:
            return int(obj.HWND or 0)
        except Exception:
            return 0


def belongsToView(view, hwnd):
    return bool(view and hwnd and _user32.IsWindowVisible(view) and (view == hwnd or _user32.IsChild(view, hwnd)))


INPUT_SELECTION_TIMEOUT = 5  # Milliseconds per Win32 endpoint query on the input hook.
NATIVE_SELECT_TIMEOUT = 50  # Worker verification; the input hook stays at 5 ms.
SMTO_ABORTIFHUNG = 0x0002
SMTO_ERRORONEXIT = 0x0020
NATIVE_SELECTION_FLAGS = SMTO_ERRORONEXIT  # Wait up to the bounded timeout instead of aborting a busy app.
DOCUMENT_LIMIT = 65536


def _windowClass(hwnd):
    try:
        name = ctypes.create_unicode_buffer(32)
        if _user32.GetClassNameW(hwnd, name, len(name)):
            return name.value.lower()
    except Exception:
        pass
    return ""


def nativeMessage(hwnd, message, wParam=0, lParam=0, *, timeout=25, flags=SMTO_ABORTIFHUNG | SMTO_ERRORONEXIT):
    result = ctypes.c_size_t()
    if not _user32.SendMessageTimeoutW(
        hwnd, message, wParam, lParam, flags, timeout, ctypes.byref(result),
    ):
        raise RuntimeError("Editor did not respond within the timeout")
    return result.value


def _isEdtbxWindow(hwnd):
    return bool(hwnd) and _windowClass(hwnd) == "edtbx"


def _packedSelection(hwnd):
    try:
        packed = nativeMessage(hwnd, 0x00B0, 0, 0)
    except Exception:
        return None
    start, end = packed & 0xFFFF, (packed >> 16) & 0xFFFF
    return start, end


def selectionEndpoints(hwnd, length=None):
    """Prefer the form the real control supports; EDTBX needs the packed one."""
    if not hwnd:
        return None
    packed = _packedSelection(hwnd)
    if (packed is not None and (length is None or 0 <= packed[0] <= packed[1] <= length)
        and _isEdtbxWindow(hwnd)):
        return packed
    start = wintypes.DWORD(0xFFFFFFFF)
    end = wintypes.DWORD(0xFFFFFFFF)
    try:
        nativeMessage(hwnd, 0x00B0, ctypes.addressof(start), ctypes.addressof(end))
        if (start.value != 0xFFFFFFFF and end.value != 0xFFFFFFFF
            and (length is None or 0 <= start.value <= end.value <= length)):
            return start.value, end.value
    except Exception:
        pass
    return packed


def nativeSelectionProof(hwnd, timeout=INPUT_SELECTION_TIMEOUT, flags=SMTO_ABORTIFHUNG | SMTO_ERRORONEXIT):
    """Compare the endpoints and document end in the control's own units."""
    if not hwnd:
        return None
    deadline = monotonic() + 2 * timeout / 1000
    length = nativeMessage(hwnd, 0x000E, timeout=timeout, flags=flags)  # WM_GETTEXTLENGTH
    if not 0 <= length <= 0x7FFFFFFF:
        return None
    unset = 0xFFFFFFFF
    start, end = wintypes.DWORD(unset), wintypes.DWORD(unset)
    packed = nativeMessage(
        hwnd, 0x00B0, ctypes.addressof(start), ctypes.addressof(end), timeout=timeout, flags=flags,
    )  # EM_GETSEL
    selection = start.value, end.value
    if selection == (unset, unset) and length <= 0xFFFF:
        selection = packed & 0xFFFF, (packed >> 16) & 0xFFFF
    if (0 < length and selection[0] == 0 and 0 < selection[1] <= length + 1
        and selection[1] != length and _windowClass(hwnd).startswith(("richedit", "windowsforms10.richedit"))):
        # WM_GETTEXTLENGTH expands CR to CRLF. EM_LINEINDEX and EM_LINELENGTH
        # use the same offsets as EM_GETSEL even with wrapping. Some RichEdits
        # include a final paragraph mark. Never round a short selection up.
        def lineMessage(message, index=0):
            remaining = int((deadline - monotonic()) * 1000)
            if remaining <= 0:
                raise RuntimeError("Selection time budget exhausted")
            return nativeMessage(hwnd, message, index, timeout=min(remaining, timeout), flags=flags)

        lines = lineMessage(0x00BA)
        if 0 < lines <= length + 1:
            last = lineMessage(0x00BB, lines - 1)
            if lines - 1 <= last <= length and (lines > 1 or last == 0):
                logical = last + lineMessage(0x00C1, last)
                if 0 < logical <= length and length - logical < lines and selection[1] in (logical, logical + 1):
                    length = selection[1]
    if not 0 <= selection[0] <= selection[1] <= length:
        return None
    return length, selection[0], selection[1]
