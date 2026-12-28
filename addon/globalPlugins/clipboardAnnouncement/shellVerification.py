# SPDX-License-Identifier: GPL-2.0-or-later
"""Bounded access to the ACTIVE Explorer view, never enumerate folder contents.

ShellWindows is an automation connection to Windows' existing shell, not a new
Explorer window. Only up to 24 open windows and 128 selected source items can be
examined. File metadata verification is separate from this COM adapter.
"""

import ctypes
from contextlib import contextmanager
from ctypes import wintypes
from dataclasses import dataclass
import ntpath
from threading import Event, local
from time import monotonic

from comtypes import COMMETHOD, GUID, HRESULT, IUnknown
from comtypes.automation import IDispatch, VARIANT, VARIANT_BOOL

from .clipboardUIA import Reader, shellClient
from .comWindows import IOleWindow, belongsToView, pointer, rootWindow, workerReference, _user32
from .security import observationBlocked
from .verificationPolicy import appName


class IServiceProvider(IUnknown):
    _iid_ = GUID("{6D5140C1-7436-11CE-8034-00AA006009FA}")
    _methods_ = [COMMETHOD([], HRESULT, "QueryService",
        (["in"], ctypes.POINTER(GUID), "service"),
        (["in"], ctypes.POINTER(GUID), "interface"),
        (["out"], ctypes.POINTER(ctypes.c_void_p), "result"))]


class IShellBrowser(IOleWindow):
    _iid_ = GUID("{000214E2-0000-0000-C000-000000000046}")
    _methods_ = [
        COMMETHOD([], HRESULT, "InsertMenusSB", (["in"], wintypes.HMENU, "menu"), (["in"], ctypes.c_void_p, "widths")),
        COMMETHOD([], HRESULT, "SetMenuSB", (["in"], wintypes.HMENU, "menu"), (["in"], wintypes.HANDLE, "holemenu"), (["in"], wintypes.HWND, "active")),
        COMMETHOD([], HRESULT, "RemoveMenusSB", (["in"], wintypes.HMENU, "menu")),
        COMMETHOD([], HRESULT, "SetStatusTextSB", (["in"], wintypes.LPCWSTR, "text")),
        COMMETHOD([], HRESULT, "EnableModelessSB", (["in"], wintypes.BOOL, "enable")),
        COMMETHOD([], HRESULT, "TranslateAcceleratorSB", (["in"], ctypes.c_void_p, "message"), (["in"], wintypes.WORD, "identifier")),
        COMMETHOD([], HRESULT, "BrowseObject", (["in"], ctypes.c_void_p, "pidl"), (["in"], wintypes.UINT, "flags")),
        COMMETHOD([], HRESULT, "GetViewStateStream", (["in"], wintypes.DWORD, "mode"), (["out"], ctypes.POINTER(ctypes.c_void_p), "stream")),
        COMMETHOD([], HRESULT, "GetControlWindow", (["in"], wintypes.UINT, "control"), (["out"], ctypes.POINTER(wintypes.HWND), "window")),
        COMMETHOD([], HRESULT, "SendControlMsg", (["in"], wintypes.UINT, "control"), (["in"], wintypes.UINT, "message"), (["in"], ctypes.c_size_t, "wParam"), (["in"], ctypes.c_ssize_t, "lParam"), (["out"], ctypes.POINTER(ctypes.c_ssize_t), "result")),
        COMMETHOD([], HRESULT, "QueryActiveShellView", (["out"], ctypes.POINTER(ctypes.POINTER(IOleWindow)), "view")),
    ]


class IFolderView(IUnknown):
    _iid_ = GUID("{CDE725B0-CCC9-4519-917E-325D72FAB4CE}")
    _methods_ = [
        COMMETHOD([], HRESULT, "GetCurrentViewMode", (["out"], ctypes.POINTER(wintypes.UINT), "mode")),
        COMMETHOD([], HRESULT, "SetCurrentViewMode", (["in"], wintypes.UINT, "mode")),
        COMMETHOD([], HRESULT, "GetFolder", (["in"], ctypes.POINTER(GUID), "interface"), (["out"], ctypes.POINTER(ctypes.c_void_p), "folder")),
        COMMETHOD([], HRESULT, "Item", (["in"], ctypes.c_int, "index"), (["out"], ctypes.POINTER(ctypes.c_void_p), "pidl")),
        COMMETHOD([], HRESULT, "ItemCount", (["in"], wintypes.UINT, "flags"), (["out"], ctypes.POINTER(ctypes.c_int), "count")),
    ]


class IShellWindows(IDispatch):
    _iid_ = GUID("{85CB6900-4D95-11CF-960C-0080C7F4EE85}")
    _methods_ = [
        COMMETHOD([], HRESULT, "Count", (["out"], ctypes.POINTER(ctypes.c_long), "count")),
        COMMETHOD([], HRESULT, "Item", (["in"], VARIANT, "index"), (["out"], ctypes.POINTER(ctypes.POINTER(IDispatch)), "item")),
        COMMETHOD([], HRESULT, "NewEnum", (["out"], ctypes.POINTER(ctypes.POINTER(IUnknown)), "enumerator")),
        COMMETHOD([], HRESULT, "Register", (["in"], ctypes.POINTER(IDispatch), "window"), (["in"], ctypes.c_long, "hwnd"), (["in"], ctypes.c_int, "kind"), (["out"], ctypes.POINTER(ctypes.c_long), "cookie")),
        COMMETHOD([], HRESULT, "RegisterPending", (["in"], ctypes.c_long, "thread"), (["in"], ctypes.POINTER(VARIANT), "location"), (["in"], ctypes.POINTER(VARIANT), "root"), (["in"], ctypes.c_int, "kind"), (["out"], ctypes.POINTER(ctypes.c_long), "cookie")),
        COMMETHOD([], HRESULT, "Revoke", (["in"], ctypes.c_long, "cookie")),
        COMMETHOD([], HRESULT, "OnNavigate", (["in"], ctypes.c_long, "cookie"), (["in"], ctypes.POINTER(VARIANT), "location")),
        COMMETHOD([], HRESULT, "OnActivated", (["in"], ctypes.c_long, "cookie"), (["in"], VARIANT_BOOL, "active")),
        COMMETHOD([], HRESULT, "FindWindowSW", (["in"], ctypes.POINTER(VARIANT), "location"), (["in"], ctypes.POINTER(VARIANT), "root"), (["in"], ctypes.c_int, "kind"), (["out"], ctypes.POINTER(ctypes.c_long), "hwnd"), (["in"], ctypes.c_int, "options"), (["out"], ctypes.POINTER(ctypes.POINTER(IDispatch)), "window")),
    ]


class IShellView(IOleWindow):
    _iid_ = GUID("{000214E3-0000-0000-C000-000000000046}")
    _methods_ = [
        COMMETHOD([], HRESULT, "TranslateAccelerator", (["in"], ctypes.c_void_p, "message")),
        COMMETHOD([], HRESULT, "EnableModeless", (["in"], wintypes.BOOL, "enable")),
        COMMETHOD([], HRESULT, "UIActivate", (["in"], wintypes.UINT, "state")),
        COMMETHOD([], HRESULT, "Refresh"),
        COMMETHOD([], HRESULT, "CreateViewWindow", (["in"], ctypes.c_void_p, "previous"), (["in"], ctypes.c_void_p, "settings"), (["in"], ctypes.c_void_p, "browser"), (["in"], ctypes.c_void_p, "rectangle"), (["out"], ctypes.POINTER(wintypes.HWND), "window")),
        COMMETHOD([], HRESULT, "DestroyViewWindow"),
        COMMETHOD([], HRESULT, "GetCurrentInfo", (["out"], ctypes.c_void_p, "settings")),
        COMMETHOD([], HRESULT, "AddPropertySheetPages", (["in"], wintypes.DWORD, "reserved"), (["in"], ctypes.c_void_p, "callback"), (["in"], ctypes.c_ssize_t, "parameter")),
        COMMETHOD([], HRESULT, "SaveViewState"),
        COMMETHOD([], HRESULT, "SelectItem", (["in"], ctypes.c_void_p, "pidl"), (["in"], wintypes.UINT, "flags")),
        COMMETHOD([], HRESULT, "GetItemObject", (["in"], wintypes.UINT, "flags"), (["in"], ctypes.POINTER(GUID), "interface"), (["out"], ctypes.POINTER(ctypes.c_void_p), "result")),
    ]


class IShellItem(IUnknown):
    _iid_ = GUID("{43826D1E-E718-42EE-BC55-A1E261C37BFE}")
    _methods_ = [
        COMMETHOD([], HRESULT, "BindToHandler", (["in"], ctypes.c_void_p, "context"), (["in"], ctypes.POINTER(GUID), "id"), (["in"], ctypes.POINTER(GUID), "iid"), (["out"], ctypes.POINTER(ctypes.c_void_p), "obj")),
        COMMETHOD([], HRESULT, "GetParent", (["out"], ctypes.POINTER(ctypes.c_void_p), "parent")),
        COMMETHOD([], HRESULT, "GetDisplayName", (["in"], wintypes.DWORD, "type"), (["out"], ctypes.POINTER(ctypes.c_void_p), "name")),
    ]


class IShellItemArray(IUnknown):
    _iid_ = GUID("{B63EA76D-1F85-456F-A19C-48159EFA858B}")
    _methods_ = [
        COMMETHOD([], HRESULT, "BindToHandler", (["in"], ctypes.c_void_p, "context"), (["in"], ctypes.POINTER(GUID), "id"), (["in"], ctypes.POINTER(GUID), "iid"), (["out"], ctypes.POINTER(ctypes.c_void_p), "obj")),
        COMMETHOD([], HRESULT, "GetPropertyStore", (["in"], wintypes.DWORD, "flags"), (["in"], ctypes.POINTER(GUID), "iid"), (["out"], ctypes.POINTER(ctypes.c_void_p), "store")),
        COMMETHOD([], HRESULT, "GetPropertyDescriptionList", (["in"], ctypes.c_void_p, "key"), (["in"], ctypes.POINTER(GUID), "iid"), (["out"], ctypes.POINTER(ctypes.c_void_p), "list")),
        COMMETHOD([], HRESULT, "GetAttributes", (["in"], wintypes.DWORD, "flags"), (["in"], wintypes.DWORD, "mask"), (["out"], ctypes.POINTER(wintypes.DWORD), "attrs")),
        COMMETHOD([], HRESULT, "GetCount", (["out"], ctypes.POINTER(wintypes.DWORD), "count")),
        COMMETHOD([], HRESULT, "GetItemAt", (["in"], wintypes.DWORD, "index"), (["out"], ctypes.POINTER(ctypes.POINTER(IShellItem)), "item")),
    ]


_free = ctypes.WinDLL("ole32").CoTaskMemFree
_free.argtypes = [ctypes.c_void_p]
_free.restype = None
MAX_SELECTED_PATHS = 128
# Enumerating more than 16 selected items needs a larger bound, but the same
# fail-safe: a slow shell provider must never hold NVDA's main thread longer.
SELECTION_BUDGET = 0.020
LARGE_SELECTION_BUDGET = 0.080


def viewDocument(view):
    from comtypes.client.dynamic import Dispatch

    raw = view.QueryInterface(IShellView).GetItemObject(0, ctypes.byref(IDispatch._iid_))  # SVGIO_BACKGROUND
    return Dispatch(ctypes.cast(raw, ctypes.POINTER(IDispatch)))


def _itemPath(item):
    pointer = item.GetDisplayName(0x80058000)  # SIGDN_FILESYSPATH
    if not pointer:
        return None
    try:
        return ctypes.wstring_at(pointer)
    finally:
        _free(pointer)


def _counts(view):
    total = view.ItemCount(2)  # SVGIO_ALLVIEW
    selected = view.ItemCount(1)  # SVGIO_SELECTION
    if type(total) is int and type(selected) is int and 0 <= selected <= total:
        return total, selected
    return None


@dataclass
class ShellContext:
    """Apartment-local view. Only _ViewReference is returned by the plugin reader."""
    key: tuple
    document: object
    view: object
    path: str

    def documentReference(self):
        return workerReference(self.document)

    def counts(self):
        return _counts(self.view)

    def selectedPaths(self, check=lambda: None, large=None):
        # One selection snapshot from this tab. Avoid an automation round trip
        # per property, particularly on large selections. Never open the clipboard.
        started = monotonic()
        check()
        try:
            shellView = self.view.QueryInterface(IShellView)
            raw = shellView.GetItemObject(1, ctypes.byref(IShellItemArray._iid_))  # SVGIO_SELECTION
            items = ctypes.cast(raw, ctypes.POINTER(IShellItemArray))
            count = items.GetCount()
        except Exception:
            # Older views can expose only the automation collection. Both
            # paths share one budget; never combine two partial snapshots.
            if monotonic() - started >= SELECTION_BUDGET:
                return ()
            check()
            items = None
            selected = self.document.SelectedItems()
            check()
            count = selected.Count
        if type(count) is not int or not 0 < count <= MAX_SELECTED_PATHS:
            return ()
        budget = SELECTION_BUDGET if count <= 16 else LARGE_SELECTION_BUDGET
        if count > 16 and large is not None:
            large.set()
        paths = []
        for index in range(count):
            check()
            if monotonic() - started >= budget:
                return ()
            if items is None:
                path = selected.Item(index).Path
            else:
                path = _itemPath(items.GetItemAt(index))
            if not isinstance(path, str) or not ntpath.isabs(path):
                return ()
            paths.append(ntpath.normcase(ntpath.normpath(path)))
        if len(set(paths)) != count or monotonic() - started >= budget:
            return ()
        if items is not None and self.view.ItemCount(1) != count:
            return ()
        return tuple(paths) if monotonic() - started < budget else ()


class ShellViews:
    def __init__(self):
        self._windows = None
        self._browser = None
        self._root = 0
        self._retryAfter = 0.0

    def clear(self):
        self._windows = self._browser = None
        self._root = 0
        self._retryAfter = 0.0

    def _activeView(self, hwnd):
        root = rootWindow(hwnd)
        if not root or monotonic() < self._retryAfter:
            return None
        dispatch = self._browser if root == self._root else None
        if dispatch is None:
            if self._windows is None:
                from comtypes.client import CreateObject
                from comtypes import CLSCTX_LOCAL_SERVER

                self._windows = CreateObject(
                    GUID("{9BA05972-F6A8-11CF-A442-00A0C90A8F39}"),
                    clsctx=CLSCTX_LOCAL_SERVER, dynamic=True,
                )
            for index in range(min(int(self._windows.Count), 24)):
                candidate = self._windows.Item(index)
                if candidate is not None and int(candidate.HWND) == root:
                    dispatch = candidate
                    break
            if dispatch is None:
                # The desktop is not included in ShellWindows.Count.
                # Find only the existing desktop; never create a window.
                location, locationRoot = VARIANT(0), VARIANT()
                _, dispatch = pointer(self._windows).QueryInterface(IShellWindows).FindWindowSW(
                    ctypes.byref(location), ctypes.byref(locationRoot), 8, 1,
                )  # SWC_DESKTOP, SWFO_NEEDDISPATCH
        provider = pointer(dispatch).QueryInterface(IServiceProvider)
        raw = provider.QueryService(
            ctypes.byref(GUID("{4C96BE40-915C-11CF-99D3-00AA004AE837}")),
            ctypes.byref(IShellBrowser._iid_),
        )
        browser = ctypes.cast(raw, ctypes.POINTER(IShellBrowser))
        # QueryService transfers one reference. The cast owns that reference.
        view = browser.QueryActiveShellView()
        viewWindow = int(view.GetWindow() or 0)
        if not belongsToView(viewWindow, hwnd) and not (
            hwnd == root and rootWindow(viewWindow) == root and _user32.IsWindowVisible(viewWindow)
        ):
            return None
        # Focus can precede registration in ShellWindows. Never cache the
        # desktop fallback against an Explorer frame that rejected its view.
        self._browser, self._root = dispatch, root
        return root, viewWindow, view

    def selectionCounts(self, hwnd):
        """Count the active view without retrieving its folder or item paths."""
        active = self._activeView(hwnd)
        if active is not None and belongsToView(active[1], hwnd):
            return _counts(active[2].QueryInterface(IFolderView))
        return None

    def context(self, obj):
        if observationBlocked() or appName(obj) != "explorer":
            return None
        return self._context(getattr(obj, "windowHandle", 0))

    def _context(self, hwnd):
        try:
            active = self._activeView(hwnd)
            if active is None:
                return None
            root, viewWindow, view = active
            # Query the selected native view itself: browser.Document can refer
            # to a different tab on Windows 11, and is absent on the desktop.
            document = viewDocument(view)
            folder = view.QueryInterface(IFolderView)
            try:
                raw = folder.GetFolder(ctypes.byref(IShellItem._iid_))
                path = _itemPath(ctypes.cast(raw, ctypes.POINTER(IShellItem))) if raw else None
            except Exception:
                # Some views expose the folder only through automation.
                path = document.Folder.Self.Path
            if not isinstance(path, str) or not ntpath.isabs(path):
                return None
            path = ntpath.normcase(ntpath.normpath(path))
            return ShellContext((root, viewWindow, path), document, folder, path)
        except Exception:
            self._browser = None
            self._retryAfter = monotonic() + 1.0
            return None


class _ViewReference:
    """The live tab stays on its STA. Only a rename requires a separate proxy."""
    def __init__(self, context):
        self.key, self.path = context.key, context.path
        try:
            self._document = context.documentReference()
        except Exception:
            self._document = None

    def documentReference(self):
        if self._document is None:
            raise NotImplementedError
        return self._document

    def counts(self):
        return views.read(lambda check: views.current(self).counts())

    def selectedPaths(self):
        large = Event()
        return views.read(lambda check: views.current(self).selectedPaths(check, large), large) or ()


class _ViewReader:
    """Keep the browser cache, view queries and enumeration on a single STA."""
    def __init__(self):
        self._local = local()
        self._reader = None
        self._warmed = 0

    @contextmanager
    def _client(self):
        with shellClient() as client:
            self._local.views = ShellViews()
            try:
                yield client
            finally:
                self._local.current = None
                self._local.views.clear()

    def current(self, reference):
        owner, context = self._local.current
        if owner is not reference:
            raise ValueError("Stale Shell view")
        return context

    def clear(self):
        self._warmed = 0
        if self._reader is not None:
            self._reader.close()
            self._reader = None

    def warm(self, root):
        """Connect to a new frame off-thread. Never cache a folder or selection as evidence."""
        if not root or self._warmed == root or observationBlocked():
            return
        if self._reader is None:
            self._reader = Reader(self._client, eager=False)

        def connect(check):
            check()
            self._local.views._activeView(root)

        if self._reader.submit(connect, timeout=SELECTION_BUDGET):
            self._warmed = root

    def read(self, operation, large=None):
        if observationBlocked():
            return None
        if self._reader is None:
            self._reader = Reader(self._client, eager=False)
        job = self._reader.submit(operation, timeout=SELECTION_BUDGET if large is None else LARGE_SELECTION_BUDGET)
        if job is None:
            return None
        result = job.beforeKey(job.started + SELECTION_BUDGET)
        if result is None and not job.result.done():
            if large is not None and large.is_set():
                result = job.beforeKey()
            else:
                job.cancel()
        return result if not observationBlocked() else None

    def context(self, obj):
        if observationBlocked() or appName(obj) != "explorer":
            return None
        hwnd = getattr(obj, "windowHandle", 0)

        def read(check):
            context = self._local.views._context(hwnd)
            check()
            reference = _ViewReference(context) if context is not None else None
            self._local.current = reference, context
            return reference

        return self.read(read)


views = _ViewReader()
