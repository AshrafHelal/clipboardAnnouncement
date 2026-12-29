# SPDX-License-Identifier: GPL-2.0-or-later
"""Folder snapshots, Shell transfers and Excel command ownership."""

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
from sys import _getframe, modules
from time import monotonic
from weakref import ref

import api
import controlTypes

from . import clipboardUIA
from . import excelVerification
from . import uiaVerification
from . import shellVerification
from . import fileOperations
from .comWindows import _windowClass, nativeMessage
from .verificationPolicy import appName
from .scheduling import callSoon
from .security import observationBlocked
from .editContext import (
    CLIPBOARD_UPDATE_ACTIONS, EDIT_ACTIONS, SUCCESS, _clipboardInUse, _formatIDs, _user32, clipboardState,
    inputHelpActive, nativeEditorHandle, winUser,
)


def _fileViewBaseline(obj, app, action):
    """Resolve only file views; keep text fields on the ordinary editor path."""
    fileView = (app == "explorer" or (getattr(obj, "windowClassName", "") or "").lower() in ("syslistview32", "uiitemsview")) and not nativeEditorHandle(obj) and getattr(obj, "role", None) not in (controlTypes.Role.EDITABLETEXT, controlTypes.Role.DOCUMENT) and app != "excel"
    if fileView and getattr(obj, "role", None) not in (controlTypes.Role.LISTITEM, controlTypes.Role.DATAITEM):
        states = getattr(obj, "states", set())
        if controlTypes.State.EDITABLE in states or controlTypes.State.PROTECTED in states or uiaVerification.isEditable(obj):
            fileView = False
    folder = captureFolder(obj, includeSelection=False, includeShell=app == "explorer" and action != "selectAll") if fileView else None
    shell = folder.shell if folder is not None else None
    if shell is None and app == "explorer" and fileView and action != "selectAll":
        shell = shellVerification.views.context(obj)
    return fileView, folder, shell


def fileListState(obj, selectionFallback=False, includeSelection=True):
    """Read selection counts, never enumerate files or load a folder's contents."""
    # A rename field inside a file list still selects text, not files.
    if nativeEditorHandle(obj) or getattr(obj, "role", None) in (
        controlTypes.Role.EDITABLETEXT, controlTypes.Role.DOCUMENT,
        getattr(controlTypes.Role, "COMBOBOX", None),
    ) or appName(obj) == "excel":
        return None
    item = obj
    for _ in range(8):
        if item is None:
            break
        name = (getattr(item, "windowClassName", "") or "").lower()
        if name == "syslistview32":
            hwnd = getattr(item, "windowHandle", 0)
            if hwnd:
                total = nativeMessage(hwnd, 0x1004)  # LVM_GETITEMCOUNT
                selected = nativeMessage(hwnd, 0x1032) if includeSelection else None  # LVM_GETSELECTEDCOUNT
                if not 0 <= total <= 0x7FFFFFFF:
                    return None
                if selected is not None and not 0 <= selected <= total:
                    selected = None
                return item, total, selected
        element = getattr(item, "UIAElement", None)
        uiaClass = ""
        if element is not None:
            try:
                cachedClass = getattr(element, "CachedClassName", None)
                uiaClass = (cachedClass if isinstance(cachedClass, str) and cachedClass else element.CurrentClassName).lower()
            except Exception:
                pass
        isItem = getattr(item, "role", None) in (controlTypes.Role.LISTITEM, controlTypes.Role.DATAITEM)
        # A file item inherits the UIItemsView HOST HWND/class. It is not the
        # container! Using its RuntimeId makes the destination appear to change
        # whenever paste/select-all moves focus to another item.
        if not isItem and (uiaClass == "uiitemsview" or name == "uiitemsview"):
            selected = None
            if includeSelection:
                try:
                    pattern = getattr(item, "UIASelectionPattern2", None)
                    if pattern is not None:
                        selected = pattern.currentItemCount
                except Exception:
                    pass
            # A missing selection pattern must not disable paste/undo checks.
            # Explorer's itemCount includes virtualized/off-screen files.
            props = getattr(item, "_UIACustomProps", None) or getattr(obj, "_UIACustomProps", None)
            if props is not None and element is not None:
                total = element.GetCurrentPropertyValue(props.itemCount.id)
                # Some Explorer builds expose ItemCount on a FILE ITEM only,
                # not on UIItemsView itself. NVDA also uses it on the item.
                if (type(total) is not int or total <= 0) and obj is not item:
                    focusedElement = getattr(obj, "UIAElement", None)
                    if focusedElement is not None:
                        itemTotal = focusedElement.GetCurrentPropertyValue(props.itemCount.id)
                        if type(itemTotal) is int and itemTotal > 0:
                            total = itemTotal
                if type(total) is int and total >= 0:
                    if type(selected) is not int or not 0 <= selected <= total:
                        selected = None
                    if includeSelection and selected is None and selectionFallback and 0 < total <= 256:
                        # SelectionPattern (v1) has no scalar count. Restrict
                        # its array fallback to small views and read LENGTH
                        # only, never each selected element or all file names.
                        try:
                            basic = getattr(item, "UIASelectionPattern", None)
                            count = basic.GetCurrentSelection().length if basic is not None else None
                            if type(count) is int and 0 <= count <= total:
                                selected = count
                        except Exception:
                            pass
                    return item, total, selected
        container = getattr(item, "selectionContainer", None)
        item = container if container is not None and container != item else getattr(item, "parent", None)
    return None


def fileSelectionState(obj):
    result = fileListState(obj, selectionFallback=True)
    if result is not None:
        _, total, selected = result
        if selected is not None:
            return selected == 0, total > 0 and selected == total
    if appName(obj) == "explorer" and not nativeEditorHandle(obj) and getattr(obj, "role", None) not in (controlTypes.Role.EDITABLETEXT, controlTypes.Role.DOCUMENT):
        state = captureFolder(obj, selectionFallback=True)
        if state is not None and state.selected is not None:
            return state.selected == 0, state.total > 0 and state.selected == state.total
    return None


def folderKey(container):
    element = getattr(container, "UIAElement", None)
    hwnd = getattr(container, "windowHandle", 0)
    host = shellVerification.rootWindow(hwnd)
    pid = getattr(container, "processID", 0)
    if (getattr(container, "windowClassName", "") or "").lower() == "syslistview32":
        return "native", (pid, host, hwnd)
    if element is not None:
        runtimeID = tuple(element.GetRuntimeId())
        if not runtimeID:
            raise ValueError("No stable file-view identity")
        return "uia", (pid, host, hwnd, runtimeID)
    return "native", (pid, host, hwnd)


@dataclass
class FolderSnapshot:
    key: tuple
    total: int
    selected: int | None
    shell: object = None


@dataclass
class ShellClosure:
    """One observed Explorer Copy/Cut, followed by closing that exact window."""
    root: int
    owner: int
    sequence: int
    formats: tuple
    contents: int
    generation: int
    mouse: float
    deadline: float = 0.0
    rendered: bool = False

    @classmethod
    def capture(cls, pending, sequence):
        owner = _user32.GetClipboardOwner()
        root = pending.shell.key[0]
        if (not owner or not root or _windowClass(owner) != "clipbrdwndclass"
            or _user32.GetForegroundWindow() != root or clipboardState()[2] != pending.processID):
            return None
        formats = _formatIDs(sequence)
        contents = _user32.RegisterClipboardFormatW("FileContents")
        if (not formats or not contents or contents not in formats or 15 not in formats
            or _user32.RegisterClipboardFormatW("Shell IDList Array") not in formats
            or _user32.RegisterClipboardFormatW("Preferred DropEffect") not in formats):
            return None
        return cls(root, owner, sequence, formats, contents, pending.generation, pending.folderMouseTime)

    def observe(self):
        # Explorer teardown can keep NVDA's message queue busy until BOTH
        # notifications see the ownerless generation. Sample only while the
        # original publisher is still present, on the idle metadata reader.
        if self.rendered or monotonic() > self.deadline or observationBlocked():
            return False
        sequence = _user32.GetClipboardSequenceNumber()
        if _user32.GetClipboardOwner() != self.owner:
            return False
        if sequence == self.sequence:
            return True
        if sequence == self.sequence + 1:
            # OLE can briefly expose the first render. Keep watching, but
            # only the complete +2 transition below can establish rendering.
            return _formatIDs(sequence) == self.formats
        if sequence == self.sequence + 2 and _formatIDs(sequence) == self.formats:
            self.rendered = True
        return False

    def matches(self, source, sequence, generation, mouse):
        # OLE finalizes the delayed formats (+2), then releases its owner
        # (+1). Only FileContents disappears, with the remaining IDs in order.
        # This allows a new baseline, never an announcement on its own.
        return (self.rendered and source and source.sequence == self.sequence and sequence == self.sequence + 3
            and generation == self.generation + 2 and mouse == self.mouse and monotonic() <= self.deadline
            and not _user32.IsWindow(self.root) and not _user32.IsWindow(self.owner)
            and not _user32.GetClipboardOwner()
            and _formatIDs(sequence) == tuple(f for f in self.formats if f != self.contents))


def captureFolder(obj, selectionFallback=False, includeSelection=True, includeShell=False):
    try:
        shell = shellVerification.views.context(obj) if includeShell else None
        if shell is not None and not includeSelection and not selectionFallback and winUser is not None:
            # Copy and file edits need identity, not a count. Avoid walking
            # the UIA ancestors of a changing file list for an unused total.
            if (len(shell.key) == 3 and not nativeEditorHandle(obj)
                and shellVerification.belongsToView(shell.key[1], winUser.getGUIThreadInfo(0).hwndFocus)):
                return FolderSnapshot(("shell", shell.key), 0, None, shell=shell)
        state = fileListState(obj, selectionFallback=selectionFallback, includeSelection=includeSelection)
        if not includeShell and selectionFallback and (state is None or state[2] is None):
            shell = shellVerification.views.context(obj)
        if shell is not None and (state is None or (selectionFallback and state[2] is None)):
            counts = shell.counts()
            if counts is not None:
                total, selected = counts
                key = folderKey(state[0]) if state is not None else ("shell", shell.key)
                return FolderSnapshot(key, total, selected if includeSelection else None, shell=shell)
        if state is not None:
            container, total, selected = state
            key = folderKey(container)
            if key[1]:
                return FolderSnapshot(key, total, selected, shell=shell)
    except Exception:
        pass
    return None


class ApplicationCommands:
    def _trackShellClosure(self, closure, gesture, focus, fileView):
        self._shellClosure = None
        if (fileView and not closure.deadline and closure.generation == self._inputGeneration
            and "kb:control+w" in gesture.identifiers and not inputHelpActive() and not getattr(focus, "sleepMode", False)
            and closure.root == _user32.GetForegroundWindow() and closure.owner == _user32.GetClipboardOwner()
            and closure.sequence == _user32.GetClipboardSequenceNumber()):
            closure.deadline = monotonic() + 3.0
            self._shellClosure = closure
            if self._clipboardFormats is not None:
                self._clipboardFormats.watch(closure.observe)
        elif (fileView and closure.deadline and monotonic() <= closure.deadline
              and closure.generation + 1 == self._inputGeneration
              and not inputHelpActive() and not getattr(focus, "sleepMode", False)
              and any(key in gesture.identifiers for key in (
                  "kb:home", "kb:end", "kb:upArrow", "kb:downArrow", "kb:leftArrow", "kb:rightArrow",
                  "kb:pageUp", "kb:pageDown", "kb:enter", "kb:backspace",
              ))
              and _user32.GetClipboardSequenceNumber() == closure.sequence + 3
              and not _user32.GetClipboardOwner() and not _user32.IsWindow(closure.root)):
            # File-list navigation consumes an input generation, not the
            # publication. Never extend the OLE deadline or skip matches().
            closure.generation += 1
            self._shellClosure = closure
        else:
            closure.deadline = 0.0

    def _bindExcelBaseline(self, pending, excelJob):
        action, sample = pending.action, pending.sample
        before = excelJob.beforeKey()
        if (action in ("paste", "cut") and before is not None and isinstance(sample, excelVerification.ExcelSnapshot)
            and sample.backend == "native" and sample.key[:2] == before[0][:2] and sample.key != before[0]):
            # Programmatic navigation can reach Excel before NVDA. The
            # worker fenced the actual selection twice before dispatch.
            # Discard the old rectangle; only fresh command evidence
            # at the same native cell can confirm the edit.
            if action == "cut":
                pending.excelStaleKey = sample.key
            sample = pending.sample = excelVerification.ExcelSnapshot("native", before[0], (), None, ())
        if before is not None and excelVerification.commandTargetMatches(sample, before[0]):
            pending.excelBefore = before
            pending.excelScope = excelJob.scope._replace(excelCell=before[0])
        return sample

    def _startExcelCommand(self, obj, action):
        try:
            if not excelVerification.isCell(obj):
                return None
            window = winUser.getGUIThreadInfo(0).hwndFocus
            foreground = _user32.GetForegroundWindow()
            pid = wintypes.DWORD()
            if (not window or not foreground or _user32.GetAncestor(window, 2) != foreground
                or _windowClass(window) != "excel7" or not _user32.GetWindowThreadProcessId(window, ctypes.byref(pid))
                or pid.value != obj.processID):
                return None
            historyAction = action if action in ("undo", "redo") else None
            if historyAction is not None:
                if self._excelHistoryBaselineReader is None:
                    self._excelHistoryBaselineReader = clipboardUIA.Reader(clipboardUIA.msaaClient)
                reader = self._excelHistoryBaselineReader
            else:
                if self._excelBaselineReader is None:
                    self._excelBaselineReader = clipboardUIA.Reader(clipboardUIA.msaaClient)
                reader = self._excelBaselineReader
            scope = clipboardUIA.Scope(
                window, foreground, excelCell=(), history=action == "paste", excelHistoryAction=historyAction,
            )
            return reader.submit(scope, timeout=clipboardUIA.EXCEL_BEFORE_KEY)
        except Exception:
            return None  # Keep existing content checks if Excel's model is unavailable.

    def _excelCommandCurrent(self, pending):
        scope = pending.excelScope
        try:
            return (
                scope is not None and pending.excelSent and self._live(pending)
                and pending.generation == self._inputGeneration and pending.officeMouseTime == self._officeMouseTime()
                and not observationBlocked() and not inputHelpActive() and monotonic() <= pending.deadline
                and _user32.GetForegroundWindow() == scope.foreground and winUser.getGUIThreadInfo(0).hwndFocus == scope.window
            )
        except OSError:
            return False

    def _requestExcelCommand(self, pending, pasteGesture=None):
        try:
            if pending.excelRequest is not None or not self._excelCommandCurrent(pending):
                return
            if pending.action == "paste" and not getattr(pending, "pasteIndependent", True):
                return
            if pending.excelScope.excelHistoryAction is not None:
                if self._excelHistoryReader is None:
                    self._excelHistoryReader = clipboardUIA.Reader(clipboardUIA.msaaClient)
                reader = self._excelHistoryReader
            else:
                if self._excelReader is None:
                    self._excelReader = clipboardUIA.Reader(clipboardUIA.msaaClient)
                reader = self._excelReader
            job = reader.submit(pending.excelScope)
            if job is None:
                return
            pending.excelRequest = job
            pluginRef, pendingRef = ref(self), ref(pending)

            def ready(result):
                plugin, current = pluginRef(), pendingRef()
                if plugin is not None and current is not None:
                    callSoon(plugin._excelCommandResult, current, job)
                    # The worksheet pumps wx, but not NVDA's queue, while it
                    # waits for a selection change that Paste may never cause.
                    if pasteGesture is not None and not result.cancelled() and result.result() is not None:
                        try:
                            import wx
                            wx.CallAfter(plugin._excelCommandResult, current, job, pasteGesture)
                        except (ImportError, RuntimeError):
                            pass  # The normal callback is already queued.

            job.result.add_done_callback(ready)
        except Exception:
            pass

    def _excelCommandResult(self, pending, job, pasteGesture=None):
        if pending.excelRequest is not job:
            return
        # A transient mismatch during the worksheet script must leave the
        # completed proof available to the normal focus and queue callbacks.
        if pasteGesture is None:
            pending.excelRequest = None
        if job.result.cancelled():
            return
        try:
            result = job.result.result()
            before = pending.excelBefore
            if result is None or not self._excelCommandCurrent(pending):
                return
            focus = api.getFocusObject()
            if getattr(focus, "sleepMode", False):
                return
            if pending.excelScope.excelHistoryAction is not None:
                if (getattr(focus, "processID", 0) != pending.processID or not excelVerification.isCell(focus)
                    or not excelVerification.editHistoryChanged(pending.action, before, result)):
                    return
                if self._excelCommandCurrent(pending) and api.getFocusObject() is focus:
                    self._finish(SUCCESS[pending.action], verified=True, expected=pending)
                return
            if result[0] != before[0]:
                return
            if pending.action == "paste" and not excelVerification.pasteHistoryChanged(before, result):
                return  # Do not query Excel on NVDA's thread for an unchanged history.
            if pasteGesture is not None:
                import eventHandler
                import scriptHandler
                if (not self._excelReport(pending, pending.obj, pasteGesture)
                    or scriptHandler.isScriptWaiting() or eventHandler.isPendingEvents("gainFocus")):
                    return
            # Only the original wrapper may lag a new Cut-mode transition.
            # Compare its key once, after the worker fenced the actual cell.
            if (pending.action == "cut" and pending.excelStaleKey is not None
                and before[1] != excelVerification.XL_CUT and focus is pending.obj):
                if (getattr(focus, "processID", 0) != pending.processID
                    or getattr(focus, "windowHandle", 0) != pending.excelScope.window
                    or not excelVerification.sameTarget(focus, pending.sample, staleKey=pending.excelStaleKey)):
                    return
            elif not self._sameFocus(pending, focus=focus):
                return
            if not self._excelCommandCurrent(pending) or api.getFocusObject() is not focus:
                return
            if pending.action != "paste":
                if result[1] != excelVerification.XL_CUT:
                    return
                # Excel stages a cut without changing the cells. A transition
                # into Cut mode is proof even before clipboard publication;
                # when it does publish, accept only its own fresh generation.
                sequence, formats, owner = clipboardState()
                if sequence and sequence != pending.sequence and formats > 0 and owner == pending.processID:
                    pending.clipboardUpdated = True
                    pending.lastClipboardSequence = sequence
                elif sequence != pending.sequence or before[1] == excelVerification.XL_CUT:
                    return
            self._finish(SUCCESS[pending.action], verified=True, expected=pending)
        except Exception as error:
            pending.lastError = type(error).__name__

    def _bindShellProof(self, pending, shell, action, generation):
        try:
            if action in CLIPBOARD_UPDATE_ACTIONS:
                pending.sourcePaths = shell.selectedPaths()
            elif action in EDIT_ACTIONS:
                sourceSequence = _user32.GetClipboardSequenceNumber() if action == "paste" else 0
                source = self._files.source
                closure, self._shellClosure = self._shellClosure, None
                if (closure and sourceSequence and closure.matches(source, sourceSequence, generation, self._officeMouseTime())
                    and shell.key[0] == _user32.GetForegroundWindow()):
                    source = self._files.source = fileOperations.Source(source.paths, sourceSequence, source.cut, finalized=True)
                if sourceSequence and source is not None and source.sequence == sourceSequence:
                    pending.sourcePaths = source.paths
                pending.fileProof = self._files.capture(shell, action, sourceSequence)
                if getattr(pending.fileProof, "attachmentSizes", ()):
                    # Optional Shell baseline; a failed count must not discard
                    # the ordinary exact-selection proof.
                    try:
                        counts = shell.counts()
                        if counts:
                            previous = frozenset(shell.selectedPaths()) if counts[1] else frozenset()
                            if len(previous) == counts[1] and previous.isdisjoint(pending.fileProof.paths):
                                pending.fileProof.viewTotal = counts[0]
                                pending.fileProof.viewSelection = previous
                    except Exception:
                        pass
        except Exception as error:
            # Auxiliary source tracking must never disable ordinary
            # clipboard confirmation or explicit completion events.
            pending.lastError = type(error).__name__

    def _excelAfterSend(self, pendingRef, gesture):
        # The worksheet pumps wx after gesture.send(), before querying the
        # next cell. Start the existing request here, never wait for it.
        pending = pendingRef()
        if (pending is not None and self._live(pending) and not pending.excelSent
            and self._excelReport(pending, pending.obj, gesture) and not self._inputInterrupted(pending)):
            pending.excelSent = True
            self._requestExcelCommand(pending, gesture if pending.action == "paste" else None)

    def _excelReport(self, pending, focus, gesture=None):
        if (focus is None or focus is not api.getFocusObject()
            or getattr(focus, "processID", 0) != pending.processID
            or getattr(focus, "windowHandle", 0) != pending.obj.windowHandle):
            return False
        sheet = getattr(modules.get("NVDAObjects.window.excel"), "ExcelWorksheet", None)
        report = getattr(getattr(sheet, "changeSelectionOrActiveCell", None), "__code__", None)
        frame = _getframe(1)
        while frame is not None and frame.f_code is not report:
            frame = frame.f_back
        if frame is None:
            return False
        if gesture is not None:
            return frame.f_locals.get("gesture") is gesture and "start" in frame.f_locals
        return frame.f_locals.get("newSelection") is focus

    def _fileFocus(self, pending):
        focus = api.getFocusObject()
        if pending.action != "paste" or appName(focus) != "explorer":
            return focus
        foreground = _user32.GetForegroundWindow()
        if (foreground and _windowClass(foreground) == "operationstatuswindow"
            and _user32.GetAncestor(getattr(focus, "windowHandle", 0), 2) == foreground):
            pending.transferProcess = focus.processID
            return None
        if getattr(pending, "transferProcess", None) == focus.processID:
            # NVDA can retain the closed dialog's Pause button. Only rebind
            # to the original foreground view, never to a neighbouring tab.
            root, view, _ = pending.fileProof.key
            hwnd = winUser.getGUIThreadInfo(0).hwndFocus
            pid = wintypes.DWORD()
            if (foreground == root and shellVerification.belongsToView(view, hwnd)
                and _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid)) and pid.value == pending.processID):
                return pending.obj
        return focus

    def _fileResult(self, pending, result, proof=None):
        # A worker returns only immutable path metadata. COM and NVDA identity
        # checks occur here on the main thread, immediately before speaking.
        if result is None or not self._live(pending) or observationBlocked() or inputHelpActive() or (pending.deadline and monotonic() > pending.deadline):
            return
        try:
            if getattr(api.getFocusObject(), "sleepMode", False):
                return
            focus = self._fileFocus(pending)
            if focus is None or getattr(focus, "processID", 0) != pending.processID:
                return
            current = shellVerification.views.context(focus)
            if current is None or current.key != pending.fileProof.key or (pending.folder is not None and not self._sameFocus(pending, focus=focus, shellContext=current)):
                return
            selectedSource = getattr(pending.fileProof, "duplicate", None) or getattr(pending.fileProof, "attachments", None)
            crossCopy = getattr(pending.fileProof, "crossCopy", None)
            if crossCopy and any(item.modified != original.modified
                                 for item, original in zip(result, pending.fileProof.expected, strict=True)):
                # Reduced timestamp precision also requires Explorer to select
                # the exact new batch in the original view and clipboard generation.
                if _clipboardInUse():
                    return
                selectedSource = crossCopy
            finalized = getattr(pending.fileProof, "finalized", None)
            if finalized:
                sequence = _user32.GetClipboardSequenceNumber()
                if (self._files.source is not finalized or self._officeMouseTime() != pending.folderMouseTime
                    or _user32.GetForegroundWindow() != current.key[0] or _clipboardInUse()
                    or (sequence != finalized.sequence and not (finalized.cut and _formatIDs(sequence) == ()))
                    or set(current.selectedPaths()) != set(pending.fileProof.paths[:len(finalized.paths)])):
                    return
            if selectedSource:
                selected = frozenset(current.selectedPaths())
                if selected != set(pending.fileProof.paths) and not (
                    pending.fileProof.attachments and pending.fileProof.matchesUnselected(current, selected, result)
                ):
                    return
                if (self._files.source is not selectedSource or selectedSource.sequence != _user32.GetClipboardSequenceNumber()
                    or self._officeMouseTime() != pending.folderMouseTime or _user32.GetForegroundWindow() != current.key[0]):
                    return
            if not self._live(pending) or (hasattr(pending, "transferProcess") and self._fileFocus(pending) is not focus):
                return
            self._files.confirmed(proof or pending.fileProof, result)
            self._finish(SUCCESS[pending.action], verified=True, expected=pending)
        except Exception as error:
            pending.lastError = type(error).__name__
