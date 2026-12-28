# SPDX-License-Identifier: GPL-2.0-or-later
"""Delegate using NVDA's resolution order WITHOUT mutating runningPlugins."""

import scriptHandler

from .security import observationBlocked


def nextScript(plugin, gesture):
    if observationBlocked():
        return None
    # Preserve browse-mode and ancestor propagation filters and global
    # user/locale maps. Removing a plugin from NVDA's shared set races
    # event dispatch on another thread.
    maps = scriptHandler.getGlobalMapScripts(gesture)
    for obj, filterFunction in scriptHandler._yieldObjectsForFindScript(gesture):
        if obj is None or obj is plugin:
            continue
        handler = scriptHandler._getObjScript(obj, gesture, maps)
        if filterFunction is not None:
            handler = filterFunction(handler, obj, gesture)
        if handler is not None and getattr(handler, "__self__", None) is not plugin:
            return None if observationBlocked() else handler
    return None
