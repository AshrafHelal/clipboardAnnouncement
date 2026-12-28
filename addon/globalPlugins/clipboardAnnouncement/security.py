# SPDX-License-Identifier: GPL-2.0-or-later
"""Use NVDA's session protection, including transitions after queuing input."""
import globalVars
from winAPI.sessionTracking import isLockScreenModeActive


def observationBlocked():
    # If tracking fails, do not read providers or install command wrappers.
    try:
        return bool(globalVars.appArgs.secure or isLockScreenModeActive())
    except Exception:
        return True
