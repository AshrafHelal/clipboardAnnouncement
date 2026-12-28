# SPDX-License-Identifier: GPL-2.0-or-later
"""Standard NVDA add-on gettext; Arabic fallback also covers regional variants."""
import addonHandler
import languageHandler

addonHandler.initTranslation()

ENGLISH = {
    "تم النسخ": "Copied", "تم القص": "Cut", "تم اللصق": "Pasted",
    "حُذف التحديد، الحافظة فارغة": "Selection deleted, clipboard empty",
    "تم التراجع": "Undo", "تمت الإعادة": "Redo", "تم تحديد الكل": "Select all",
    "تم نسخ عنصر": "Copied Item", "تم قص عنصر": "Cut Item",
    "تم نسخ نص": "Copied Text", "تم قص نص": "Cut Text",
}


def translate(message):
    english = ENGLISH[message]
    translated = _(english)
    if translated != english:
        return translated
    # gettext does not always resolve ar_* to ar when no regional catalog exists.
    language = languageHandler.getLanguage().replace("-", "_").lower()
    return message if language.split("_", 1)[0] == "ar" else english
