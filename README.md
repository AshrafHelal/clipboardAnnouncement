# Clipboard Announcement 1.2

Clipboard Announcement is an advanced NVDA add-on designed to provide accurate and responsive speech and braille feedback for clipboard operations and editing commands across a wide range of applications and user interfaces.

## What makes Clipboard Announcement different?

The add-on is built around a simple principle: **announce the result of an operation, not just the keystroke.**

Rather than assuming that an operation has succeeded simply because its keyboard shortcut was pressed, Clipboard Announcement uses multiple verification methods tailored to the application and the control in use. This approach aims to minimize false announcements while preserving legitimate feedback wherever possible.

Special attention has been given to scenarios where successful operations can be difficult to detect, including replacing text with identical content, working with formatted text, spreadsheet cells and ranges, files, and email attachments.

## Features

* Feedback for copy, cut, paste, undo, redo, and select all.
* Distinction between copied text and items where supported.
* Application-specific verification of operation results.
* Support for repeated pastes and identical-content replacements.
* Support for file and folder operations and email attachments.
* Speech and braille feedback.
* Standard keyboard shortcuts with no additional configuration required.
* English and Arabic language support.

## Compatibility and testing

Clipboard Announcement has undergone extensive testing across different applications and environments, including:

* Windows Notepad and standard editing controls.
* Google Chrome, Microsoft Edge, and Mozilla Firefox.
* Web pages, search fields, plain-text and rich-text editors.
* Microsoft Office, including Excel and classic Outlook.
* Windows File Explorer, file operations, and email attachments.

Testing has covered a variety of scenarios, including repeated commands, rejected operations, and large data transfers. NVDA's speech output pipeline was also monitored during testing to evaluate announcement accuracy and timing.

Version 1.2 declares NVDA 2025.1 as its minimum and 2026.3 as its last tested
API version.

## Performance and responsiveness

Clipboard Announcement has been carefully designed to preserve NVDA's responsiveness by minimizing unnecessary processing and performing verification efficiently. Feedback is delivered as promptly as the application's response and the available verification information allow.

## Privacy

The add-on does not read the clipboard contents to detect clipboard changes and does not transmit user data to external servers.

## Installation

With NVDA running, open `ClipboardAnnouncement-1.2.nvda-addon`, confirm
installation and restart NVDA when prompted. Use the usual keyboard shortcuts
in the application. No setup is required.
Open the add-on's Help action in the NVDA Add-on Store for the offline guide
in [English](addon/doc/en/readme.html) or [Arabic](addon/doc/ar/readme.html).

## Commands

| Shortcut | Action |
| --- | --- |
| Ctrl+C | Copy |
| Ctrl+X | Cut |
| Ctrl+V | Paste |
| Ctrl+Z | Undo |
| Ctrl+Y or Ctrl+Shift+Z | Redo, if supported by the application |
| Ctrl+A | Select all |

To try it in a new Notepad document, type a few words, press Ctrl+A, then
Ctrl+C. Move to the end with Ctrl+End and press Ctrl+V. Listen for “Pasted”
and check that the words appear twice. This example replaces your clipboard.

## How feedback works

The application handles each command. The add-on checks signals such as a
clipboard update, a change in selection, an edit in a document or spreadsheet,
or the appearance of files at the destination. Large Excel pastes can take
longer to confirm. The add-on uses the clipboard change counter rather than
reading the clipboard payload. It can inspect text, selections and file or
attachment metadata in the applications involved.

Verification capabilities depend on the information exposed by each application through its accessibility interfaces. As a result, announcement accuracy and timing may vary in certain environments.

Silence alone does not mean a command
failed. Check the destination before repeating a paste.

### Known limitations

* Some web editors move the caret to the end of the selection when refusing a
  paste. This can look like a successful replacement with identical text.
* A plain-text web editor intermittently missed feedback for a sequence of
  paste, undo and redo. Repeat tests of the same sequence succeeded.
* In a simulated Outlook and File Explorer test, unrelated files created with
  matching metadata could be mistaken for pasted attachments. This has not
  been reproduced in a live Outlook session.

When reporting an issue, include the NVDA and application versions, the
keyboard sequence, the actual result in the application and what NVDA
announced. Use sample text or files rather than private content.

## Source and license

See the [release notes](CHANGELOG.md) and [build instructions](BUILD.md).
The code is licensed under the [GNU General Public License, version 2](LICENSE)
or, at your option, any later version (SPDX: `GPL-2.0-or-later`).
