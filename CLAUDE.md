# CLAUDE.md

## Project Overview

`PowerSiem` is a PowerShell script for tailing and parsing Windows Sysmon Event Logs (`Microsoft-Windows-Sysmon`) in real time, primarily for creating and validating malware IOCs. This repository is a fork of [IppSec/PowerSiem](https://github.com/IppSec/PowerSiem).

## Repository Layout

- `.gitignore` — ignores generated logs, reports, exported event files, and OS/editor artifacts.
- `CLAUDE.md` — instructions and conventions for AI assistants working in this repository.
- `LICENSE` — MIT license.
- `PowerSiem.ps1` — main Sysmon real-time log tailing and alert formatting script.
- `README.md` — bilingual (Bulgarian and English) documentation.

## Script Conventions (`PowerSiem.ps1`)

- **Encoding:** Must be saved as **UTF-8 with BOM** so Windows PowerShell 5.1 parses Cyrillic strings correctly.
- **Localization:** English is the default (`-Language en`); Bulgarian is optional (`-Language bg`). Keep all code comments in English and keep `$Strings['en']` and `$Strings['bg']` in full parity.
- **Event Parsing:** Uses `Get-WinEvent -ProviderName 'Microsoft-Windows-Sysmon' -FilterXPath` with incremental `EventRecordID` tracking and `Parse-Event` (XML `<EventData>` extraction).
- **Testing:** Verify changes with Windows PowerShell 5.1 (`powershell.exe -NoProfile`) in both `-Language en` and `-Language bg`.

## Documentation & Git Conventions

- Keep `README.md` sections in Bulgarian and English synchronized and strictly aligned with `PowerSiem.ps1`.
- Keep the directory tree in `README.md` sorted alphabetically at every level, and ask for confirmation before modifying it.
- Keep commits on this public fork using the repo-local GitHub no-reply email (`git config --local user.email`); do not modify global git config.
- Never commit real host logs, client names, credentials, or personal data.
