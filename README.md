# PowerSiem

![License](https://img.shields.io/github/license/svetlyobg/PowerSiem)
![GitHub repo size](https://img.shields.io/github/repo-size/svetlyobg/PowerSiem)
![GitHub top language](https://img.shields.io/github/languages/top/svetlyobg/PowerSiem)
![GitHub language count](https://img.shields.io/github/languages/count/svetlyobg/PowerSiem)
![GitHub pull requests](https://img.shields.io/github/issues-pr/svetlyobg/PowerSiem)
![GitHub issues](https://img.shields.io/github/issues/svetlyobg/PowerSiem)
![Twitter Follow](https://img.shields.io/twitter/follow/svkosev?style=social)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-0A66C2)](https://www.linkedin.com/in/svetlozar-kosev-m-sc-it-278058144/)

[Български](#български) · [English](#english)

---

## Български

**PowerSiem** е PowerShell скрипт за следене в реално време (tail) и парсване на събитията от Windows Sysmon Event Log (`Microsoft-Windows-Sysmon`). Основното му приложение е създаване и валидиране на индикатори за компрометиране (IOC) при анализ на зловреден софтуер.

Този проект е форк на [IppSec/PowerSiem](https://github.com/IppSec/PowerSiem) (създаден на живо в [Twitch VOD](https://www.twitch.tv/videos/1438252177) и вдъхновен от курса SilentBreakSecurity DSOPS 1).

### Възможности

- Следи `Microsoft-Windows-Sysmon` всяка секунда чрез `Get-WinEvent -FilterXPath` по нарастващ `EventRecordID`.
- Извлича XML полетата от `EventData` чрез функцията `Parse-Event`.
- Извежда подробна информация за Sysmon Event IDs:
  - **1** — Създаване на процес (`PID`, `Image`, `CommandLine`, `CurrentDirectory`, `User`, `ParentImage`, `ParentCommandLine`, `ParentUser`)
  - **2** — Променено време на създаване на файл (`PID`, `Image`, `TargetFilename`, `CreationUtcTime`, `PreviousCreationUtcTime`)
  - **3** — Мрежова връзка (`Image`, `DestinationIp`, `DestinationPort`, `DestinationHost`)
  - **5** — Прекратен процес (`PID`, `Image`, `CommandLine`, `CurrentDirectory`, `User`, `ParentImage`, `ParentCommandLine`, `ParentUser`)
  - **11, 23, 26** — Създаване / изтриване / регистрирано изтриване на файл (`RecordID`, `TargetFilename`, `User`, `Process`, `PID`)
- Извежда известия за типа на събитието за Sysmon Event IDs **6–10**, **12–22**, **24** и **25**.
- Поддържа английски език по подразбиране и български език с параметъра `-Language bg`.
- Проверява дали доставчикът `Microsoft-Windows-Sysmon` е наличен и четим преди старта на цикъла.

### Структура на хранилището

```text
PowerSiem/
├── .gitignore
├── CLAUDE.md
├── LICENSE
├── PowerSiem.ps1
└── README.md
```

### Изисквания

- Windows с инсталиран и работещ **Sysmon**, записващ в доставчика `Microsoft-Windows-Sysmon`.
- Windows PowerShell 5.1 или PowerShell 7+.
- Администраторски права или членство в групата `Event Log Readers` за четене на Sysmon логовете.

### Употреба

Стартиране с изход на английски (по подразбиране):

```powershell
.\PowerSiem.ps1
```

Стартиране с изход на български:

```powershell
.\PowerSiem.ps1 -Language bg
```

Спирането става с `Ctrl+C`.

#### Примерен изход

```text
Type: File Create
RecordID: 2836
TargetFilename: C:\Windows\SBvrixHw.exe
User: NT AUTHORITY\SYSTEM
Process: System
PID: 4
-----
Type: Process Create
PID: 4680
Image: C:\Windows\SBvrixHw.exe
CommandLine: C:\WINDOWS\SBvrixHw.exe
CurrentDirectory: C:\WINDOWS\system32\
User: NT AUTHORITY\SYSTEM
ParentImage: C:\Windows\System32\services.exe
ParentCommandLine: C:\WINDOWS\system32\services.exe
ParentUser: NT AUTHORITY\SYSTEM
-----
Type: File Delete
RecordID: 2855
TargetFilename: C:\Windows\SBvrixHw.exe
User: NT AUTHORITY\SYSTEM
Process: System
PID: 4
-----
```

### Параметри

| Параметър | Тип | По подразбиране | Допустими стойности | Описание |
| --- | --- | --- | --- | --- |
| `-Language` | `string` | `en` | `en`, `bg` | Задава езика на изведените съобщения, етикети и типове събития в конзолата. |

### Предупреждения

- Събитията от Sysmon съдържат чувствителни данни за системата — потребителски имена, пълни командни редове (понякога с пароли или токени), файлови пътища и мрежови адреси. Почиствайте (sanitise) изхода преди да го споделяте публично.
- Скриптът изисква инсталиран и активен Sysmon. Ако доставчикът `Microsoft-Windows-Sysmon` липсва или нямате права за четене, скриптът извежда предупреждение и приключва.

### Благодарности и лиценз

- Оригинален проект: [IppSec/PowerSiem](https://github.com/IppSec/PowerSiem)
- `Parse-Event` базирано на [Get-WinEventData.ps1](https://github.com/RamblingCookieMonster/PowerShell/blob/master/Get-WinEventData.ps1) от RamblingCookieMonster
- Лиценз: [MIT](LICENSE)

---

## English

**PowerSiem** is a PowerShell script to tail and parse the Windows Sysmon Event Log (`Microsoft-Windows-Sysmon`) in real time. It is primarily used to create and validate Indicators of Compromise (IOCs) during malware analysis.

This repository is a fork of [IppSec/PowerSiem](https://github.com/IppSec/PowerSiem) (originally created on stream in [this Twitch VOD](https://www.twitch.tv/videos/1438252177) and inspired by the SilentBreakSecurity DSOPS 1 course).

### Features

- Polls `Microsoft-Windows-Sysmon` every second using `Get-WinEvent -FilterXPath` with incremental `EventRecordID` tracking.
- Extracts XML `EventData` properties via `Parse-Event`.
- Prints detailed fields for Sysmon Event IDs:
  - **1** — Process Create (`PID`, `Image`, `CommandLine`, `CurrentDirectory`, `User`, `ParentImage`, `ParentCommandLine`, `ParentUser`)
  - **2** — File Creation Time Changed (`PID`, `Image`, `TargetFilename`, `CreationUtcTime`, `PreviousCreationUtcTime`)
  - **3** — Network Connection (`Image`, `DestinationIp`, `DestinationPort`, `DestinationHost`)
  - **5** — Process Ended (`PID`, `Image`, `CommandLine`, `CurrentDirectory`, `User`, `ParentImage`, `ParentCommandLine`, `ParentUser`)
  - **11, 23, 26** — File Create / File Delete / File Delete Logged (`RecordID`, `TargetFilename`, `User`, `Process`, `PID`)
- Prints event type alerts for Sysmon Event IDs **6–10**, **12–22**, **24**, and **25**.
- Outputs in English by default, with optional Bulgarian console output via `-Language bg`.
- Checks that the `Microsoft-Windows-Sysmon` provider exists and is readable before entering the polling loop.

### Repository Structure

```text
PowerSiem/
├── .gitignore
├── CLAUDE.md
├── LICENSE
├── PowerSiem.ps1
└── README.md
```

### Requirements

- Windows with **Sysmon** installed and logging to the `Microsoft-Windows-Sysmon` provider.
- Windows PowerShell 5.1 or PowerShell 7+.
- Administrator privileges or membership in the `Event Log Readers` group to read Sysmon logs.

### Usage

Run with default English output:

```powershell
.\PowerSiem.ps1
```

Run with Bulgarian output:

```powershell
.\PowerSiem.ps1 -Language bg
```

Press `Ctrl+C` to stop monitoring.

#### Example Output

```text
Type: File Create
RecordID: 2836
TargetFilename: C:\Windows\SBvrixHw.exe
User: NT AUTHORITY\SYSTEM
Process: System
PID: 4
-----
Type: Process Create
PID: 4680
Image: C:\Windows\SBvrixHw.exe
CommandLine: C:\WINDOWS\SBvrixHw.exe
CurrentDirectory: C:\WINDOWS\system32\
User: NT AUTHORITY\SYSTEM
ParentImage: C:\Windows\System32\services.exe
ParentCommandLine: C:\WINDOWS\system32\services.exe
ParentUser: NT AUTHORITY\SYSTEM
-----
Type: File Delete
RecordID: 2855
TargetFilename: C:\Windows\SBvrixHw.exe
User: NT AUTHORITY\SYSTEM
Process: System
PID: 4
-----
```

### Parameters

| Parameter | Type | Default | Allowed Values | Description |
| --- | --- | --- | --- | --- |
| `-Language` | `string` | `en` | `en`, `bg` | Sets the language for console messages, field labels, and event type names. |

### Warnings

- Sysmon event logs contain sensitive host information such as usernames, full command lines (which may include passwords or tokens), file paths, and network destinations. Sanitize any captured output before sharing it publicly.
- Sysmon must be installed and running. If the `Microsoft-Windows-Sysmon` provider is missing or unreadable, the script prints a warning and exits.

### Credits & License

- Upstream project: [IppSec/PowerSiem](https://github.com/IppSec/PowerSiem)
- `Parse-Event` adapted from [Get-WinEventData.ps1](https://github.com/RamblingCookieMonster/PowerShell/blob/master/Get-WinEventData.ps1) by RamblingCookieMonster
- License: [MIT](LICENSE)
