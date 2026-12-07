# Inspired by SilentBreakSecurity DSOPS 1 Course (SilentBreakSecurity has since been acquired by NetSPI)
# Forked from https://github.com/IppSec/PowerSiem

[CmdletBinding()]
param(
    [ValidateSet('en', 'bg')]
    [string]$Language = 'en'
)

$ErrorActionPreference = 'SilentlyContinue'

# Ensure UTF-8 console output so Cyrillic characters display properly
try {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
}
catch {
    # Ignore when running in a host without an attached console handle
}

$Strings = @{
    en = @{
        Messages = @{
            Starting         = "Monitoring '{0}'... Press Ctrl+C to stop."
            ProviderNotFound = "Sysmon event provider '{0}' was not found. Make sure Sysmon is installed and running."
            AccessDenied     = "Unable to read '{0}'. Run PowerShell as Administrator or as a member of the Event Log Readers group."
            ReadError        = "Failed to read '{0}': {1}"
        }
        Fields = @{
            Type                    = 'Type'
            PID                     = 'PID'
            Image                   = 'Image'
            CommandLine             = 'CommandLine'
            CurrentDirectory        = 'CurrentDirectory'
            User                    = 'User'
            ParentImage             = 'ParentImage'
            ParentCommandLine       = 'ParentCommandLine'
            ParentUser              = 'ParentUser'
            TargetFilename          = 'TargetFilename'
            CreationUtcTime         = 'CreationUtcTime'
            PreviousCreationUtcTime = 'PreviousCreationUtcTime'
            DestinationIp           = 'DestinationIp'
            DestinationPort         = 'DestinationPort'
            DestinationHost         = 'DestinationHost'
            RecordID                = 'RecordID'
            Process                 = 'Process'
        }
        Events = @{
            1  = 'Process Create'
            2  = 'File Creation Time Changed'
            3  = 'Network Connection'
            5  = 'Process Ended'
            6  = 'Driver Loaded'
            7  = 'DLL Loaded By Process'
            8  = 'Remote Thread Created'
            9  = 'Raw Disk Access'
            10 = 'Inter-Process Access'
            11 = 'File Create'
            12 = 'Registry Added or Deleted'
            13 = 'Registry Set'
            14 = 'Registry Object Renamed'
            15 = 'File Stream Created (ADS)'
            16 = 'Sysmon Configuration Change'
            17 = 'Pipe Created'
            18 = 'Pipe Connected'
            19 = 'WMI Event Filter Activity'
            20 = 'WMI Event Consumer Activity'
            21 = 'WMI Event Consumer To Filter Activity'
            22 = 'DNS Query'
            23 = 'File Delete'
            24 = 'Clipboard Event Monitor'
            25 = 'Process Tamper'
            26 = 'File Delete Logged'
        }
    }
    bg = @{
        Messages = @{
            Starting         = "Наблюдение на '{0}'... Натиснете Ctrl+C за спиране."
            ProviderNotFound = "Доставчикът на събития на Sysmon '{0}' не е намерен. Уверете се, че Sysmon е инсталиран и стартиран."
            AccessDenied     = "Няма достъп за четене на '{0}'. Стартирайте PowerShell като администратор или като член на групата Event Log Readers."
            ReadError        = "Грешка при четене на '{0}': {1}"
        }
        Fields = @{
            Type                    = 'Тип'
            PID                     = 'PID'
            Image                   = 'Процес (Image)'
            CommandLine             = 'Команден ред'
            CurrentDirectory        = 'Текуща директория'
            User                    = 'Потребител'
            ParentImage             = 'Родителски процес'
            ParentCommandLine       = 'Родителски команден ред'
            ParentUser              = 'Родителски потребител'
            TargetFilename          = 'Целеви файл'
            CreationUtcTime         = 'Време на създаване (UTC)'
            PreviousCreationUtcTime = 'Предишно време на създаване (UTC)'
            DestinationIp           = 'Целеви IP'
            DestinationPort         = 'Целеви порт'
            DestinationHost         = 'Целеви хост'
            RecordID                = 'RecordID'
            Process                 = 'Процес'
        }
        Events = @{
            1  = 'Създаване на процес'
            2  = 'Променено време на създаване на файл'
            3  = 'Мрежова връзка'
            5  = 'Прекратен процес'
            6  = 'Зареден драйвер'
            7  = 'Заредена DLL от процес'
            8  = 'Създадена отдалечена нишка'
            9  = 'Директен достъп до диск'
            10 = 'Достъп между процеси'
            11 = 'Създаване на файл'
            12 = 'Добавен или изтрит запис в регистъра'
            13 = 'Променена стойност в регистъра'
            14 = 'Преименуван обект в регистъра'
            15 = 'Създаден файлов поток (ADS)'
            16 = 'Промяна в конфигурацията на Sysmon'
            17 = 'Създаден именуван канал (Pipe)'
            18 = 'Свързване към именуван канал (Pipe)'
            19 = 'Активност на WMI Event Filter'
            20 = 'Активност на WMI Event Consumer'
            21 = 'Свързване на WMI Event Consumer към Filter'
            22 = 'DNS заявка'
            23 = 'Изтриване на файл'
            24 = 'Промяна в клипборда'
            25 = 'Манипулация на процес'
            26 = 'Регистрирано изтриване на файл'
        }
    }
}

$T = $Strings[$Language]

function Parse-Event {
    # Credit: https://github.com/RamblingCookieMonster/PowerShell/blob/master/Get-WinEventData.ps1
    param(
        [Parameter(ValueFromPipeline = $true)] $Event
    )

    Process {
        foreach ($entry in $Event) {
            $XML = [xml]$entry.ToXml()
            $X = $XML.Event.EventData.Data
            for ($i = 0; $i -lt $X.Count; $i++) {
                $entry = Add-Member -InputObject $entry -MemberType NoteProperty -Name "$($X[$i].name)" -Value $X[$i].'#text' -Force -PassThru
            }
            $entry
        }
    }
}

function Write-Alert {
    param(
        [Parameter(Mandatory = $true)]
        $Alerts
    )

    $typeKey = $T.Fields.Type
    Write-Host "${typeKey}: $($Alerts[$typeKey])"
    $Alerts.Remove($typeKey)
    foreach ($alert in $Alerts.GetEnumerator()) {
        Write-Host "$($alert.Name): $($alert.Value)"
    }
    Write-Host '-----'
}

$LogName = 'Microsoft-Windows-Sysmon'

# Verify that the Sysmon event provider is available before polling
$provider = Get-WinEvent -ListProvider $LogName -ErrorAction SilentlyContinue
if (-not $provider) {
    Write-Warning ($T.Messages.ProviderNotFound -f $LogName)
    return
}

try {
    $latestEvent = Get-WinEvent -ProviderName $LogName -MaxEvents 1 -ErrorAction Stop
    $maxRecordId = $latestEvent.RecordId
}
catch {
    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
        $maxRecordId = 0
    }
    elseif ($_.Exception -is [System.UnauthorizedAccessException] -or $_.FullyQualifiedErrorId -like '*Unauthorized*') {
        Write-Warning ($T.Messages.AccessDenied -f $LogName)
        return
    }
    else {
        Write-Warning ($T.Messages.ReadError -f $LogName, $_.Exception.Message)
        return
    }
}

Write-Host ($T.Messages.Starting -f $LogName)

while ($true) {
    Start-Sleep 1

    $xPath = "*[System[EventRecordID > $maxRecordId]]"
    $logs = Get-WinEvent -ProviderName $LogName -FilterXPath $xPath | Sort-Object RecordId

    foreach ($log in $logs) {
        $evt = $log | Parse-Event
        $id = [int]$evt.Id

        if ($T.Events.ContainsKey($id)) {
            $output = [ordered]@{}
            $output[$T.Fields.Type] = $T.Events[$id]

            switch ($id) {
                1 {
                    $output[$T.Fields.PID]               = $evt.ProcessId
                    $output[$T.Fields.Image]             = $evt.Image
                    $output[$T.Fields.CommandLine]       = $evt.CommandLine
                    $output[$T.Fields.CurrentDirectory]  = $evt.CurrentDirectory
                    $output[$T.Fields.User]              = $evt.User
                    $output[$T.Fields.ParentImage]       = $evt.ParentImage
                    $output[$T.Fields.ParentCommandLine] = $evt.ParentCommandLine
                    $output[$T.Fields.ParentUser]        = $evt.ParentUser
                }
                2 {
                    $output[$T.Fields.PID]                     = $evt.ProcessId
                    $output[$T.Fields.Image]                   = $evt.Image
                    $output[$T.Fields.TargetFilename]          = $evt.TargetFileName
                    $output[$T.Fields.CreationUtcTime]         = $evt.CreationUtcTime
                    $output[$T.Fields.PreviousCreationUtcTime] = $evt.PreviousCreationUtcTime
                }
                3 {
                    $output[$T.Fields.Image]           = $evt.Image
                    $output[$T.Fields.DestinationIp]   = $evt.DestinationIp
                    $output[$T.Fields.DestinationPort] = $evt.DestinationPort
                    $output[$T.Fields.DestinationHost] = $evt.DestinationHostname
                }
                5 {
                    $output[$T.Fields.PID]               = $evt.ProcessId
                    $output[$T.Fields.Image]             = $evt.Image
                    $output[$T.Fields.CommandLine]       = $evt.CommandLine
                    $output[$T.Fields.CurrentDirectory]  = $evt.CurrentDirectory
                    $output[$T.Fields.User]              = $evt.User
                    $output[$T.Fields.ParentImage]       = $evt.ParentImage
                    $output[$T.Fields.ParentCommandLine] = $evt.ParentCommandLine
                    $output[$T.Fields.ParentUser]        = $evt.ParentUser
                }
                11 {
                    $output[$T.Fields.RecordID]       = $evt.RecordId
                    $output[$T.Fields.TargetFilename] = $evt.TargetFileName
                    $output[$T.Fields.User]           = $evt.User
                    $output[$T.Fields.Process]        = $evt.Image
                    $output[$T.Fields.PID]            = $evt.ProcessId
                }
                23 {
                    $output[$T.Fields.RecordID]       = $evt.RecordId
                    $output[$T.Fields.TargetFilename] = $evt.TargetFileName
                    $output[$T.Fields.User]           = $evt.User
                    $output[$T.Fields.Process]        = $evt.Image
                    $output[$T.Fields.PID]            = $evt.ProcessId
                }
                26 {
                    $output[$T.Fields.RecordID]       = $evt.RecordId
                    $output[$T.Fields.TargetFilename] = $evt.TargetFileName
                    $output[$T.Fields.User]           = $evt.User
                    $output[$T.Fields.Process]        = $evt.Image
                    $output[$T.Fields.PID]            = $evt.ProcessId
                }
            }

            Write-Alert $output
        }

        $maxRecordId = $evt.RecordId
    }
}
