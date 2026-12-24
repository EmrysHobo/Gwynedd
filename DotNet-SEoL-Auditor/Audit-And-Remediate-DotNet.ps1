<#
.SYNOPSIS
    Audits installed Windows .NET / .NET Core runtimes and SDKs for End-of-Life (SEoL) status,
    analyzes application dependencies and roll-forward upgrade impact, and provides an interactive
    MSI/native-installer remediation workflow.

.DESCRIPTION
    Audit-And-Remediate-DotNet.ps1 performs a three-phase assessment and remediation workflow:

    Phase 1 - Installed .NET Inventory & SEoL Detection:
      - Queries all discovered dotnet.exe hosts (PATH, Program Files, Program Files (x86), ARM64)
        for installed runtimes (Microsoft.NETCore.App, Microsoft.AspNetCore.App,
        Microsoft.AspNetCore.All, Microsoft.WindowsDesktop.App) and SDKs.
      - Inspects Windows Uninstall Registry hives (64-bit and WOW6432Node) to correlate
        DisplayName, ProductCode ({GUID}), QuietUninstallString, and detect orphaned MSI/bundle
        installations.
      - Fetches live lifecycle metadata from https://endoflife.date/api/dotnet.json with an
        embedded offline fallback table aligned to Microsoft's official support policy
        (.NET 10 LTS and .NET 11 STS Supported; .NET 9, 8, 7, 6, 5, Core 3.1 and older SEoL).

    Phase 2 - Dependent Software Discovery & Upgrade Impact Analysis:
      - Scans common application installation roots (Program Files, Program Files (x86),
        ProgramData, LocalAppData\Programs, C:\inetpub, plus any -AdditionalScanPaths) for
        *.runtimeconfig.json files while silently handling access errors and skipping dotnet hosts.
      - Evaluates self-contained vs. framework-dependent deployments, rollForward policies,
        global DOTNET_ROLL_FORWARD settings, and x86/x64/arm64 architecture mismatches to classify
        every discovered app as Safe to Remove Runtime, Will Work (Roll-Forward Enabled),
        Will Break (Action Required), or Already Supported.

    Phase 3 - Interactive Remediation Menu:
      - Exports full audit reports (CSV, TXT summary, JSON, and HTML).
      - Bootstraps Microsoft's dotnet-core-uninstall tool via its official GitHub Releases MSI
        installer (no winget dependency).
      - Previews (whatif) and performs confirmed SEoL uninstalls via dotnet-core-uninstall, with
        native msiexec /x {GUID} and Burn bundle fallback commands for Windows Desktop Runtimes
        and orphaned/VS-managed packages.
      - Installs supported .NET 10 LTS or .NET 11 STS workloads using official Microsoft Windows
        MSI/bundle installers resolved from Microsoft release metadata with SHA-512 verification.

    If launched without Administrator privileges, the script automatically falls back to a safe,
    read-only Audit Mode (full scanning, reporting, and dry-run previews enabled; install and
    uninstall actions disabled).

.PARAMETER DryRun
    Runs in preview-only mode. Prevents all system modifications (installs/uninstalls) while
    allowing full auditing, reporting, and dotnet-core-uninstall whatif previews. Honored alongside
    PowerShell's built-in -WhatIf switch.

.PARAMETER ExportReport
    Optional folder path to export the full audit report bundle immediately after Phase 2.
    Writes all formats into the specified folder:
      - DotNet-Inventory.csv
      - DotNet-DependentApps.csv
      - DotNet-Audit-Summary.txt
      - DotNet-Audit-Report.json
      - DotNet-Audit-Report.html

.PARAMETER AdditionalScanPaths
    Optional array of extra directories to scan for *.runtimeconfig.json files (for example,
    custom line-of-business app folders such as D:\Apps or C:\Services).

.PARAMETER SkipAppScan
    Skips Phase 2 disk scanning for *.runtimeconfig.json files and audits installed .NET runtimes
    and SDKs only.

.PARAMETER NonInteractive
    Runs Phase 1 and Phase 2 (and exports reports if -ExportReport is specified), then exits
    without entering the interactive remediation menu.

.EXAMPLE
    .\Audit-And-Remediate-DotNet.ps1
    Runs a full interactive audit and launches the remediation menu (read-only Audit Mode if not
    elevated, full remediation if run as Administrator).

.EXAMPLE
    .\Audit-And-Remediate-DotNet.ps1 -DryRun -ExportReport "C:\TG\DotNetAudit"
    Runs in dry-run mode and exports CSV, TXT summary, JSON, and HTML reports into C:\TG\DotNetAudit.

.EXAMPLE
    .\Audit-And-Remediate-DotNet.ps1 -NonInteractive -ExportReport "C:\TG\DotNetAudit" -AdditionalScanPaths "D:\Apps","C:\Services"
    Performs an unattended audit including custom directories and exports all report formats into C:\TG\DotNetAudit.

.NOTES
    Compatibility : Windows PowerShell 5.1+ and PowerShell 7+
    Author        : Antigravity
    Version       : 1.0.0
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $false)]
    [switch]$DryRun,

    [Parameter(Mandatory = $false)]
    [string]$ExportReport,

    [Parameter(Mandatory = $false)]
    [string[]]$AdditionalScanPaths = @(),

    [Parameter(Mandatory = $false)]
    [switch]$SkipAppScan,

    [Parameter(Mandatory = $false)]
    [switch]$NonInteractive
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ==============================================================================
# Region: Global Script State & Utility Helpers
# ==============================================================================

$script:ScriptVersion = '1.0.0'
$script:DefaultReportDir = 'C:\TG\DotNetAudit'

function Test-IsAdministrator {
    <#
    .SYNOPSIS
        Returns $true if the current PowerShell process has Administrator elevation.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}

function Enable-Tls12 {
    <#
    .SYNOPSIS
        Ensures TLS 1.2 is enabled for HTTPS calls on Windows PowerShell 5.1.
    #>
    [CmdletBinding()]
    param()

    try {
        $tls12 = [Net.SecurityProtocolType]::Tls12
        if (([Net.ServicePointManager]::SecurityProtocol -band $tls12) -ne $tls12) {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor $tls12
        }
    }
    catch {
        # Best effort on newer runtimes where OS handles TLS negotiation.
    }
}

function Write-SectionHeader {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Title
    )

    $bar = '=' * 84
    Write-Host ''
    Write-Host $bar -ForegroundColor DarkCyan
    Write-Host ("  {0}" -f $Title) -ForegroundColor Cyan
    Write-Host $bar -ForegroundColor DarkCyan
}

function Confirm-UserAction {
    <#
    .SYNOPSIS
        Prompts the user for explicit Y/N confirmation. Defaults to No.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$PromptMessage
    )

    while ($true) {
        $response = Read-Host -Prompt ("{0} [Y/N]" -f $PromptMessage)
        if ($null -eq $response) { return $false }
        switch ($response.Trim().ToUpperInvariant()) {
            'Y'   { return $true }
            'YES' { return $true }
            'N'   { return $false }
            'NO'  { return $false }
            ''    { return $false }
            default {
                Write-Host 'Please enter Y or N.' -ForegroundColor Yellow
            }
        }
    }
}

function Get-MajorMinorVersion {
    <#
    .SYNOPSIS
        Extracts "Major.Minor" (e.g. "8.0") from a version string (e.g. "8.0.12-preview.1").
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $false)]
        [string]$VersionString
    )

    if ([string]::IsNullOrWhiteSpace($VersionString)) { return '' }
    if ($VersionString -match '(\d+)\.(\d+)') {
        return ("{0}.{1}" -f $Matches[1], $Matches[2])
    }
    return ''
}

function ConvertTo-ComparableVersion {
    <#
    .SYNOPSIS
        Converts a semantic version string into a [Version] object for safe sorting/comparison.
    #>
    [CmdletBinding()]
    [OutputType([Version])]
    param(
        [Parameter(Mandatory = $false)]
        [string]$VersionString
    )

    if ([string]::IsNullOrWhiteSpace($VersionString)) {
        return [Version]'0.0.0'
    }
    $clean = ($VersionString -split '[-+]')[0]
    if ($clean -match '^\d+\.\d+\.\d+(\.\d+)?$') {
        return [Version]$clean
    }
    if ($clean -match '^\d+\.\d+$') {
        return [Version]("$clean.0")
    }
    return [Version]'0.0.0'
}

function Get-PEArchitecture {
    <#
    .SYNOPSIS
        Reads the Windows PE header Machine field of an EXE or DLL to identify x64, x86, or arm64.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath
    )

    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
        return 'Unknown'
    }

    $fs = $null
    try {
        $fs = [System.IO.File]::Open($FilePath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        if ($fs.Length -lt 64) { return 'Unknown' }

        $dosHeader = New-Object byte[] 64
        [void]$fs.Read($dosHeader, 0, 64)
        # Check 'MZ'
        if ($dosHeader[0] -ne 0x4D -or $dosHeader[1] -ne 0x5A) {
            return 'Unknown'
        }

        $peOffset = [BitConverter]::ToInt32($dosHeader, 0x3C)
        if ($peOffset -lt 0 -or ($peOffset + 6) -gt $fs.Length) {
            return 'Unknown'
        }

        [void]$fs.Seek($peOffset, [System.IO.SeekOrigin]::Begin)
        $peSigAndMachine = New-Object byte[] 6
        [void]$fs.Read($peSigAndMachine, 0, 6)
        # Check 'PE\0\0'
        if ($peSigAndMachine[0] -ne 0x50 -or $peSigAndMachine[1] -ne 0x45 -or
            $peSigAndMachine[2] -ne 0x00 -or $peSigAndMachine[3] -ne 0x00) {
            return 'Unknown'
        }

        $machine = [BitConverter]::ToUInt16($peSigAndMachine, 4)
        switch ($machine) {
            0x8664 { return 'x64' }
            0x014C { return 'x86' }
            0xAA64 { return 'arm64' }
            default { return ('0x{0:X4}' -f $machine) }
        }
    }
    catch {
        return 'Unknown'
    }
    finally {
        if ($null -ne $fs) { $fs.Dispose() }
    }
}

function Get-JsonPropertyValue {
    <#
    .SYNOPSIS
        Safely retrieves a property value from a PSCustomObject under StrictMode.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        $Object,

        [Parameter(Mandatory = $true)]
        [string]$PropertyName
    )

    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($PropertyName)) { return $Object[$PropertyName] }
        return $null
    }
    $prop = $Object.PSObject.Properties[$PropertyName]
    if ($null -ne $prop) {
        return $prop.Value
    }
    return $null
}

function Invoke-WebDownloadWithProgress {
    <#
    .SYNOPSIS
        Downloads a file over HTTPS with PS 5.1 and 7+ compatibility.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Uri,

        [Parameter(Mandatory = $true)]
        [string]$OutFile,

        [Parameter(Mandatory = $false)]
        [int]$TimeoutSec = 120
    )

    Enable-Tls12
    $prevProgress = $ProgressPreference
    try {
        # Suppressing PowerShell's slow progress bar speeds up Invoke-WebRequest dramatically in PS 5.1.
        $ProgressPreference = 'SilentlyContinue'
        $params = @{
            Uri         = $Uri
            OutFile     = $OutFile
            TimeoutSec  = $TimeoutSec
            Headers     = @{ 'User-Agent' = "Audit-And-Remediate-DotNet/$($script:ScriptVersion)" }
            ErrorAction = 'Stop'
        }
        if ($PSVersionTable.PSVersion.Major -lt 6) {
            $params['UseBasicParsing'] = $true
        }
        Invoke-WebRequest @params
    }
    finally {
        $ProgressPreference = $prevProgress
    }
}

# ==============================================================================
# Region: Phase 1 - Lifecycle Metadata & Installed .NET Inventory
# ==============================================================================

function Get-DotNetLifecycle {
    <#
    .SYNOPSIS
        Fetches official .NET release lifecycle data from endoflife.date with an offline fallback table.
    .OUTPUTS
        PSCustomObject with Source ('Live API' or 'Offline Fallback'), RetrievedAt, and Cycles hashtable.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [switch]$ForceOffline
    )

    # Hardcoded offline fallback aligned to Microsoft's official .NET support policy:
    # .NET 10 LTS and .NET 11 STS are supported through 2028-11-14; .NET 9, 8, and older are SEoL.
    $fallbackCycles = @{
        '11.0' = @{ Cycle = '11.0'; Channel = 'STS'; EolDate = '2028-11-14'; Latest = '11.0.0' }
        '10.0' = @{ Cycle = '10.0'; Channel = 'LTS'; EolDate = '2028-11-14'; Latest = '10.0.0' }
        '9.0'  = @{ Cycle = '9.0';  Channel = 'STS'; EolDate = '2026-11-10'; Latest = '9.0.11' }
        '8.0'  = @{ Cycle = '8.0';  Channel = 'LTS'; EolDate = '2026-11-10'; Latest = '8.0.22' }
        '7.0'  = @{ Cycle = '7.0';  Channel = 'STS'; EolDate = '2024-05-14'; Latest = '7.0.20' }
        '6.0'  = @{ Cycle = '6.0';  Channel = 'LTS'; EolDate = '2024-11-12'; Latest = '6.0.36' }
        '5.0'  = @{ Cycle = '5.0';  Channel = 'STS'; EolDate = '2022-05-10'; Latest = '5.0.17' }
        '3.1'  = @{ Cycle = '3.1';  Channel = 'LTS'; EolDate = '2022-12-13'; Latest = '3.1.32' }
        '3.0'  = @{ Cycle = '3.0';  Channel = 'STS'; EolDate = '2020-03-03'; Latest = '3.0.3'  }
        '2.2'  = @{ Cycle = '2.2';  Channel = 'STS'; EolDate = '2019-12-23'; Latest = '2.2.8'  }
        '2.1'  = @{ Cycle = '2.1';  Channel = 'LTS'; EolDate = '2021-08-21'; Latest = '2.1.30' }
        '2.0'  = @{ Cycle = '2.0';  Channel = 'STS'; EolDate = '2018-10-01'; Latest = '2.0.9'  }
        '1.1'  = @{ Cycle = '1.1';  Channel = 'LTS'; EolDate = '2019-06-27'; Latest = '1.1.13' }
        '1.0'  = @{ Cycle = '1.0';  Channel = 'LTS'; EolDate = '2019-06-27'; Latest = '1.0.16' }
    }

    $today = (Get-Date).Date
    $cycles = @{}

    foreach ($key in $fallbackCycles.Keys) {
        $entry = $fallbackCycles[$key]
        $eolDt = [DateTime]::ParseExact($entry.EolDate, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
        $isEol = ($eolDt -lt $today)
        $cycles[$key] = [PSCustomObject]@{
            Cycle   = $entry.Cycle
            Channel = $entry.Channel
            EolDate = $entry.EolDate
            IsEol   = $isEol
            Status  = $(if ($isEol) { 'SEoL' } else { 'Supported' })
            Latest  = $entry.Latest
        }
    }

    $source = 'Offline Fallback'

    if (-not $ForceOffline) {
        try {
            Enable-Tls12
            $apiUrl = 'https://endoflife.date/api/dotnet.json'
            $response = Invoke-RestMethod -Uri $apiUrl -Method Get -TimeoutSec 8 -Headers @{ 'User-Agent' = "Audit-And-Remediate-DotNet/$($script:ScriptVersion)" } -ErrorAction Stop

            if ($null -ne $response -and @($response).Count -gt 0) {
                foreach ($item in @($response)) {
                    $cycleRaw = [string](Get-JsonPropertyValue -Object $item -PropertyName 'cycle')
                    if ([string]::IsNullOrWhiteSpace($cycleRaw)) { continue }

                    # Normalize single integer cycles like "10" to "10.0"
                    $cycleKey = if ($cycleRaw -match '^\d+$') { "$cycleRaw.0" } else { $cycleRaw }

                    $eolRaw = Get-JsonPropertyValue -Object $item -PropertyName 'eol'
                    $ltsRaw = Get-JsonPropertyValue -Object $item -PropertyName 'lts'
                    $latestRaw = [string](Get-JsonPropertyValue -Object $item -PropertyName 'latest')

                    $isLts = [bool]$ltsRaw
                    $channel = if ($isLts) { 'LTS' } else { 'STS' }

                    $eolDateStr = 'Unknown'
                    $isEol = $false
                    if ($eolRaw -is [bool]) {
                        $isEol = $eolRaw
                        $eolDateStr = if ($eolRaw) { 'Ended' } else { 'Active' }
                    }
                    elseif (-not [string]::IsNullOrWhiteSpace([string]$eolRaw)) {
                        $parsedDt = [DateTime]::MinValue
                        if ([DateTime]::TryParse([string]$eolRaw, [ref]$parsedDt)) {
                            $eolDateStr = $parsedDt.ToString('yyyy-MM-dd')
                            $isEol = ($parsedDt.Date -lt $today)
                        }
                        else {
                            $eolDateStr = [string]$eolRaw
                        }
                    }

                    $cycles[$cycleKey] = [PSCustomObject]@{
                        Cycle   = $cycleKey
                        Channel = $channel
                        EolDate = $eolDateStr
                        IsEol   = $isEol
                        Status  = $(if ($isEol) { 'SEoL' } else { 'Supported' })
                        Latest  = $latestRaw
                    }
                }
                $source = 'Live API (endoflife.date)'
            }
        }
        catch {
            Write-Verbose ("Live lifecycle API unreachable ({0}); using embedded offline fallback table." -f $_.Exception.Message)
        }
    }

    return [PSCustomObject]@{
        Source      = $source
        RetrievedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Cycles      = $cycles
    }
}

function Resolve-LifecycleInfo {
    <#
    .SYNOPSIS
        Looks up EOL date, channel, and SEoL status for a given version string.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$VersionString,

        [Parameter(Mandatory = $true)]
        [hashtable]$LifecycleCycles
    )

    $mm = Get-MajorMinorVersion -VersionString $VersionString
    if (-not [string]::IsNullOrWhiteSpace($mm) -and $LifecycleCycles.ContainsKey($mm)) {
        return $LifecycleCycles[$mm]
    }

    # Heuristic fallback for unrecognized major versions
    $major = 0
    if ($mm -match '^(\d+)\.') { $major = [int]$Matches[1] }

    if ($major -ge 10) {
        return [PSCustomObject]@{
            Cycle   = $mm
            Channel = $(if ($major % 2 -eq 0) { 'LTS' } else { 'STS' })
            EolDate = 'Future'
            IsEol   = $false
            Status  = 'Supported'
            Latest  = ''
        }
    }
    elseif ($major -gt 0 -and $major -lt 10) {
        return [PSCustomObject]@{
            Cycle   = $mm
            Channel = 'Unknown'
            EolDate = 'Ended'
            IsEol   = $true
            Status  = 'SEoL'
            Latest  = ''
        }
    }

    return [PSCustomObject]@{
        Cycle   = $mm
        Channel = 'Unknown'
        EolDate = 'Unknown'
        IsEol   = $false
        Status  = 'Unknown'
        Latest  = ''
    }
}

function Get-DotNetRegistryEntries {
    <#
    .SYNOPSIS
        Reads Windows Uninstall registry keys for .NET Core / .NET 5+ runtimes, SDKs, and hosting bundles.
    #>
    [CmdletBinding()]
    param()

    $regPaths = @(
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*';             HiveArch = 'x64' },
        @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'; HiveArch = 'x86' }
    )

    $results = New-Object System.Collections.Generic.List[object]

    foreach ($rp in $regPaths) {
        if (-not (Test-Path -Path $rp.Path)) { continue }

        $items = @(Get-ItemProperty -Path $rp.Path -ErrorAction SilentlyContinue)
        foreach ($item in $items) {
            $displayName = [string](Get-JsonPropertyValue -Object $item -PropertyName 'DisplayName')
            if ([string]::IsNullOrWhiteSpace($displayName)) { continue }

            # Exclude classic .NET Framework 1.x-4.x, Targeting Packs, Language Packs, and the Uninstall Tool itself.
            if ($displayName -match '\.NET Framework|Multi-Targeting|Targeting Pack|Uninstall Tool|Language Pack|IntelliSense') {
                continue
            }

            # Match .NET Core / .NET 5+ Runtime, Desktop Runtime, ASP.NET Core, Hosting Bundle, SDK.
            $isDotNetModern = (
                $displayName -match 'Microsoft\s+(\.NET|ASP\.NET\s+Core|Windows\s+Desktop)' -and
                $displayName -match '(Runtime|SDK|Hosting|Shared Framework|Host|Core\s+\d|NET\s+\d)'
            )
            if (-not $isDotNetModern) { continue }

            $displayVersion = [string](Get-JsonPropertyValue -Object $item -PropertyName 'DisplayVersion')
            $uninstallStr   = [string](Get-JsonPropertyValue -Object $item -PropertyName 'UninstallString')
            $quietUninst    = [string](Get-JsonPropertyValue -Object $item -PropertyName 'QuietUninstallString')
            $psChildName    = [string](Get-JsonPropertyValue -Object $item -PropertyName 'PSChildName')
            $bundleKey      = [string](Get-JsonPropertyValue -Object $item -PropertyName 'BundleProviderKey')
            $systemComp     = Get-JsonPropertyValue -Object $item -PropertyName 'SystemComponent'

            # Infer workload & type from DisplayName
            $type = 'Runtime'
            $workload = 'Microsoft.NETCore.App'
            if ($displayName -match '\bSDK\b') {
                $type = 'SDK'
                $workload = 'SDK'
            }
            elseif ($displayName -match 'Hosting') {
                $type = 'HostingBundle'
                $workload = 'Microsoft.AspNetCore.Hosting'
            }
            elseif ($displayName -match 'Windows\s+Desktop') {
                $type = 'Runtime'
                $workload = 'Microsoft.WindowsDesktop.App'
            }
            elseif ($displayName -match 'ASP\.NET') {
                $type = 'Runtime'
                $workload = 'Microsoft.AspNetCore.App'
            }

            # Infer architecture from DisplayName first, then registry hive
            $arch = $rp.HiveArch
            if ($displayName -match '\(arm64\)|\barm64\b') { $arch = 'arm64' }
            elseif ($displayName -match '\(x64\)|\bx64\b') { $arch = 'x64' }
            elseif ($displayName -match '\(x86\)|\bx86\b') { $arch = 'x86' }

            # Extract semantic version from DisplayName if DisplayVersion is MSI build number
            $semVer = $displayVersion
            if ($displayName -match '(\d+\.\d+\.\d+(?:-[A-Za-z0-9\.-]+)?)') {
                $semVer = $Matches[1]
            }

            # Extract MSI ProductCode {GUID} if present
            $productCode = ''
            if ($psChildName -match '^\{[0-9A-Fa-f\-]{36}\}$') {
                $productCode = $psChildName
            }
            elseif ($uninstallStr -match '(\{[0-9A-Fa-f\-]{36}\})') {
                $productCode = $Matches[1]
            }

            # Build actionable native uninstall command
            $nativeUninstallCmd = ''
            if (-not [string]::IsNullOrWhiteSpace($quietUninst)) {
                $nativeUninstallCmd = $quietUninst
            }
            elseif (-not [string]::IsNullOrWhiteSpace($productCode) -and $uninstallStr -match 'msiexec') {
                $nativeUninstallCmd = "msiexec.exe /x $productCode /qn /norestart"
            }
            elseif (-not [string]::IsNullOrWhiteSpace($uninstallStr)) {
                if ($uninstallStr -match '\.exe' -and $uninstallStr -notmatch '/quiet|/qn') {
                    $nativeUninstallCmd = "$uninstallStr /quiet /norestart"
                }
                else {
                    $nativeUninstallCmd = $uninstallStr
                }
            }

            $results.Add([PSCustomObject]@{
                DisplayName          = $displayName
                Version              = $semVer
                MajorMinor           = (Get-MajorMinorVersion -VersionString $semVer)
                Type                 = $type
                Workload             = $workload
                Architecture         = $arch
                ProductCode          = $productCode
                BundleProviderKey    = $bundleKey
                UninstallString      = $uninstallStr
                QuietUninstallString = $quietUninst
                NativeUninstallCmd   = $nativeUninstallCmd
                IsSystemComponent    = ([string]$systemComp -eq '1')
                RegistryKey          = $item.PSPath
            })
        }
    }

    return @($results.ToArray())
}

function Get-InstalledDotNet {
    <#
    .SYNOPSIS
        Enumerates all installed .NET / .NET Core runtimes and SDKs via dotnet CLI and Registry,
        and enriches each entry with SEoL lifecycle status.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$LifecycleCycles
    )

    # 1. Discover all dotnet.exe hosts across PATH and standard directories
    $candidateExes = New-Object System.Collections.Generic.List[string]
    foreach ($cmd in @(Get-Command -Name 'dotnet.exe' -All -ErrorAction SilentlyContinue)) {
        if (-not [string]::IsNullOrWhiteSpace($cmd.Source)) {
            $candidateExes.Add($cmd.Source)
        }
    }

    $standardPaths = @(
        (Join-Path -Path $env:ProgramFiles -ChildPath 'dotnet\dotnet.exe'),
        'C:\Program Files\dotnet\dotnet.exe',
        'C:\Program Files (x86)\dotnet\dotnet.exe',
        'C:\Program Files\dotnet\x64\dotnet.exe'
    )
    if (-not [string]::IsNullOrWhiteSpace(${env:ProgramFiles(x86)})) {
        $standardPaths += (Join-Path -Path ${env:ProgramFiles(x86)} -ChildPath 'dotnet\dotnet.exe')
    }

    foreach ($p in $standardPaths) {
        if (-not [string]::IsNullOrWhiteSpace($p) -and (Test-Path -LiteralPath $p -PathType Leaf)) {
            $candidateExes.Add($p)
        }
    }

    # Deduplicate dotnet.exe paths case-insensitively
    $uniqueExes = New-Object System.Collections.Generic.List[string]
    $seenExePaths = @{}
    foreach ($exe in $candidateExes) {
        try {
            $resolved = (Resolve-Path -LiteralPath $exe -ErrorAction Stop).ProviderPath
            $normKey = $resolved.ToLowerInvariant()
            if (-not $seenExePaths.ContainsKey($normKey)) {
                $seenExePaths[$normKey] = $true
                $uniqueExes.Add($resolved)
            }
        }
        catch {
            continue
        }
    }

    # 2. Query Windows Registry for correlation & orphaned MSI/bundle detection
    $registryEntries = @(Get-DotNetRegistryEntries)

    $inventory = New-Object System.Collections.Generic.List[object]
    $seenKeys = @{}

    # 3. Query each dotnet.exe host for --list-runtimes and --list-sdks
    foreach ($dotnetExe in $uniqueExes) {
        $arch = Get-PEArchitecture -FilePath $dotnetExe
        if ($arch -eq 'Unknown') {
            $arch = if ($dotnetExe -like '*Program Files (x86)*') { 'x86' } else { 'x64' }
        }

        # --list-runtimes
        try {
            $runtimeLines = @(& $dotnetExe --list-runtimes 2>$null)
            foreach ($line in $runtimeLines) {
                $trimmed = ([string]$line).Trim()
                if ($trimmed -match '^(\S+)\s+(\S+)\s+\[(.+)\]$') {
                    $workload = $Matches[1]
                    $ver      = $Matches[2]
                    $path     = $Matches[3]
                    $dedupKey = ("Runtime|{0}|{1}|{2}" -f $workload, $ver, $arch).ToLowerInvariant()
                    if ($seenKeys.ContainsKey($dedupKey)) { continue }
                    $seenKeys[$dedupKey] = $true

                    $lc = Resolve-LifecycleInfo -VersionString $ver -LifecycleCycles $LifecycleCycles
                    $regMatch = @($registryEntries | Where-Object {
                        $_.Type -eq 'Runtime' -and
                        $_.Workload -eq $workload -and
                        $_.Version -eq $ver -and
                        $_.Architecture -eq $arch -and
                        (-not $_.IsSystemComponent)
                    } | Select-Object -First 1)

                    if ($regMatch.Count -eq 0) {
                        $regMatch = @($registryEntries | Where-Object {
                            $_.Workload -eq $workload -and
                            $_.Version -eq $ver -and
                            $_.Architecture -eq $arch
                        } | Select-Object -First 1)
                    }

                    $regObj = if ($regMatch.Count -gt 0) { $regMatch[0] } else { $null }

                    $inventory.Add([PSCustomObject]@{
                        Type               = 'Runtime'
                        Workload           = $workload
                        Version            = $ver
                        MajorMinor         = (Get-MajorMinorVersion -VersionString $ver)
                        Architecture       = $arch
                        Channel            = $lc.Channel
                        EolDate            = $lc.EolDate
                        IsEol              = $lc.IsEol
                        Status             = $lc.Status
                        InstallPath        = $path
                        Source             = 'dotnet CLI'
                        DisplayName        = $(if ($null -ne $regObj) { $regObj.DisplayName } else { "$workload $ver ($arch)" })
                        ProductCode        = $(if ($null -ne $regObj) { $regObj.ProductCode } else { '' })
                        NativeUninstallCmd = $(if ($null -ne $regObj) { $regObj.NativeUninstallCmd } else { '' })
                    })
                }
            }
        }
        catch {
            Write-Verbose ("Failed querying runtimes from {0}: {1}" -f $dotnetExe, $_.Exception.Message)
        }

        # --list-sdks
        try {
            $sdkLines = @(& $dotnetExe --list-sdks 2>$null)
            foreach ($line in $sdkLines) {
                $trimmed = ([string]$line).Trim()
                if ($trimmed -match '^(\S+)\s+\[(.+)\]$') {
                    $ver  = $Matches[1]
                    $path = $Matches[2]
                    $dedupKey = ("SDK|SDK|{0}|{1}" -f $ver, $arch).ToLowerInvariant()
                    if ($seenKeys.ContainsKey($dedupKey)) { continue }
                    $seenKeys[$dedupKey] = $true

                    $lc = Resolve-LifecycleInfo -VersionString $ver -LifecycleCycles $LifecycleCycles
                    $regMatch = @($registryEntries | Where-Object {
                        $_.Type -eq 'SDK' -and
                        $_.Version -eq $ver -and
                        $_.Architecture -eq $arch -and
                        (-not $_.IsSystemComponent)
                    } | Select-Object -First 1)

                    if ($regMatch.Count -eq 0) {
                        $regMatch = @($registryEntries | Where-Object {
                            $_.Type -eq 'SDK' -and
                            $_.Version -eq $ver -and
                            $_.Architecture -eq $arch
                        } | Select-Object -First 1)
                    }

                    $regObj = if ($regMatch.Count -gt 0) { $regMatch[0] } else { $null }

                    $inventory.Add([PSCustomObject]@{
                        Type               = 'SDK'
                        Workload           = 'SDK'
                        Version            = $ver
                        MajorMinor         = (Get-MajorMinorVersion -VersionString $ver)
                        Architecture       = $arch
                        Channel            = $lc.Channel
                        EolDate            = $lc.EolDate
                        IsEol              = $lc.IsEol
                        Status             = $lc.Status
                        InstallPath        = $path
                        Source             = 'dotnet CLI'
                        DisplayName        = $(if ($null -ne $regObj) { $regObj.DisplayName } else { ".NET SDK $ver ($arch)" })
                        ProductCode        = $(if ($null -ne $regObj) { $regObj.ProductCode } else { '' })
                        NativeUninstallCmd = $(if ($null -ne $regObj) { $regObj.NativeUninstallCmd } else { '' })
                    })
                }
            }
        }
        catch {
            Write-Verbose ("Failed querying SDKs from {0}: {1}" -f $dotnetExe, $_.Exception.Message)
        }
    }

    # 4. Append orphaned Registry-only entries (e.g., Hosting Bundles or broken MSI/bundle entries)
    foreach ($reg in $registryEntries) {
        if ($reg.IsSystemComponent) { continue }
        if ([string]::IsNullOrWhiteSpace($reg.Version)) { continue }

        $dedupKey = ("{0}|{1}|{2}|{3}" -f $reg.Type, $reg.Workload, $reg.Version, $reg.Architecture).ToLowerInvariant()
        if ($seenKeys.ContainsKey($dedupKey)) { continue }

        # Skip helper sub-MSIs like "Shared Framework", "Host FX Resolver", "AppHost Pack", "Targeting Pack"
        if ($reg.DisplayName -match 'Host FX|Shared Host|AppHost|Pack|Templates|Tooling|Workload|Manifest|Analyzer') {
            continue
        }

        $seenKeys[$dedupKey] = $true
        $lc = Resolve-LifecycleInfo -VersionString $reg.Version -LifecycleCycles $LifecycleCycles

        $inventory.Add([PSCustomObject]@{
            Type               = $reg.Type
            Workload           = $reg.Workload
            Version            = $reg.Version
            MajorMinor         = $reg.MajorMinor
            Architecture       = $reg.Architecture
            Channel            = $lc.Channel
            EolDate            = $lc.EolDate
            IsEol              = $lc.IsEol
            Status             = $lc.Status
            InstallPath        = '(Registry Entry)'
            Source             = 'Registry (MSI/Bundle)'
            DisplayName        = $reg.DisplayName
            ProductCode        = $reg.ProductCode
            NativeUninstallCmd = $reg.NativeUninstallCmd
        })
    }

    $sorted = @($inventory.ToArray() | Sort-Object -Property @(
        @{ Expression = { $_.Type } },
        @{ Expression = { $_.Workload } },
        @{ Expression = { ConvertTo-ComparableVersion -VersionString $_.Version }; Descending = $true },
        @{ Expression = { $_.Architecture } }
    ))

    return [PSCustomObject]@{
        Items           = $sorted
        RegistryEntries = $registryEntries
        DotNetHosts     = @($uniqueExes.ToArray())
    }
}

function Show-DotNetInventoryTable {
    <#
    .SYNOPSIS
        Displays a color-coded summary table of installed .NET runtimes and SDKs.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$InventoryItems,

        [Parameter(Mandatory = $true)]
        [string]$LifecycleSource
    )

    Write-SectionHeader -Title 'PHASE 1: Installed .NET Runtimes, SDKs & SEoL Detection'
    Write-Host ("  Lifecycle Source : {0}" -f $LifecycleSource) -ForegroundColor Gray

    if ($InventoryItems.Count -eq 0) {
        Write-Host '  No .NET / .NET Core runtimes or SDKs were detected on this machine.' -ForegroundColor Yellow
        return
    }

    $fmt = '  {0,-13} {1,-29} {2,-14} {3,-7} {4,-12} {5,-11} {6}'
    Write-Host ''
    Write-Host ($fmt -f 'Type', 'Workload', 'Version', 'Arch', 'EOL Date', 'Status', 'Source') -ForegroundColor White
    Write-Host ('  ' + ('-' * 102)) -ForegroundColor DarkGray

    foreach ($item in $InventoryItems) {
        $color = switch ($item.Status) {
            'Supported' { 'Green' }
            'SEoL'      { 'Red' }
            default     { 'Yellow' }
        }
        $line = $fmt -f $item.Type, $item.Workload, $item.Version, $item.Architecture, $item.EolDate, $item.Status, $item.Source
        Write-Host $line -ForegroundColor $color
    }

    $seolCount = @($InventoryItems | Where-Object { $_.Status -eq 'SEoL' }).Count
    $suppCount = @($InventoryItems | Where-Object { $_.Status -eq 'Supported' }).Count
    $unkCount  = @($InventoryItems | Where-Object { $_.Status -notin @('SEoL', 'Supported') }).Count

    Write-Host ''
    Write-Host ("  Summary: {0} total | " -f $InventoryItems.Count) -NoNewline -ForegroundColor White
    Write-Host ("{0} Supported" -f $suppCount) -NoNewline -ForegroundColor Green
    Write-Host ' | ' -NoNewline -ForegroundColor DarkGray
    Write-Host ("{0} SEoL (Out of Support)" -f $seolCount) -NoNewline -ForegroundColor $(if ($seolCount -gt 0) { 'Red' } else { 'Green' })
    if ($unkCount -gt 0) {
        Write-Host (" | {0} Unknown" -f $unkCount) -NoNewline -ForegroundColor Yellow
    }
    Write-Host ''
}

# ==============================================================================
# Region: Phase 2 - Dependent Software Discovery & Upgrade Impact Analysis
# ==============================================================================

function Get-InstalledAppRegistryMap {
    <#
    .SYNOPSIS
        Builds a directory-to-DisplayName lookup table from Windows Uninstall registry keys,
        preferring user-visible applications over hidden SystemComponent sub-MSIs.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    $visibleMap = @{}
    $fallbackMap = @{}
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )

    foreach ($p in $paths) {
        if (-not (Test-Path -Path $p)) { continue }
        $items = @(Get-ItemProperty -Path $p -ErrorAction SilentlyContinue)
        foreach ($item in $items) {
            $name = [string](Get-JsonPropertyValue -Object $item -PropertyName 'DisplayName')
            if ([string]::IsNullOrWhiteSpace($name)) { continue }

            $sysComp = [string](Get-JsonPropertyValue -Object $item -PropertyName 'SystemComponent')
            $targetMap = if ($sysComp -eq '1') { $fallbackMap } else { $visibleMap }

            $installLoc = [string](Get-JsonPropertyValue -Object $item -PropertyName 'InstallLocation')
            if (-not [string]::IsNullOrWhiteSpace($installLoc)) {
                $cleanLoc = $installLoc.Trim().Trim('"').TrimEnd('\').ToLowerInvariant()
                if ($cleanLoc.Length -gt 3 -and -not $targetMap.ContainsKey($cleanLoc)) {
                    $targetMap[$cleanLoc] = $name
                }
            }

            $displayIcon = [string](Get-JsonPropertyValue -Object $item -PropertyName 'DisplayIcon')
            if (-not [string]::IsNullOrWhiteSpace($displayIcon)) {
                $iconPath = ($displayIcon -split ',')[0].Trim().Trim('"')
                if ($iconPath -match '^[A-Za-z]:\\') {
                    try {
                        $iconDir = [System.IO.Path]::GetDirectoryName($iconPath)
                        if (-not [string]::IsNullOrWhiteSpace($iconDir)) {
                            $cleanDir = $iconDir.TrimEnd('\').ToLowerInvariant()
                            if ($cleanDir.Length -gt 3 -and -not $targetMap.ContainsKey($cleanDir)) {
                                $targetMap[$cleanDir] = $name
                            }
                        }
                    }
                    catch { }
                }
            }
        }
    }

    foreach ($key in $fallbackMap.Keys) {
        if (-not $visibleMap.ContainsKey($key)) {
            $visibleMap[$key] = $fallbackMap[$key]
        }
    }

    return $visibleMap
}

function Resolve-AppDisplayName {
    <#
    .SYNOPSIS
        Matches an application folder to a Registry DisplayName by walking up parent directories.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$AppDirectory,

        [Parameter(Mandatory = $true)]
        [string]$AppBaseName,

        [Parameter(Mandatory = $true)]
        [hashtable]$RegistryAppMap
    )

    $current = $AppDirectory.TrimEnd('\')
    for ($depth = 0; $depth -lt 4; $depth++) {
        if ([string]::IsNullOrWhiteSpace($current) -or $current.Length -le 3) { break }
        $key = $current.ToLowerInvariant()
        if ($RegistryAppMap.ContainsKey($key)) {
            return $RegistryAppMap[$key]
        }
        $parent = [System.IO.Path]::GetDirectoryName($current)
        if ($parent -eq $current) { break }
        $current = $parent
    }

    $folderName = Split-Path -Path $AppDirectory -Leaf
    if ([string]::IsNullOrWhiteSpace($folderName) -or $folderName -ieq $AppBaseName) {
        return $AppBaseName
    }
    return ("{0} ({1})" -f $AppBaseName, $folderName)
}

function Get-RuntimeConfigFilesSafe {
    <#
    .SYNOPSIS
        Recursively enumerates *.runtimeconfig.json files while silently skipping access-denied
        directories, reparse points, and excluded host directories (such as Program Files\dotnet).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$RootPaths
    )

    $excludedExact = @(
        'c:\program files\dotnet',
        'c:\program files (x86)\dotnet',
        'c:\program files\dotnet-core-uninstall',
        'c:\program files (x86)\dotnet-core-uninstall',
        'c:\program files\windowsapps',
        'c:\programdata\package cache',
        'c:\programdata\microsoft\visualstudio\packages'
    )

    $excludedLeafNames = @(
        '$recycle.bin',
        'system volume information',
        'winsxs',
        'node_modules',
        '.git',
        'windowsapps'
    )

    $foundFiles = New-Object System.Collections.Generic.List[string]
    $visitedDirs = @{}
    $stack = New-Object System.Collections.Generic.Stack[string]

    foreach ($root in $RootPaths) {
        if ([string]::IsNullOrWhiteSpace($root)) { continue }
        if (Test-Path -LiteralPath $root -PathType Container) {
            $stack.Push($root.TrimEnd('\'))
        }
    }

    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        $dirLower = $dir.ToLowerInvariant()

        if ($visitedDirs.ContainsKey($dirLower)) { continue }
        $visitedDirs[$dirLower] = $true

        $skipDir = $false
        foreach ($ex in $excludedExact) {
            if ($dirLower -eq $ex -or $dirLower.StartsWith($ex + '\')) {
                $skipDir = $true
                break
            }
        }
        if ($skipDir) { continue }

        # Enumerate matching files in current directory
        try {
            foreach ($file in [System.IO.Directory]::EnumerateFiles($dir, '*.runtimeconfig.json')) {
                $foundFiles.Add($file)
            }
        }
        catch {
            # Ignore UnauthorizedAccessException / PathTooLongException / IOException
        }

        # Queue subdirectories (skipping reparse points to prevent symlink cycles)
        try {
            foreach ($subDir in [System.IO.Directory]::EnumerateDirectories($dir)) {
                try {
                    $leaf = ([System.IO.Path]::GetFileName($subDir)).ToLowerInvariant()
                    if ($excludedLeafNames -contains $leaf) { continue }

                    $attrs = [System.IO.File]::GetAttributes($subDir)
                    if (($attrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }

                    $stack.Push($subDir)
                }
                catch {
                    continue
                }
            }
        }
        catch {
            # Ignore inaccessible directories
        }
    }

    return @($foundFiles.ToArray())
}

function ConvertFrom-LenientJson {
    <#
    .SYNOPSIS
        Parses a runtimeconfig.json file while stripping UTF-8 BOMs and single-line // comments.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath
    )

    $raw = [System.IO.File]::ReadAllText($FilePath)
    if ([string]::IsNullOrWhiteSpace($raw)) { return $null }

    # Strip UTF-8 BOM if present
    if ($raw[0] -eq [char]0xFEFF) {
        $raw = $raw.Substring(1)
    }

    try {
        return ($raw | ConvertFrom-Json -ErrorAction Stop)
    }
    catch {
        # Fallback: strip full-line // comments and /* */ block comments and retry
        $cleaned = [regex]::Replace($raw, '(?m)^\s*//.*$', '')
        $cleaned = [regex]::Replace($cleaned, '/\*[\s\S]*?\*/', '')
        $cleaned = [regex]::Replace($cleaned, ',\s*([}\]])', '$1')
        return ($cleaned | ConvertFrom-Json -ErrorAction Stop)
    }
}

function Find-DotNetDependentApps {
    <#
    .SYNOPSIS
        Scans installed software directories for *.runtimeconfig.json files and extracts
        required frameworks, target versions, rollForward policies, architecture, and self-contained status.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string[]]$ScanPaths = @(),

        [Parameter(Mandatory = $false)]
        [string[]]$AdditionalPaths = @()
    )

    if ($ScanPaths.Count -eq 0) {
        $defaultRoots = New-Object System.Collections.Generic.List[string]
        foreach ($candidate in @(
            'C:\Program Files',
            'C:\Program Files (x86)',
            $env:ProgramData,
            $(if (-not [string]::IsNullOrWhiteSpace($env:LocalAppData)) { Join-Path -Path $env:LocalAppData -ChildPath 'Programs' } else { '' }),
            'C:\inetpub'
        )) {
            if (-not [string]::IsNullOrWhiteSpace($candidate) -and (Test-Path -LiteralPath $candidate -PathType Container)) {
                $defaultRoots.Add($candidate)
            }
        }
        $ScanPaths = @($defaultRoots.ToArray())
    }

    $allRoots = New-Object System.Collections.Generic.List[string]
    foreach ($p in ($ScanPaths + $AdditionalPaths)) {
        if (-not [string]::IsNullOrWhiteSpace($p) -and -not ($allRoots -contains $p)) {
            $allRoots.Add($p)
        }
    }

    $regAppMap = Get-InstalledAppRegistryMap
    $configFiles = @(Get-RuntimeConfigFilesSafe -RootPaths @($allRoots.ToArray()))
    $dependencies = New-Object System.Collections.Generic.List[object]

    foreach ($cfgPath in $configFiles) {
        $appDir = Split-Path -Path $cfgPath -Parent
        $fileName = Split-Path -Path $cfgPath -Leaf
        $appBaseName = $fileName -replace '\.runtimeconfig\.json$', ''
        $friendlyName = Resolve-AppDisplayName -AppDirectory $appDir -AppBaseName $appBaseName -RegistryAppMap $regAppMap

        # Detect architecture from companion .exe PE header, fallback to folder path
        $exePath = Join-Path -Path $appDir -ChildPath ("{0}.exe" -f $appBaseName)
        $appArch = 'Unknown'
        if (Test-Path -LiteralPath $exePath -PathType Leaf) {
            $appArch = Get-PEArchitecture -FilePath $exePath
        }
        if ($appArch -eq 'Unknown') {
            if ($appDir -like '*Program Files (x86)*') {
                $appArch = 'x86'
            }
            elseif ([Environment]::Is64BitOperatingSystem) {
                $appArch = 'x64'
            }
            else {
                $appArch = 'x86'
            }
        }

        # Check for self-contained deployment markers (coreclr.dll / hostfxr.dll alongside app)
        $hasLocalCoreClr = (Test-Path -LiteralPath (Join-Path -Path $appDir -ChildPath 'coreclr.dll') -PathType Leaf)
        $hasLocalHostFxr = (Test-Path -LiteralPath (Join-Path -Path $appDir -ChildPath 'hostfxr.dll') -PathType Leaf)
        $isSelfContained = ($hasLocalCoreClr -or $hasLocalHostFxr)

        $json = $null
        try {
            $json = ConvertFrom-LenientJson -FilePath $cfgPath
        }
        catch {
            Write-Verbose ("Could not parse {0}: {1}" -f $cfgPath, $_.Exception.Message)
            continue
        }

        if ($null -eq $json) { continue }
        $runtimeOptions = Get-JsonPropertyValue -Object $json -PropertyName 'runtimeOptions'
        if ($null -eq $runtimeOptions) { continue }

        # Extract rollForward policy (default per .NET host specification is 'Minor')
        $rollForwardRaw = [string](Get-JsonPropertyValue -Object $runtimeOptions -PropertyName 'rollForward')
        $rollForwardSpecified = (-not [string]::IsNullOrWhiteSpace($rollForwardRaw))
        $rollForward = if ($rollForwardSpecified) { $rollForwardRaw.Trim() } else { 'Minor' }

        # Extract framework(s) and includedFrameworks
        $frameworks = New-Object System.Collections.Generic.List[object]

        $singleFw = Get-JsonPropertyValue -Object $runtimeOptions -PropertyName 'framework'
        if ($null -ne $singleFw) {
            $fwName = [string](Get-JsonPropertyValue -Object $singleFw -PropertyName 'name')
            $fwVer  = [string](Get-JsonPropertyValue -Object $singleFw -PropertyName 'version')
            $fwRf   = [string](Get-JsonPropertyValue -Object $singleFw -PropertyName 'rollForward')
            if (-not [string]::IsNullOrWhiteSpace($fwName)) {
                $frameworks.Add([PSCustomObject]@{
                    Name        = $fwName
                    Version     = $fwVer
                    RollForward = $(if (-not [string]::IsNullOrWhiteSpace($fwRf)) { $fwRf.Trim() } else { $rollForward })
                })
            }
        }

        $multiFw = Get-JsonPropertyValue -Object $runtimeOptions -PropertyName 'frameworks'
        if ($null -ne $multiFw) {
            foreach ($fw in @($multiFw)) {
                $fwName = [string](Get-JsonPropertyValue -Object $fw -PropertyName 'name')
                $fwVer  = [string](Get-JsonPropertyValue -Object $fw -PropertyName 'version')
                $fwRf   = [string](Get-JsonPropertyValue -Object $fw -PropertyName 'rollForward')
                if (-not [string]::IsNullOrWhiteSpace($fwName)) {
                    $frameworks.Add([PSCustomObject]@{
                        Name        = $fwName
                        Version     = $fwVer
                        RollForward = $(if (-not [string]::IsNullOrWhiteSpace($fwRf)) { $fwRf.Trim() } else { $rollForward })
                    })
                }
            }
        }

        $includedFw = Get-JsonPropertyValue -Object $runtimeOptions -PropertyName 'includedFrameworks'
        if ($null -ne $includedFw -and @($includedFw).Count -gt 0) {
            $isSelfContained = $true
            foreach ($fw in @($includedFw)) {
                $fwName = [string](Get-JsonPropertyValue -Object $fw -PropertyName 'name')
                $fwVer  = [string](Get-JsonPropertyValue -Object $fw -PropertyName 'version')
                if (-not [string]::IsNullOrWhiteSpace($fwName)) {
                    $frameworks.Add([PSCustomObject]@{
                        Name        = $fwName
                        Version     = $fwVer
                        RollForward = 'SelfContained'
                    })
                }
            }
        }

        # Handle self-contained apps with only tfm and no framework/includedFrameworks block
        if ($frameworks.Count -eq 0) {
            $tfm = [string](Get-JsonPropertyValue -Object $runtimeOptions -PropertyName 'tfm')
            if (-not [string]::IsNullOrWhiteSpace($tfm) -or $isSelfContained) {
                $tfmVer = ''
                if ($tfm -match 'net(?:coreapp)?(\d+\.\d+)') {
                    $tfmVer = $Matches[1] + '.0'
                }
                $frameworks.Add([PSCustomObject]@{
                    Name        = 'Microsoft.NETCore.App'
                    Version     = $tfmVer
                    RollForward = $(if ($isSelfContained) { 'SelfContained' } else { $rollForward })
                })
            }
        }

        foreach ($fwItem in $frameworks) {
            $dependencies.Add([PSCustomObject]@{
                AppName              = $friendlyName
                ExecutableName       = $appBaseName
                AppDirectory         = $appDir
                ConfigPath           = $cfgPath
                Architecture         = $appArch
                IsSelfContained      = $isSelfContained
                Framework            = $fwItem.Name
                TargetVersion        = $fwItem.Version
                TargetMajorMinor     = (Get-MajorMinorVersion -VersionString $fwItem.Version)
                RollForward          = $fwItem.RollForward
                RollForwardSpecified = $rollForwardSpecified
            })
        }
    }

    return @($dependencies.ToArray())
}

function Test-UpgradeCompatibility {
    <#
    .SYNOPSIS
        Evaluates each dependent app against installed .NET runtimes and SEoL lifecycle rules to
        determine whether removing SEoL runtimes is Safe, Will Work (Roll-Forward), or Will Break.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$DependentApps,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$InstalledDotNet,

        [Parameter(Mandatory = $true)]
        [hashtable]$LifecycleCycles,

        [Parameter(Mandatory = $false)]
        [string]$GlobalRollForwardOverride = $null
    )

    # Check global DOTNET_ROLL_FORWARD environment variable unless explicitly supplied (e.g., unit tests)
    $globalRf = $GlobalRollForwardOverride
    if ($null -eq $globalRf) {
        foreach ($scope in @('Process', 'User', 'Machine')) {
            $val = [Environment]::GetEnvironmentVariable('DOTNET_ROLL_FORWARD', $scope)
            if (-not [string]::IsNullOrWhiteSpace($val)) {
                $globalRf = $val.Trim()
                break
            }
        }
    }

    $installedRuntimes = @($InstalledDotNet | Where-Object { $_.Type -eq 'Runtime' })
    $supportedRuntimes = @($installedRuntimes | Where-Object { $_.Status -eq 'Supported' })

    $results = New-Object System.Collections.Generic.List[object]

    foreach ($app in $DependentApps) {
        $lc = Resolve-LifecycleInfo -VersionString $app.TargetVersion -LifecycleCycles $LifecycleCycles
        $targetIsEol = $lc.IsEol
        $targetMm = $app.TargetMajorMinor

        # Determine effective roll-forward policy (global env var can promote rollForward)
        $effectiveRf = $app.RollForward
        $usingGlobalRf = $false
        if (-not $app.IsSelfContained -and -not [string]::IsNullOrWhiteSpace($globalRf)) {
            if ($globalRf -in @('Major', 'LatestMajor') -and $effectiveRf -notin @('Major', 'LatestMajor')) {
                $effectiveRf = $globalRf
                $usingGlobalRf = $true
            }
        }

        # Check matching installed runtime for target major.minor + workload + architecture
        $exactInstalledSameArch = @($installedRuntimes | Where-Object {
            $_.Workload -eq $app.Framework -and
            $_.MajorMinor -eq $targetMm -and
            $_.Architecture -eq $app.Architecture
        })
        $exactInstalledOtherArch = @($installedRuntimes | Where-Object {
            $_.Workload -eq $app.Framework -and
            $_.MajorMinor -eq $targetMm -and
            $_.Architecture -ne $app.Architecture
        })

        # Check matching Supported runtime (.NET 10 / 11) for workload + architecture
        $supportedSameArch = @($supportedRuntimes | Where-Object {
            $_.Workload -eq $app.Framework -and
            $_.Architecture -eq $app.Architecture
        })
        $supportedOtherArch = @($supportedRuntimes | Where-Object {
            $_.Workload -eq $app.Framework -and
            $_.Architecture -ne $app.Architecture
        })

        # Architecture mismatch analysis
        $archMismatch = $false
        $archNotes = New-Object System.Collections.Generic.List[string]

        if (-not $app.IsSelfContained) {
            if ($app.Architecture -eq 'x86') {
                if ($exactInstalledSameArch.Count -eq 0 -and $exactInstalledOtherArch.Count -gt 0) {
                    $archMismatch = $true
                    $archNotes.Add("x86 app requires x86 $($app.Framework) $targetMm (only x64/other arch installed)")
                }
                elseif ($supportedSameArch.Count -eq 0 -and $supportedOtherArch.Count -gt 0) {
                    $archMismatch = $true
                    $archNotes.Add("x86 app requires an x86 supported runtime (.NET 10/11); x64 runtime will not satisfy it")
                }
            }
            elseif ($app.Architecture -in @('x64', 'arm64')) {
                if ($exactInstalledSameArch.Count -eq 0 -and $exactInstalledOtherArch.Count -gt 0) {
                    $archMismatch = $true
                    $archNotes.Add("$($app.Architecture) app requires $($app.Architecture) $($app.Framework) $targetMm (only different arch installed)")
                }
                elseif ($supportedSameArch.Count -eq 0 -and $supportedOtherArch.Count -gt 0) {
                    $archMismatch = $true
                    $archNotes.Add("$($app.Architecture) app requires $($app.Architecture) supported runtime (.NET 10/11)")
                }
            }
        }

        # Compatibility Matrix Classification
        $group = ''
        $impact = ''
        $recommendation = ''
        $bundledSeolWarning = $false

        if ($app.IsSelfContained) {
            $group = 'Safe to Remove Runtime'
            if ($targetIsEol) {
                $bundledSeolWarning = $true
                $impact = 'UNAFFECTED (Bundles SEoL Runtime)'
                $recommendation = "Safe to remove system runtimes; however, this app bundles SEoL .NET $targetMm locally and should be updated by vendor."
            }
            else {
                $impact = 'UNAFFECTED (Self-Contained)'
                $recommendation = 'Safe to remove system runtimes; app carries its own local runtime.'
            }
        }
        elseif (-not $targetIsEol -and $lc.Status -eq 'Supported') {
            $group = 'Safe to Remove Runtime'
            $impact = 'ALREADY SUPPORTED'
            if ($supportedSameArch.Count -gt 0) {
                $recommendation = "Targets supported .NET $targetMm and matching $($app.Architecture) runtime is installed."
            }
            else {
                $recommendation = "Targets supported .NET $targetMm; ensure $($app.Architecture) $($app.Framework) $targetMm is installed."
            }
        }
        elseif ($effectiveRf -in @('Major', 'LatestMajor')) {
            $group = 'Will Work (Roll-Forward Enabled)'
            $impact = 'LIKELY TO WORK'
            $rfOrigin = if ($usingGlobalRf) { "global DOTNET_ROLL_FORWARD=$effectiveRf" } else { "runtimeconfig rollForward=$effectiveRf" }

            if ($supportedSameArch.Count -gt 0) {
                $availVers = ($supportedSameArch | Select-Object -ExpandProperty MajorMinor -Unique) -join ', '
                $recommendation = "Roll-forward enabled ($rfOrigin); will roll forward to installed supported $($app.Architecture) .NET ($availVers)."
            }
            else {
                $recommendation = "Roll-forward enabled ($rfOrigin); install supported $($app.Architecture) $($app.Framework) (.NET 10/11) BEFORE removing .NET $targetMm."
            }
        }
        else {
            # Default Minor, LatestMinor, Patch, LatestPatch, Disable
            $group = 'Will Break (Action Required)'
            $impact = 'WILL BREAK'
            $recommendation = "Requires $($app.Architecture) $($app.Framework) $targetMm (rollForward=$effectiveRf). Upgrade app before removing .NET $targetMm, or test with DOTNET_ROLL_FORWARD=Major."
        }

        if ($archNotes.Count -gt 0) {
            $recommendation = ("{0} [ARCH WARNING: {1}]" -f $recommendation, ($archNotes.ToArray() -join '; '))
        }

        $results.Add([PSCustomObject]@{
            Group                = $group
            Impact               = $impact
            AppName              = $app.AppName
            ExecutableName       = $app.ExecutableName
            Architecture         = $app.Architecture
            Framework            = $app.Framework
            TargetVersion        = $app.TargetVersion
            TargetMajorMinor     = $targetMm
            TargetStatus         = $lc.Status
            RollForward          = $effectiveRf
            IsSelfContained      = $app.IsSelfContained
            BundledSeolWarning   = $bundledSeolWarning
            ArchMismatch         = $archMismatch
            ArchNote             = ($archNotes.ToArray() -join '; ')
            Recommendation       = $recommendation
            AppDirectory         = $app.AppDirectory
            ConfigPath           = $app.ConfigPath
        })
    }

    return @($results.ToArray())
}

function Get-ShortFrameworkName {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FrameworkName
    )

    switch ($FrameworkName) {
        'Microsoft.NETCore.App'        { return 'NETCore' }
        'Microsoft.AspNetCore.App'     { return 'AspNetCore' }
        'Microsoft.AspNetCore.All'     { return 'AspNetCore.All' }
        'Microsoft.WindowsDesktop.App' { return 'WindowsDesktop' }
        default                        { return $FrameworkName }
    }
}

function Get-CommonDirectoryRoot {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Directories
    )

    $valid = @($Directories | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    if ($valid.Count -eq 0) { return '' }
    if ($valid.Count -eq 1) { return $valid[0] }

    $commonParts = $valid[0].TrimEnd('\').Split('\')
    for ($i = 1; $i -lt $valid.Count; $i++) {
        $parts = $valid[$i].TrimEnd('\').Split('\')
        $max = [Math]::Min($commonParts.Length, $parts.Length)
        $matchLen = 0
        for ($j = 0; $j -lt $max; $j++) {
            if ($commonParts[$j] -ieq $parts[$j]) { $matchLen++ } else { break }
        }
        if ($matchLen -eq 0) { return $valid[0] }
        $commonParts = $commonParts[0..($matchLen - 1)]
    }

    return ($commonParts -join '\')
}

function Show-DependencyImpactReport {
    <#
    .SYNOPSIS
        Prints a clean, application-grouped, color-coded upgrade impact report.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$CompatibilityResults,

        [Parameter(Mandatory = $false)]
        [switch]$ScanSkipped
    )

    Write-SectionHeader -Title 'PHASE 2: Dependent Software Discovery & Upgrade Impact Analysis'

    if ($ScanSkipped) {
        Write-Host '  Application dependency scan was skipped (-SkipAppScan).' -ForegroundColor Yellow
        return
    }

    if ($CompatibilityResults.Count -eq 0) {
        Write-Host '  No applications with *.runtimeconfig.json were found in the scanned directories.' -ForegroundColor Green
        return
    }

    $groups = @(
        @{ Name = 'Will Break (Action Required)';      Color = 'Red' },
        @{ Name = 'Will Work (Roll-Forward Enabled)';  Color = 'Yellow' },
        @{ Name = 'Safe to Remove Runtime';            Color = 'Green' }
    )

    $appCountByGroup = @{}

    foreach ($g in $groups) {
        $items = @($CompatibilityResults | Where-Object { $_.Group -eq $g.Name })
        $appGroups = @($items | Group-Object -Property AppName | Sort-Object -Property Name)
        $appCountByGroup[$g.Name] = $appGroups.Count

        Write-Host ''
        Write-Host ("  [{0}]  {1} application(s) ({2} runtime dep(s))" -f $g.Name.ToUpperInvariant(), $appGroups.Count, $items.Count) -ForegroundColor $g.Color
        Write-Host ('  ' + ('-' * 82)) -ForegroundColor DarkGray

        if ($appGroups.Count -eq 0) {
            Write-Host '    (None)' -ForegroundColor DarkGray
            continue
        }

        foreach ($ag in $appGroups) {
            $rows = @($ag.Group)
            $uniqueComps = @($rows | Select-Object -ExpandProperty ExecutableName -Unique | Sort-Object)
            $commonFolder = Get-CommonDirectoryRoot -Directories @($rows | Select-Object -ExpandProperty AppDirectory)
            $hasBundledSeol = (@($rows | Where-Object { $_.BundledSeolWarning }).Count -gt 0)
            $archWarnings = @($rows | Where-Object { $_.ArchMismatch -and -not [string]::IsNullOrWhiteSpace($_.ArchNote) } | Select-Object -ExpandProperty ArchNote -Unique)

            # Build concise deduplicated runtime list: e.g. "NETCore 8.0 (x64, Minor/LatestMinor)"
            $rtBuckets = @{}
            foreach ($r in $rows) {
                $shortFw = Get-ShortFrameworkName -FrameworkName $r.Framework
                $verLabel = if (-not [string]::IsNullOrWhiteSpace($r.TargetMajorMinor)) { $r.TargetMajorMinor } else { $r.TargetVersion }
                $rtKey = "$shortFw $verLabel|$($r.Architecture)"
                if (-not $rtBuckets.ContainsKey($rtKey)) {
                    $rtBuckets[$rtKey] = New-Object System.Collections.Generic.List[string]
                }
                if (-not ($rtBuckets[$rtKey] -contains $r.RollForward)) {
                    $rtBuckets[$rtKey].Add($r.RollForward)
                }
            }

            $runtimeSummaries = New-Object System.Collections.Generic.List[string]
            foreach ($k in ($rtBuckets.Keys | Sort-Object)) {
                $parts = $k -split '\|'
                $rfStr = ($rtBuckets[$k].ToArray() | Sort-Object) -join '/'
                $runtimeSummaries.Add(("{0} ({1}, {2})" -f $parts[0], $parts[1], $rfStr))
            }

            # Compact component list (cap at 6 inline)
            $maxShow = 6
            $compDisplay = if ($uniqueComps.Count -gt $maxShow) {
                ("{0} (+{1} more - export report for full list)" -f (($uniqueComps[0..($maxShow - 1)]) -join ', '), ($uniqueComps.Count - $maxShow))
            }
            else {
                ($uniqueComps -join ', ')
            }

            # Concise single-line guidance per application
            $targetVers = (@($rows | Select-Object -ExpandProperty TargetMajorMinor -Unique | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object) -join ', ')
            $guidance = switch ($g.Name) {
                'Will Break (Action Required)' {
                    "Upgrade app before removing .NET $targetVers, or test with DOTNET_ROLL_FORWARD=Major."
                }
                'Will Work (Roll-Forward Enabled)' {
                    $needsInstall = @($rows | Where-Object { $_.Recommendation -like '*BEFORE removing*' }).Count -gt 0
                    if ($needsInstall) {
                        "Roll-forward enabled; install matching supported .NET 10/11 runtime BEFORE removing .NET $targetVers."
                    }
                    else {
                        "Roll-forward enabled; will roll forward to installed supported .NET 10/11 runtime."
                    }
                }
                default {
                    if ($hasBundledSeol) {
                        "Self-contained (safe to remove system runtimes), but bundles SEoL .NET $targetVers locally - update via vendor."
                    }
                    elseif (@($rows | Where-Object { $_.IsSelfContained }).Count -gt 0) {
                        'Self-contained; unaffected by system runtime uninstalls.'
                    }
                    else {
                        "Targets supported .NET $targetVers; no removal impact."
                    }
                }
            }

            $headerColor = if ($hasBundledSeol) { 'DarkYellow' } else { $g.Color }
            $badge = if ($hasBundledSeol) { '  [Bundles SEoL Runtime]' } elseif ($g.Name -eq 'Will Break (Action Required)') { '  [WILL BREAK]' } elseif ($g.Name -eq 'Will Work (Roll-Forward Enabled)') { '  [LIKELY TO WORK]' } else { '' }

            Write-Host ''
            Write-Host ("  * {0}" -f $ag.Name) -NoNewline -ForegroundColor $headerColor
            Write-Host ("  ({0} component(s))" -f $uniqueComps.Count) -NoNewline -ForegroundColor Gray
            if (-not [string]::IsNullOrWhiteSpace($badge)) {
                Write-Host $badge -ForegroundColor $headerColor
            }
            else {
                Write-Host ''
            }
            Write-Host ("      Folder     : {0}" -f $commonFolder) -ForegroundColor DarkGray
            Write-Host ("      Runtimes   : {0}" -f ($runtimeSummaries.ToArray() -join ', ')) -ForegroundColor White
            Write-Host ("      Components : {0}" -f $compDisplay) -ForegroundColor Gray
            Write-Host ("      Guidance   : {0}" -f $guidance) -ForegroundColor Gray
            if ($archWarnings.Count -gt 0) {
                Write-Host ("      Arch Warn  : {0}" -f ($archWarnings -join '; ')) -ForegroundColor Magenta
            }
        }
    }

    $breakApps = $appCountByGroup['Will Break (Action Required)']
    $workApps  = $appCountByGroup['Will Work (Roll-Forward Enabled)']
    $safeApps  = $appCountByGroup['Safe to Remove Runtime']
    $breakDeps = @($CompatibilityResults | Where-Object { $_.Group -eq 'Will Break (Action Required)' }).Count
    $workDeps  = @($CompatibilityResults | Where-Object { $_.Group -eq 'Will Work (Roll-Forward Enabled)' }).Count
    $safeDeps  = @($CompatibilityResults | Where-Object { $_.Group -eq 'Safe to Remove Runtime' }).Count
    $archApps  = @($CompatibilityResults | Where-Object { $_.ArchMismatch } | Select-Object -ExpandProperty AppName -Unique).Count

    Write-Host ''
    Write-Host '  Impact Summary: ' -NoNewline -ForegroundColor White
    Write-Host ("{0} App(s) Will Break ({1} deps)" -f $breakApps, $breakDeps) -NoNewline -ForegroundColor $(if ($breakApps -gt 0) { 'Red' } else { 'Green' })
    Write-Host ' | ' -NoNewline -ForegroundColor DarkGray
    Write-Host ("{0} Will Work ({1} deps)" -f $workApps, $workDeps) -NoNewline -ForegroundColor Yellow
    Write-Host ' | ' -NoNewline -ForegroundColor DarkGray
    Write-Host ("{0} Safe ({1} deps)" -f $safeApps, $safeDeps) -NoNewline -ForegroundColor Green
    if ($archApps -gt 0) {
        Write-Host (" | {0} App(s) w/ Arch Warning" -f $archApps) -NoNewline -ForegroundColor Magenta
    }
    Write-Host ''
    Write-Host '  Tip: Use Menu [1] or -ExportReport to view every individual *.runtimeconfig.json entry.' -ForegroundColor DarkGray
}

# ==============================================================================
# Region: Report Export (CSV, TXT Summary, JSON, HTML)
# ==============================================================================

function Export-DotNetAuditReport {
    <#
    .SYNOPSIS
        Exports the full Phase 1 and Phase 2 audit report bundle (CSV, TXT summary, JSON, and HTML)
        into the target output folder.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$OutputPath,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$InventoryItems,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$CompatibilityResults,

        [Parameter(Mandatory = $true)]
        [string]$LifecycleSource
    )

    # Always resolve to a folder path (if a file path with an extension was passed, strip extension)
    $targetDir = $OutputPath.Trim().Trim('"').TrimEnd('\')
    if (-not [string]::IsNullOrWhiteSpace([System.IO.Path]::GetExtension($targetDir))) {
        $parent = Split-Path -Path $targetDir -Parent
        $stem   = [System.IO.Path]::GetFileNameWithoutExtension($targetDir)
        $targetDir = if ([string]::IsNullOrWhiteSpace($parent)) { $stem } else { Join-Path -Path $parent -ChildPath $stem }
    }

    if (-not (Test-Path -LiteralPath $targetDir -PathType Container)) {
        [void](New-Item -Path $targetDir -ItemType Directory -Force)
    }

    $timestamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $computerName = $env:COMPUTERNAME

    $invCsv   = Join-Path -Path $targetDir -ChildPath 'DotNet-Inventory.csv'
    $appsCsv  = Join-Path -Path $targetDir -ChildPath 'DotNet-DependentApps.csv'
    $sumTxt   = Join-Path -Path $targetDir -ChildPath 'DotNet-Audit-Summary.txt'
    $jsonFile = Join-Path -Path $targetDir -ChildPath 'DotNet-Audit-Report.json'
    $htmlFile = Join-Path -Path $targetDir -ChildPath 'DotNet-Audit-Report.html'

    # 1. CSV Exports
    $InventoryItems | Export-Csv -LiteralPath $invCsv -NoTypeInformation -Encoding UTF8
    $CompatibilityResults | Export-Csv -LiteralPath $appsCsv -NoTypeInformation -Encoding UTF8

    # 2. Readable TXT Summary Export
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('================================================================================')
    [void]$sb.AppendLine("  .NET / .NET Core SEoL Audit & Upgrade Impact Report")
    [void]$sb.AppendLine("  Host             : $computerName")
    [void]$sb.AppendLine("  Generated        : $timestamp")
    [void]$sb.AppendLine("  Lifecycle Source : $LifecycleSource")
    [void]$sb.AppendLine('================================================================================')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('--- PHASE 1: INSTALLED .NET RUNTIMES & SDKS ---')
    if ($InventoryItems.Count -eq 0) {
        [void]$sb.AppendLine('  No .NET runtimes or SDKs found.')
    }
    else {
        [void]$sb.AppendLine(('{0,-13} {1,-29} {2,-14} {3,-7} {4,-12} {5,-11} {6}' -f 'Type', 'Workload', 'Version', 'Arch', 'EOL Date', 'Status', 'Source'))
        [void]$sb.AppendLine(('-' * 102))
        foreach ($i in $InventoryItems) {
            [void]$sb.AppendLine(('{0,-13} {1,-29} {2,-14} {3,-7} {4,-12} {5,-11} {6}' -f $i.Type, $i.Workload, $i.Version, $i.Architecture, $i.EolDate, $i.Status, $i.Source))
        }
    }
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('--- PHASE 2: DEPENDENT APPLICATIONS & IMPACT ---')
    if ($CompatibilityResults.Count -eq 0) {
        [void]$sb.AppendLine('  No *.runtimeconfig.json dependent applications found.')
    }
    else {
        foreach ($grp in @('Will Break (Action Required)', 'Will Work (Roll-Forward Enabled)', 'Safe to Remove Runtime')) {
            $grpItems = @($CompatibilityResults | Where-Object { $_.Group -eq $grp })
            [void]$sb.AppendLine('')
            [void]$sb.AppendLine("[$($grp.ToUpperInvariant())] ($($grpItems.Count))")
            foreach ($a in $grpItems) {
                [void]$sb.AppendLine("  - $($a.AppName) [$($a.ExecutableName)] | $($a.Framework) $($a.TargetVersion) ($($a.Architecture)) | RollForward: $($a.RollForward) | $($a.Impact)")
                [void]$sb.AppendLine("    Config : $($a.ConfigPath)")
                [void]$sb.AppendLine("    Action : $($a.Recommendation)")
            }
        }
    }
    Set-Content -LiteralPath $sumTxt -Value $sb.ToString() -Encoding UTF8

    # 3. JSON Export
    $payload = [PSCustomObject]@{
        ComputerName    = $computerName
        GeneratedAt     = $timestamp
        LifecycleSource = $LifecycleSource
        Inventory       = @($InventoryItems)
        DependentApps   = @($CompatibilityResults)
    }
    $payload | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $jsonFile -Encoding UTF8

    # 4. HTML Export
    $enc = [System.Net.WebUtility]
    $invRows = New-Object System.Text.StringBuilder
    foreach ($i in $InventoryItems) {
        $cls = if ($i.Status -eq 'SEoL') { 'seol' } elseif ($i.Status -eq 'Supported') { 'ok' } else { 'warn' }
        [void]$invRows.AppendLine("<tr class='$cls'><td>$($enc::HtmlEncode([string]$i.Type))</td><td>$($enc::HtmlEncode([string]$i.Workload))</td><td>$($enc::HtmlEncode([string]$i.Version))</td><td>$($enc::HtmlEncode([string]$i.Architecture))</td><td>$($enc::HtmlEncode([string]$i.EolDate))</td><td><strong>$($enc::HtmlEncode([string]$i.Status))</strong></td><td>$($enc::HtmlEncode([string]$i.Source))</td></tr>")
    }

    $appRows = New-Object System.Text.StringBuilder
    foreach ($a in $CompatibilityResults) {
        $cls = if ($a.Group -like 'Will Break*') { 'seol' } elseif ($a.Group -like 'Will Work*') { 'warn' } else { 'ok' }
        [void]$appRows.AppendLine("<tr class='$cls'><td><strong>$($enc::HtmlEncode([string]$a.Group))</strong></td><td>$($enc::HtmlEncode([string]$a.AppName))</td><td>$($enc::HtmlEncode([string]$a.ExecutableName))</td><td>$($enc::HtmlEncode([string]$a.Framework))</td><td>$($enc::HtmlEncode([string]$a.TargetVersion))</td><td>$($enc::HtmlEncode([string]$a.Architecture))</td><td>$($enc::HtmlEncode([string]$a.RollForward))</td><td>$($enc::HtmlEncode([string]$a.Recommendation))</td></tr>")
    }

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>.NET SEoL Audit Report - $($enc::HtmlEncode($computerName))</title>
<style>
  body { font-family: Segoe UI, Arial, sans-serif; margin: 24px; background: #f6f8fa; color: #1f2328; }
  h1, h2 { color: #0b3d91; }
  .meta { background: #fff; border: 1px solid #d0d7de; border-radius: 6px; padding: 12px 16px; margin-bottom: 20px; }
  table { border-collapse: collapse; width: 100%; background: #fff; margin-bottom: 24px; font-size: 13px; }
  th, td { border: 1px solid #d0d7de; padding: 8px 10px; text-align: left; vertical-align: top; }
  th { background: #24292f; color: #fff; }
  tr.seol { background: #ffebe9; }
  tr.warn { background: #fff8c5; }
  tr.ok   { background: #dafbe1; }
</style>
</head>
<body>
  <h1>.NET / .NET Core SEoL Audit &amp; Upgrade Impact Report</h1>
  <div class="meta">
    <strong>Host:</strong> $($enc::HtmlEncode($computerName)) &nbsp;|&nbsp;
    <strong>Generated:</strong> $($enc::HtmlEncode($timestamp)) &nbsp;|&nbsp;
    <strong>Lifecycle Source:</strong> $($enc::HtmlEncode($LifecycleSource))
  </div>
  <h2>Phase 1: Installed .NET Runtimes &amp; SDKs ($($InventoryItems.Count))</h2>
  <table>
    <thead><tr><th>Type</th><th>Workload</th><th>Version</th><th>Arch</th><th>EOL Date</th><th>Status</th><th>Source</th></tr></thead>
    <tbody>$($invRows.ToString())</tbody>
  </table>
  <h2>Phase 2: Dependent Software &amp; Upgrade Impact ($($CompatibilityResults.Count))</h2>
  <table>
    <thead><tr><th>Category</th><th>Application</th><th>Component</th><th>Framework</th><th>Target Version</th><th>Arch</th><th>RollForward</th><th>Recommendation</th></tr></thead>
    <tbody>$($appRows.ToString())</tbody>
  </table>
</body>
</html>
"@
    Set-Content -LiteralPath $htmlFile -Value $html -Encoding UTF8

    return @($invCsv, $appsCsv, $sumTxt, $jsonFile, $htmlFile)
}

# ==============================================================================
# Region: Phase 3 - Uninstall Tool Bootstrap, Uninstallation & MSI/Official Installers
# ==============================================================================

function Get-UninstallToolPath {
    <#
    .SYNOPSIS
        Locates dotnet-core-uninstall.exe if installed on the system.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $cmd = Get-Command -Name 'dotnet-core-uninstall.exe' -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and -not [string]::IsNullOrWhiteSpace($cmd.Source)) {
        return $cmd.Source
    }

    $candidates = @(
        'C:\Program Files (x86)\dotnet-core-uninstall\dotnet-core-uninstall.exe',
        'C:\Program Files\dotnet-core-uninstall\dotnet-core-uninstall.exe'
    )
    if (-not [string]::IsNullOrWhiteSpace(${env:ProgramFiles(x86)})) {
        $candidates += (Join-Path -Path ${env:ProgramFiles(x86)} -ChildPath 'dotnet-core-uninstall\dotnet-core-uninstall.exe')
    }

    foreach ($path in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($path) -and (Test-Path -LiteralPath $path -PathType Leaf)) {
            return $path
        }
    }

    return ''
}

function Install-DotNetUninstallTool {
    <#
    .SYNOPSIS
        Checks for dotnet-core-uninstall.exe and installs it via Microsoft's official GitHub
        Releases MSI installer (or a user-supplied local MSI path) without relying on winget.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [bool]$IsElevated,

        [Parameter(Mandatory = $true)]
        [bool]$IsDryRun
    )

    Write-SectionHeader -Title 'Check / Bootstrap .NET Uninstall Tool (dotnet-core-uninstall)'

    $existing = Get-UninstallToolPath
    if (-not [string]::IsNullOrWhiteSpace($existing)) {
        Write-Host ("  [OK] dotnet-core-uninstall is already installed at: {0}" -f $existing) -ForegroundColor Green
        try {
            $ver = (& $existing --version 2>$null) -join ' '
            if (-not [string]::IsNullOrWhiteSpace($ver)) {
                Write-Host ("       Version: {0}" -f $ver.Trim()) -ForegroundColor Gray
            }
        }
        catch { }
        return $existing
    }

    Write-Host '  dotnet-core-uninstall.exe was not found on this machine.' -ForegroundColor Yellow

    if (-not $IsElevated) {
        Write-Host '  [AUDIT MODE] Administrator privileges are required to install the MSI.' -ForegroundColor Red
        Write-Host '  Relaunch PowerShell as Administrator, or download the MSI manually from:' -ForegroundColor Gray
        Write-Host '    https://github.com/dotnet/cli-lab/releases/latest' -ForegroundColor Cyan
        return ''
    }

    if ($IsDryRun) {
        Write-Host '  [DRY-RUN] Would download the latest dotnet-core-uninstall MSI from GitHub (dotnet/cli-lab)' -ForegroundColor Yellow
        Write-Host '            and execute: msiexec.exe /i "<msi>" /qn /norestart' -ForegroundColor Yellow
        return ''
    }

    if (-not (Confirm-UserAction -PromptMessage 'Download and install the official dotnet-core-uninstall MSI now?')) {
        Write-Host '  Installation cancelled by user.' -ForegroundColor Yellow
        return ''
    }

    $msiPath = ''
    $cleanupTempMsi = $false

    try {
        Enable-Tls12
        Write-Host '  Querying GitHub Releases API (dotnet/cli-lab)...' -ForegroundColor Cyan
        $releaseApi = 'https://api.github.com/repos/dotnet/cli-lab/releases/latest'
        $release = Invoke-RestMethod -Uri $releaseApi -Method Get -TimeoutSec 20 -Headers @{ 'User-Agent' = "Audit-And-Remediate-DotNet/$($script:ScriptVersion)" } -ErrorAction Stop

        $msiAsset = @($release.assets | Where-Object { $_.name -like '*.msi' } | Select-Object -First 1)
        if ($msiAsset.Count -eq 0) {
            throw 'No .msi asset found in the latest dotnet/cli-lab release.'
        }

        $assetName = $msiAsset[0].name
        $downloadUrl = $msiAsset[0].browser_download_url
        $msiPath = Join-Path -Path $env:TEMP -ChildPath $assetName
        $cleanupTempMsi = $true

        Write-Host ("  Downloading {0}..." -f $assetName) -ForegroundColor Cyan
        Invoke-WebDownloadWithProgress -Uri $downloadUrl -OutFile $msiPath
        Write-Host ("  Downloaded to: {0}" -f $msiPath) -ForegroundColor Green
    }
    catch {
        Write-Host ("  [WARNING] Automatic MSI download failed: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
        Write-Host '  You can download the MSI manually from: https://github.com/dotnet/cli-lab/releases/latest' -ForegroundColor Gray
        $localMsi = Read-Host -Prompt '  Enter path to a local dotnet-core-uninstall .msi file (or press Enter to cancel)'
        if ([string]::IsNullOrWhiteSpace($localMsi)) {
            return ''
        }
        $localMsi = $localMsi.Trim().Trim('"')
        if (-not (Test-Path -LiteralPath $localMsi -PathType Leaf)) {
            Write-Host ("  [ERROR] File not found: {0}" -f $localMsi) -ForegroundColor Red
            return ''
        }
        $msiPath = $localMsi
        $cleanupTempMsi = $false
    }

    $logPath = Join-Path -Path $env:TEMP -ChildPath ("dotnet-core-uninstall-install-{0}.log" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    Write-Host ("  Installing MSI via msiexec.exe (Log: {0})..." -f $logPath) -ForegroundColor Cyan

    try {
        $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/i', "`"$msiPath`"", '/qn', '/norestart', '/L*v', "`"$logPath`"") -Wait -PassThru
        if ($proc.ExitCode -eq 0 -or $proc.ExitCode -eq 3010) {
            Write-Host ("  [OK] dotnet-core-uninstall installed successfully (ExitCode: {0})." -f $proc.ExitCode) -ForegroundColor Green
            if ($proc.ExitCode -eq 3010) {
                Write-Host '  [NOTE] A reboot was requested by Windows Installer to complete registration.' -ForegroundColor Yellow
            }
            return (Get-UninstallToolPath)
        }
        else {
            Write-Host ("  [ERROR] msiexec.exe exited with code {0}. Inspect log: {1}" -f $proc.ExitCode, $logPath) -ForegroundColor Red
            return ''
        }
    }
    finally {
        if ($cleanupTempMsi -and -not [string]::IsNullOrWhiteSpace($msiPath) -and (Test-Path -LiteralPath $msiPath)) {
            Remove-Item -LiteralPath $msiPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Get-UninstallTargetArguments {
    <#
    .SYNOPSIS
        Interactive helper to select which SEoL .NET components to target for whatif or remove.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$InventoryItems
    )

    $seolItems = @($InventoryItems | Where-Object { $_.Status -eq 'SEoL' })
    $seolMajors = @($seolItems | Select-Object -ExpandProperty MajorMinor -Unique | Sort-Object -Property { ConvertTo-ComparableVersion -VersionString $_ })

    Write-Host ''
    Write-Host '  Select target scope:' -ForegroundColor Cyan
    Write-Host '    [1] All SEoL Runtimes (versions below 10.0.0: runtime, aspnet-runtime, hosting-bundle)'
    Write-Host '    [2] All SEoL SDKs (versions below 10.0.0)'
    Write-Host '    [3] Specific SEoL Major.Minor Version (e.g., 6.0, 8.0, 9.0)'
    Write-Host '    [4] Specific Workload Type (all versions below 10.0.0)'
    Write-Host '    [0] Cancel'

    $choice = (Read-Host -Prompt '  Target choice').Trim()
    if ($choice -eq '0' -or [string]::IsNullOrWhiteSpace($choice)) { return $null }

    $archFilter = @()
    $archChoice = (Read-Host -Prompt '  Architecture filter: [A]ll, [64] x64 only, [86] x86 only (default: All)').Trim().ToUpperInvariant()
    if ($archChoice -eq '64' -or $archChoice -eq 'X64') { $archFilter = @('--x64') }
    elseif ($archChoice -eq '86' -or $archChoice -eq 'X86') { $archFilter = @('--x86') }

    $commandSets = New-Object System.Collections.Generic.List[object]
    $targetedMajors = @()
    $targetedWorkloads = @()

    switch ($choice) {
        '1' {
            foreach ($flag in @('--runtime', '--aspnet-runtime', '--hosting-bundle')) {
                $commandSets.Add([PSCustomObject]@{
                    Label = "$flag --all-below 10.0.0 $($archFilter -join ' ')"
                    Args  = @($flag, '--all-below', '10.0.0') + $archFilter
                })
            }
            $targetedMajors = $seolMajors
            $targetedWorkloads = @('Microsoft.NETCore.App', 'Microsoft.AspNetCore.App', 'Microsoft.AspNetCore.All', 'Microsoft.AspNetCore.Hosting')
        }
        '2' {
            $commandSets.Add([PSCustomObject]@{
                Label = "--sdk --all-below 10.0.0 $($archFilter -join ' ')"
                Args  = @('--sdk', '--all-below', '10.0.0') + $archFilter
            })
            $targetedMajors = $seolMajors
            $targetedWorkloads = @('SDK')
        }
        '3' {
            if ($seolMajors.Count -gt 0) {
                Write-Host ("  Detected SEoL versions: {0}" -f ($seolMajors -join ', ')) -ForegroundColor Yellow
            }
            $mm = (Read-Host -Prompt '  Enter Major.Minor version to target (e.g. 6.0 or 8.0)').Trim()
            if ($mm -notmatch '^\d+\.\d+$') {
                Write-Host '  Invalid Major.Minor format.' -ForegroundColor Red
                return $null
            }

            $matchingItems = @($seolItems | Where-Object { $_.MajorMinor -eq $mm })
            $matchingRuntimes = @($matchingItems | Where-Object { $_.Workload -eq 'Microsoft.NETCore.App' } | Select-Object -ExpandProperty Version -Unique)
            $matchingAspNet   = @($matchingItems | Where-Object { $_.Workload -in @('Microsoft.AspNetCore.App', 'Microsoft.AspNetCore.All') } | Select-Object -ExpandProperty Version -Unique)
            $matchingHosting  = @($matchingItems | Where-Object { $_.Type -eq 'HostingBundle' } | Select-Object -ExpandProperty Version -Unique)
            $matchingSdks     = @($matchingItems | Where-Object { $_.Type -eq 'SDK' } | Select-Object -ExpandProperty Version -Unique)

            if ($matchingRuntimes.Count -gt 0) {
                $commandSets.Add([PSCustomObject]@{
                    Label = "--runtime $($matchingRuntimes -join ' ') $($archFilter -join ' ')"
                    Args  = @('--runtime') + $matchingRuntimes + $archFilter
                })
            }
            if ($matchingAspNet.Count -gt 0) {
                $commandSets.Add([PSCustomObject]@{
                    Label = "--aspnet-runtime $($matchingAspNet -join ' ') $($archFilter -join ' ')"
                    Args  = @('--aspnet-runtime') + $matchingAspNet + $archFilter
                })
            }
            if ($matchingHosting.Count -gt 0) {
                $commandSets.Add([PSCustomObject]@{
                    Label = "--hosting-bundle $($matchingHosting -join ' ') $($archFilter -join ' ')"
                    Args  = @('--hosting-bundle') + $matchingHosting + $archFilter
                })
            }
            if ($matchingSdks.Count -gt 0) {
                $commandSets.Add([PSCustomObject]@{
                    Label = "--sdk $($matchingSdks -join ' ') $($archFilter -join ' ')"
                    Args  = @('--sdk') + $matchingSdks + $archFilter
                })
            }

            if ($commandSets.Count -eq 0) {
                Write-Host ("  No dotnet-core-uninstall-eligible components found for {0} (check MSI fallback option for WindowsDesktop runtimes)." -f $mm) -ForegroundColor Yellow
            }
            $targetedMajors = @($mm)
            $targetedWorkloads = @('Microsoft.NETCore.App', 'Microsoft.AspNetCore.App', 'Microsoft.AspNetCore.All', 'Microsoft.WindowsDesktop.App', 'SDK')
        }
        '4' {
            Write-Host '    [a] --runtime (Microsoft.NETCore.App)'
            Write-Host '    [b] --aspnet-runtime (Microsoft.AspNetCore.App)'
            Write-Host '    [c] --hosting-bundle (IIS Hosting Bundles)'
            Write-Host '    [d] --sdk (.NET SDKs)'
            $wChoice = (Read-Host -Prompt '  Select workload').Trim().ToLowerInvariant()
            $wMap = @{
                'a' = @{ Flag = '--runtime';        Wl = 'Microsoft.NETCore.App' }
                'b' = @{ Flag = '--aspnet-runtime'; Wl = 'Microsoft.AspNetCore.App' }
                'c' = @{ Flag = '--hosting-bundle'; Wl = 'Microsoft.AspNetCore.Hosting' }
                'd' = @{ Flag = '--sdk';            Wl = 'SDK' }
            }
            if (-not $wMap.ContainsKey($wChoice)) {
                Write-Host '  Invalid workload selection.' -ForegroundColor Red
                return $null
            }
            $sel = $wMap[$wChoice]
            $commandSets.Add([PSCustomObject]@{
                Label = "$($sel.Flag) --all-below 10.0.0 $($archFilter -join ' ')"
                Args  = @($sel.Flag, '--all-below', '10.0.0') + $archFilter
            })
            $targetedMajors = $seolMajors
            $targetedWorkloads = @($sel.Wl)
        }
        default {
            Write-Host '  Invalid selection.' -ForegroundColor Red
            return $null
        }
    }

    return [PSCustomObject]@{
        CommandSets       = @($commandSets.ToArray())
        TargetedMajors    = $targetedMajors
        TargetedWorkloads = $targetedWorkloads
        ArchFilter        = $archFilter
    }
}

function Invoke-DotNetUninstallPreview {
    <#
    .SYNOPSIS
        Runs dotnet-core-uninstall list and whatif without making any system changes.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$InventoryItems
    )

    Write-SectionHeader -Title 'Preview Uninstallation (Dry Run)'

    $toolPath = Get-UninstallToolPath
    if ([string]::IsNullOrWhiteSpace($toolPath)) {
        Write-Host '  dotnet-core-uninstall is not installed. Run Menu [2] first to install the MSI.' -ForegroundColor Yellow
        return
    }

    Write-Host '  --- dotnet-core-uninstall list ---' -ForegroundColor Cyan
    & $toolPath list

    if (Confirm-UserAction -PromptMessage 'Run dotnet-core-uninstall whatif against specific SEoL targets?') {
        $target = Get-UninstallTargetArguments -InventoryItems $InventoryItems
        if ($null -eq $target -or $target.CommandSets.Count -eq 0) { return }

        foreach ($cmdSet in $target.CommandSets) {
            Write-Host ''
            Write-Host ("  --- Preview: dotnet-core-uninstall whatif {0} ---" -f $cmdSet.Label) -ForegroundColor Yellow
            $fullArgs = @('whatif') + $cmdSet.Args
            & $toolPath @fullArgs
        }
    }
}

function Show-NativeMsiUninstallFallback {
    <#
    .SYNOPSIS
        Displays (and optionally executes with per-item confirmation) native msiexec /x and
        Burn bundle uninstall commands for SEoL items not handled by dotnet-core-uninstall
        (such as Windows Desktop Runtimes or orphaned MSIs).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$InventoryItems,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$RegistryEntries,

        [Parameter(Mandatory = $true)]
        [hashtable]$LifecycleCycles,

        [Parameter(Mandatory = $true)]
        [bool]$IsElevated,

        [Parameter(Mandatory = $true)]
        [bool]$IsDryRun,

        [Parameter(Mandatory = $false)]
        [switch]$AllowInteractiveRun
    )

    # Identify SEoL Registry entries with actionable uninstall commands (especially WindowsDesktop & non-system bundles)
    $seolRegCandidates = New-Object System.Collections.Generic.List[object]
    $seenNames = @{}

    foreach ($reg in $RegistryEntries) {
        if ($reg.IsSystemComponent) { continue }
        if ([string]::IsNullOrWhiteSpace($reg.NativeUninstallCmd)) { continue }
        $lc = Resolve-LifecycleInfo -VersionString $reg.Version -LifecycleCycles $LifecycleCycles
        if (-not $lc.IsEol) { continue }

        $key = ($reg.DisplayName + '|' + $reg.Architecture).ToLowerInvariant()
        if ($seenNames.ContainsKey($key)) { continue }
        $seenNames[$key] = $true

        $seolRegCandidates.Add($reg)
    }

    if ($seolRegCandidates.Count -eq 0) {
        Write-Host '  No standalone SEoL MSI/Bundle uninstall entries found in the Registry.' -ForegroundColor Green
        return
    }

    Write-Host ''
    Write-Host '  --- Native MSI / Bundle Uninstall Commands (Windows Desktop Runtimes / Orphans) ---' -ForegroundColor Cyan
    Write-Host '  Note: dotnet-core-uninstall does not remove standalone Windows Desktop Runtimes or' -ForegroundColor Gray
    Write-Host '  Visual Studio-managed bundles. Use the native commands below if items remain:' -ForegroundColor Gray
    Write-Host ''

    $idx = 1
    foreach ($c in $seolRegCandidates) {
        Write-Host ("  [{0}] {1} ({2})" -f $idx, $c.DisplayName, $c.Architecture) -ForegroundColor Yellow
        Write-Host ("      Command : {0}" -f $c.NativeUninstallCmd) -ForegroundColor White
        $idx++
    }

    if ($AllowInteractiveRun -and $IsElevated -and (-not $IsDryRun)) {
        Write-Host ''
        $sel = (Read-Host -Prompt '  Enter item number to run its native uninstaller (or press Enter to skip)').Trim()
        $num = 0
        if ([int]::TryParse($sel, [ref]$num) -and $num -ge 1 -and $num -le $seolRegCandidates.Count) {
            $chosen = $seolRegCandidates[$num - 1]
            if (Confirm-UserAction -PromptMessage ("Execute native uninstaller for '{0}'?" -f $chosen.DisplayName)) {
                Write-Host ("  Running: {0}" -f $chosen.NativeUninstallCmd) -ForegroundColor Cyan
                $proc = Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', $chosen.NativeUninstallCmd) -Wait -PassThru
                Write-Host ("  Completed with exit code: {0}" -f $proc.ExitCode) -ForegroundColor $(if ($proc.ExitCode -in @(0, 3010)) { 'Green' } else { 'Yellow' })
            }
        }
    }
}

function Invoke-DotNetUninstall {
    <#
    .SYNOPSIS
        Safely uninstalls selected SEoL .NET versions using dotnet-core-uninstall with
        explicit breaking-app impact warnings and MSI/Bundle fallback guidance.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$InventoryItems,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$RegistryEntries,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$CompatibilityResults,

        [Parameter(Mandatory = $true)]
        [hashtable]$LifecycleCycles,

        [Parameter(Mandatory = $true)]
        [bool]$IsElevated,

        [Parameter(Mandatory = $true)]
        [bool]$IsDryRun
    )

    Write-SectionHeader -Title 'Uninstall Out-of-Date (SEoL) .NET Versions'

    if (-not $IsElevated) {
        Write-Host '  [AUDIT MODE] Uninstallation is disabled without Administrator elevation.' -ForegroundColor Red
        Write-Host '  Relaunch PowerShell as Administrator to uninstall SEoL runtimes/SDKs.' -ForegroundColor Gray
        Show-NativeMsiUninstallFallback -InventoryItems $InventoryItems -RegistryEntries $RegistryEntries -LifecycleCycles $LifecycleCycles -IsElevated $false -IsDryRun $true
        return $false
    }

    $seolItems = @($InventoryItems | Where-Object { $_.Status -eq 'SEoL' })
    if ($seolItems.Count -eq 0) {
        Write-Host '  No SEoL .NET versions were detected. Nothing to uninstall.' -ForegroundColor Green
        return $false
    }

    Write-Host '  Choose uninstall method:' -ForegroundColor Cyan
    Write-Host '    [1] Use dotnet-core-uninstall (Runtimes, ASP.NET Core, Hosting Bundles, SDKs)'
    Write-Host '    [2] Native MSI / Burn Bundle Uninstaller (Windows Desktop Runtimes & Orphans)'
    Write-Host '    [0] Cancel'

    $mode = (Read-Host -Prompt '  Select method').Trim()
    if ($mode -eq '0' -or [string]::IsNullOrWhiteSpace($mode)) { return $false }

    if ($mode -eq '2') {
        $breakingApps = @($CompatibilityResults | Where-Object { $_.Group -eq 'Will Break (Action Required)' } | Group-Object -Property AppName | Sort-Object -Property Name)
        if ($breakingApps.Count -gt 0) {
            Write-Host ''
            Write-Host '  !!! BREAKING IMPACT WARNING !!!' -ForegroundColor Red
            Write-Host ("  The following {0} application(s) are marked WILL BREAK if their required SEoL runtime is removed:" -f $breakingApps.Count) -ForegroundColor Red
            foreach ($bg in $breakingApps) {
                $reqs = (@($bg.Group | ForEach-Object { "{0} {1} ({2})" -f (Get-ShortFrameworkName -FrameworkName $_.Framework), $_.TargetMajorMinor, $_.Architecture } | Select-Object -Unique | Sort-Object) -join ', ')
                Write-Host ("    - {0} -> requires {1}" -f $bg.Name, $reqs) -ForegroundColor Yellow
            }
        }
        Show-NativeMsiUninstallFallback -InventoryItems $InventoryItems -RegistryEntries $RegistryEntries -LifecycleCycles $LifecycleCycles -IsElevated $IsElevated -IsDryRun $IsDryRun -AllowInteractiveRun
        return (-not $IsDryRun)
    }

    $toolPath = Get-UninstallToolPath
    if ([string]::IsNullOrWhiteSpace($toolPath)) {
        Write-Host '  dotnet-core-uninstall is not installed. Run Menu [2] first to install its MSI.' -ForegroundColor Yellow
        return $false
    }

    $target = Get-UninstallTargetArguments -InventoryItems $InventoryItems
    if ($null -eq $target -or $target.CommandSets.Count -eq 0) { return $false }

    # Cross-reference targeted versions/workloads against WILL BREAK applications
    $affectedBreaking = @($CompatibilityResults | Where-Object {
        $_.Group -eq 'Will Break (Action Required)' -and
        ($target.TargetedMajors -contains $_.TargetMajorMinor) -and
        ($target.TargetedWorkloads -contains $_.Framework -or $target.TargetedWorkloads -contains 'Microsoft.NETCore.App')
    })

    if ($affectedBreaking.Count -gt 0) {
        $affectedGroups = @($affectedBreaking | Group-Object -Property AppName | Sort-Object -Property Name)
        Write-Host ''
        Write-Host '  ==========================================================================' -ForegroundColor Red
        Write-Host ("  !!! WARNING: {0} DEPENDENT APPLICATION(S) WILL BREAK IF YOU PROCEED !!!" -f $affectedGroups.Count) -ForegroundColor Red
        Write-Host '  ==========================================================================' -ForegroundColor Red
        foreach ($ag in $affectedGroups) {
            $reqs = (@($ag.Group | ForEach-Object { "{0} {1} ({2}, {3})" -f (Get-ShortFrameworkName -FrameworkName $_.Framework), $_.TargetMajorMinor, $_.Architecture, $_.RollForward } | Select-Object -Unique | Sort-Object) -join ', ')
            $rootDir = Get-CommonDirectoryRoot -Directories @($ag.Group | Select-Object -ExpandProperty AppDirectory)
            Write-Host ("    - {0}" -f $ag.Name) -ForegroundColor Yellow
            Write-Host ("      Requires : {0}" -f $reqs) -ForegroundColor Gray
            Write-Host ("      Folder   : {0}" -f $rootDir) -ForegroundColor DarkGray
        }
        Write-Host ''
    }

    # Always show a whatif preview before asking for confirmation
    Write-Host '  Running dry-run preview (whatif) for selected target(s)...' -ForegroundColor Cyan
    foreach ($cmdSet in $target.CommandSets) {
        Write-Host ("  > dotnet-core-uninstall whatif {0}" -f $cmdSet.Label) -ForegroundColor Yellow
        $whatIfArgs = @('whatif') + $cmdSet.Args
        & $toolPath @whatIfArgs
    }

    if ($IsDryRun) {
        Write-Host ''
        Write-Host '  [DRY-RUN] Preview completed. No versions were uninstalled.' -ForegroundColor Yellow
        return $false
    }

    Write-Host ''
    $confirmMsg = if ($affectedBreaking.Count -gt 0) {
        'WARNING: Breaking apps detected! Are you SURE you want to permanently uninstall these SEoL version(s)?'
    }
    else {
        'Proceed with uninstalling the listed SEoL .NET version(s)?'
    }

    if (-not (Confirm-UserAction -PromptMessage $confirmMsg)) {
        Write-Host '  Uninstallation cancelled by user.' -ForegroundColor Yellow
        return $false
    }

    foreach ($cmdSet in $target.CommandSets) {
        Write-Host ("  Executing: dotnet-core-uninstall remove {0} --yes" -f $cmdSet.Label) -ForegroundColor Cyan
        $removeArgs = @('remove') + $cmdSet.Args + @('--yes')
        & $toolPath @removeArgs
    }

    # Always display fallback commands for WindowsDesktop / MSI items dotnet-core-uninstall skips
    Show-NativeMsiUninstallFallback -InventoryItems $InventoryItems -RegistryEntries $RegistryEntries -LifecycleCycles $LifecycleCycles -IsElevated $IsElevated -IsDryRun $IsDryRun
    return $true
}

function Get-OfficialDotNetInstallerInfo {
    <#
    .SYNOPSIS
        Queries Microsoft's official release-metadata JSON to resolve the latest Windows installer
        URL and SHA-512 checksum for a given .NET channel, workload, and architecture.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('10.0', '11.0')]
        [string]$Channel,

        [Parameter(Mandatory = $true)]
        [ValidateSet('Runtime', 'AspNetCore', 'WindowsDesktop', 'HostingBundle', 'SDK')]
        [string]$Workload,

        [Parameter(Mandatory = $true)]
        [ValidateSet('x64', 'x86', 'arm64')]
        [string]$Architecture
    )

    Enable-Tls12
    $metaUrl = "https://builds.dotnet.microsoft.com/dotnet/release-metadata/$Channel/releases.json"
    $meta = Invoke-RestMethod -Uri $metaUrl -Method Get -TimeoutSec 20 -Headers @{ 'User-Agent' = "Audit-And-Remediate-DotNet/$($script:ScriptVersion)" } -ErrorAction Stop

    $latestRelease = @($meta.releases | Select-Object -First 1)
    if ($latestRelease.Count -eq 0) {
        throw "No releases found in Microsoft metadata for channel $Channel."
    }
    $rel = $latestRelease[0]

    $nodeName = switch ($Workload) {
        'Runtime'        { 'runtime' }
        'AspNetCore'     { 'aspnetcore-runtime' }
        'WindowsDesktop' { 'windowsdesktop' }
        'HostingBundle'  { 'aspnetcore-runtime' }
        'SDK'            { 'sdk' }
    }

    $node = Get-JsonPropertyValue -Object $rel -PropertyName $nodeName
    if ($null -eq $node) {
        throw "Workload node '$nodeName' not found in release metadata for channel $Channel."
    }

    $files = @(Get-JsonPropertyValue -Object $node -PropertyName 'files')
    $rid = "win-$Architecture"
    $selectedFile = $null

    if ($Workload -eq 'HostingBundle') {
        $selectedFile = @($files | Where-Object {
            ([string]$_.name) -match 'dotnet-hosting-.*-win\.exe$'
        } | Select-Object -First 1)
    }
    elseif ($Workload -eq 'SDK') {
        # Prefer .msi if available, otherwise official .exe MSI-bundle installer
        $selectedFile = @($files | Where-Object {
            ([string]$_.rid) -eq $rid -and ([string]$_.name) -like '*.msi'
        } | Select-Object -First 1)
        if ($selectedFile.Count -eq 0) {
            $selectedFile = @($files | Where-Object {
                ([string]$_.rid) -eq $rid -and ([string]$_.name) -like '*.exe'
            } | Select-Object -First 1)
        }
    }
    else {
        # For Runtime / AspNetCore / WindowsDesktop, Microsoft's official Windows installers are
        # chained MSI-bundle .exe packages (e.g. windowsdesktop-runtime-10.0.x-win-x64.exe)
        # which include hostfxr/base runtime MSIs cleanly.
        $selectedFile = @($files | Where-Object {
            ([string]$_.rid) -eq $rid -and ([string]$_.name) -like '*.exe' -and ([string]$_.name) -notlike '*hosting*'
        } | Select-Object -First 1)
        if ($selectedFile.Count -eq 0) {
            $selectedFile = @($files | Where-Object {
                ([string]$_.rid) -eq $rid -and ([string]$_.name) -like '*.msi'
            } | Select-Object -First 1)
        }
    }

    if ($null -eq $selectedFile -or $selectedFile.Count -eq 0) {
        throw "No Windows installer found in channel $Channel for $Workload ($Architecture)."
    }

    $fileObj = $selectedFile[0]
    return [PSCustomObject]@{
        Channel   = $Channel
        Workload  = $Workload
        Version   = [string](Get-JsonPropertyValue -Object $node -PropertyName 'version')
        FileName  = [string](Get-JsonPropertyValue -Object $fileObj -PropertyName 'name')
        Url       = [string](Get-JsonPropertyValue -Object $fileObj -PropertyName 'url')
        Sha512    = [string](Get-JsonPropertyValue -Object $fileObj -PropertyName 'hash')
    }
}

function Install-SupportedDotNet {
    <#
    .SYNOPSIS
        Installs supported .NET 10 LTS or .NET 11 STS workloads using official Microsoft Windows
        MSI/bundle installers resolved from Microsoft release metadata (with SHA-512 verification),
        without relying on winget. Includes local installer and dotnet-install.ps1 fallback.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [bool]$IsElevated,

        [Parameter(Mandatory = $true)]
        [bool]$IsDryRun
    )

    Write-SectionHeader -Title 'Install Supported .NET Versions (.NET 10 LTS / .NET 11 STS)'

    if (-not $IsElevated) {
        Write-Host '  [AUDIT MODE] Administrator privileges are required for system-wide .NET installation.' -ForegroundColor Red
        Write-Host '  Official download pages:' -ForegroundColor Gray
        Write-Host '    .NET 10 (LTS) : https://dotnet.microsoft.com/en-us/download/dotnet/10.0' -ForegroundColor Cyan
        Write-Host '    .NET 11 (STS) : https://dotnet.microsoft.com/en-us/download/dotnet/11.0' -ForegroundColor Cyan
        return $false
    }

    Write-Host '  Select .NET Version:' -ForegroundColor Cyan
    Write-Host '    [1] .NET 10 (LTS - Supported through 2028-11-14)'
    Write-Host '    [2] .NET 11 (STS - Supported through 2028-11-14)'
    Write-Host '    [0] Cancel'
    $vChoice = (Read-Host -Prompt '  Version choice').Trim()
    $channel = switch ($vChoice) {
        '1' { '10.0' }
        '2' { '11.0' }
        default { return $false }
    }

    Write-Host ''
    Write-Host '  Select Workload:' -ForegroundColor Cyan
    Write-Host '    [1] .NET Desktop Runtime   (Microsoft.WindowsDesktop.App + NETCore.App)'
    Write-Host '    [2] ASP.NET Core Runtime   (Microsoft.AspNetCore.App + NETCore.App)'
    Write-Host '    [3] .NET Runtime           (Microsoft.NETCore.App only)'
    Write-Host '    [4] ASP.NET Hosting Bundle (IIS Module + x64 & x86 ASP.NET Core Runtimes)'
    Write-Host '    [5] .NET SDK               (CLI, compilers, and matching runtimes)'
    Write-Host '    [0] Cancel'
    $wChoice = (Read-Host -Prompt '  Workload choice').Trim()
    $workload = switch ($wChoice) {
        '1' { 'WindowsDesktop' }
        '2' { 'AspNetCore' }
        '3' { 'Runtime' }
        '4' { 'HostingBundle' }
        '5' { 'SDK' }
        default { return $false }
    }

    $arch = 'x64'
    if ($workload -ne 'HostingBundle') {
        Write-Host ''
        Write-Host '  Select Architecture:' -ForegroundColor Cyan
        Write-Host '    [1] x64 (default)'
        Write-Host '    [2] x86'
        Write-Host '    [3] arm64'
        $aChoice = (Read-Host -Prompt '  Architecture choice').Trim()
        $arch = switch ($aChoice) {
            '2' { 'x86' }
            '3' { 'arm64' }
            default { 'x64' }
        }
    }

    Write-Host ''
    Write-Host ("  Resolving official Microsoft installer for .NET {0} {1} ({2})..." -f $channel, $workload, $arch) -ForegroundColor Cyan

    $installerInfo = $null
    $localInstallerPath = ''
    $cleanupTempFile = $false

    try {
        $installerInfo = Get-OfficialDotNetInstallerInfo -Channel $channel -Workload $workload -Architecture $arch
        Write-Host ("  Found official release : {0}" -f $installerInfo.Version) -ForegroundColor Green
        Write-Host ("  Installer package      : {0}" -f $installerInfo.FileName) -ForegroundColor White
        Write-Host ("  Download URL           : {0}" -f $installerInfo.Url) -ForegroundColor DarkGray
    }
    catch {
        Write-Host ("  [WARNING] Could not query Microsoft release metadata: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
        Write-Host ("  Manual download URL: https://dotnet.microsoft.com/en-us/download/dotnet/{0}" -f $channel) -ForegroundColor Cyan
        Write-Host '  Fallback options:' -ForegroundColor Gray
        Write-Host '    [1] Provide a local .msi or .exe installer file path'
        Write-Host '    [2] Run Microsoft dotnet-install.ps1 script (https://dot.net/v1/dotnet-install.ps1)'
        Write-Host '    [0] Cancel'
        $fbChoice = (Read-Host -Prompt '  Fallback choice').Trim()

        if ($fbChoice -eq '1') {
            $manualPath = (Read-Host -Prompt '  Enter full path to local .msi or .exe installer').Trim().Trim('"')
            if (-not (Test-Path -LiteralPath $manualPath -PathType Leaf)) {
                Write-Host ("  [ERROR] File not found: {0}" -f $manualPath) -ForegroundColor Red
                return $false
            }
            $localInstallerPath = $manualPath
        }
        elseif ($fbChoice -eq '2') {
            if ($IsDryRun) {
                Write-Host ("  [DRY-RUN] Would download https://dot.net/v1/dotnet-install.ps1 and install channel {0} ({1}, {2})." -f $channel, $workload, $arch) -ForegroundColor Yellow
                return $false
            }
            if (-not (Confirm-UserAction -PromptMessage ("Download and run dotnet-install.ps1 for .NET {0} {1} ({2})?" -f $channel, $workload, $arch))) {
                return $false
            }
            $installScript = Join-Path -Path $env:TEMP -ChildPath 'dotnet-install.ps1'
            try {
                Invoke-WebDownloadWithProgress -Uri 'https://dot.net/v1/dotnet-install.ps1' -OutFile $installScript
                $installDir = if ($arch -eq 'x86') { 'C:\Program Files (x86)\dotnet' } else { 'C:\Program Files\dotnet' }
                $scriptArgs = @{
                    Channel      = $channel
                    Architecture = $arch
                    InstallDir   = $installDir
                }
                switch ($workload) {
                    'Runtime'        { $scriptArgs['Runtime'] = 'dotnet' }
                    'AspNetCore'     { $scriptArgs['Runtime'] = 'aspnetcore' }
                    'WindowsDesktop' { $scriptArgs['Runtime'] = 'windowsdesktop' }
                    'HostingBundle'  { $scriptArgs['Runtime'] = 'aspnetcore' }
                }
                & $installScript @scriptArgs
                Write-Host '  [OK] dotnet-install.ps1 completed.' -ForegroundColor Green
                return $true
            }
            catch {
                Write-Host ("  [ERROR] dotnet-install.ps1 failed: {0}" -f $_.Exception.Message) -ForegroundColor Red
                return $false
            }
            finally {
                Remove-Item -LiteralPath $installScript -Force -ErrorAction SilentlyContinue
            }
        }
        else {
            return $false
        }
    }

    if ($IsDryRun) {
        $targetDesc = if ($null -ne $installerInfo) { $installerInfo.FileName } else { $localInstallerPath }
        Write-Host ("  [DRY-RUN] Would download/verify and silently install: {0}" -f $targetDesc) -ForegroundColor Yellow
        return $false
    }

    $promptText = if ($null -ne $installerInfo) {
        "Download, SHA-512 verify, and silently install $($installerInfo.FileName)?"
    }
    else {
        "Silently install local package '$localInstallerPath'?"
    }

    if (-not (Confirm-UserAction -PromptMessage $promptText)) {
        Write-Host '  Installation cancelled by user.' -ForegroundColor Yellow
        return $false
    }

    try {
        if ($null -ne $installerInfo) {
            $localInstallerPath = Join-Path -Path $env:TEMP -ChildPath $installerInfo.FileName
            $cleanupTempFile = $true
            Write-Host ("  Downloading {0}..." -f $installerInfo.FileName) -ForegroundColor Cyan
            Invoke-WebDownloadWithProgress -Uri $installerInfo.Url -OutFile $localInstallerPath

            # Verify SHA-512 integrity against Microsoft release metadata
            if (-not [string]::IsNullOrWhiteSpace($installerInfo.Sha512)) {
                Write-Host '  Verifying SHA-512 checksum...' -ForegroundColor Cyan
                $actualHash = (Get-FileHash -LiteralPath $localInstallerPath -Algorithm SHA512).Hash
                if ($actualHash -ine $installerInfo.Sha512.Trim()) {
                    throw "SHA-512 checksum mismatch! Expected $($installerInfo.Sha512), got $actualHash. Aborting install."
                }
                Write-Host '  [OK] SHA-512 checksum verified.' -ForegroundColor Green
            }
        }

        $ext = [System.IO.Path]::GetExtension($localInstallerPath).ToLowerInvariant()
        $logPath = Join-Path -Path $env:TEMP -ChildPath ("dotnet-install-{0}-{1}.log" -f $channel, (Get-Date -Format 'yyyyMMdd-HHmmss'))
        Write-Host ("  Running silent installer (Log: {0})..." -f $logPath) -ForegroundColor Cyan

        if ($ext -eq '.msi') {
            $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/i', "`"$localInstallerPath`"", '/qn', '/norestart', '/L*v', "`"$logPath`"") -Wait -PassThru
        }
        else {
            # Microsoft WiX Burn MSI-bundle .exe installer
            $proc = Start-Process -FilePath $localInstallerPath -ArgumentList @('/install', '/quiet', '/norestart', '/log', "`"$logPath`"") -Wait -PassThru
        }

        if ($proc.ExitCode -eq 0 -or $proc.ExitCode -eq 3010) {
            Write-Host ("  [OK] Installation succeeded (ExitCode: {0})." -f $proc.ExitCode) -ForegroundColor Green
            if ($proc.ExitCode -eq 3010) {
                Write-Host '  [NOTE] A reboot is recommended to finish registration.' -ForegroundColor Yellow
            }
            return $true
        }
        else {
            Write-Host ("  [ERROR] Installer exited with code {0}. Inspect log: {1}" -f $proc.ExitCode, $logPath) -ForegroundColor Red
            return $false
        }
    }
    catch {
        Write-Host ("  [ERROR] Installation failed: {0}" -f $_.Exception.Message) -ForegroundColor Red
        return $false
    }
    finally {
        if ($cleanupTempFile -and -not [string]::IsNullOrWhiteSpace($localInstallerPath) -and (Test-Path -LiteralPath $localInstallerPath)) {
            Remove-Item -LiteralPath $localInstallerPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Invoke-RemediationMenu {
    <#
    .SYNOPSIS
        Presents the interactive CLI remediation menu after Phase 1 and Phase 2 auditing.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$AuditState,

        [Parameter(Mandatory = $true)]
        [bool]$IsElevated,

        [Parameter(Mandatory = $true)]
        [bool]$IsDryRun,

        [Parameter(Mandatory = $false)]
        [string[]]$AdditionalScanPaths = @(),

        [Parameter(Mandatory = $false)]
        [switch]$SkipAppScan
    )

    while ($true) {
        $modeBanner = if ($IsDryRun) {
            'DRY-RUN MODE (Preview Only)'
        }
        elseif ($IsElevated) {
            'ELEVATED (Full Remediation Enabled)'
        }
        else {
            'AUDIT MODE (Read-Only - Run as Administrator for Install/Uninstall)'
        }

        Write-SectionHeader -Title 'PHASE 3: Interactive Remediation Menu'
        Write-Host ("  Mode: {0}" -f $modeBanner) -ForegroundColor $(if ($IsElevated -and -not $IsDryRun) { 'Green' } else { 'Yellow' })
        Write-Host ''
        Write-Host '  [1] Export full audit report (CSV, TXT, JSON & HTML -> C:\TG\DotNetAudit)'
        Write-Host '  [2] Bootstrap / Check .NET Uninstall Tool (dotnet-core-uninstall MSI)'
        Write-Host '  [3] Preview Uninstallation (Dry Run / whatif)'
        Write-Host '  [4] Uninstall Out-of-Date (SEoL) Versions' -ForegroundColor $(if ($IsElevated) { 'White' } else { 'DarkGray' })
        Write-Host '  [5] Install Supported .NET Versions (.NET 10 LTS / .NET 11 STS via MSI/Official Installer)' -ForegroundColor $(if ($IsElevated) { 'White' } else { 'DarkGray' })
        Write-Host '  [R] Re-run Audit Scan (Refresh inventory & dependency status)'
        Write-Host '  [Q] Quit without making further changes'
        Write-Host ''

        $selection = (Read-Host -Prompt '  Select an option').Trim().ToUpperInvariant()

        switch ($selection) {
            '1' {
                $outDir = Join-Path -Path $script:DefaultReportDir -ChildPath ("{0}_{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmmss'))
                try {
                    $written = Export-DotNetAuditReport -OutputPath $outDir -InventoryItems $AuditState.Inventory.Items -CompatibilityResults $AuditState.Compatibility -LifecycleSource $AuditState.Lifecycle.Source
                    Write-Host ("  [OK] Exported all reports to: {0}" -f $outDir) -ForegroundColor Green
                    foreach ($f in $written) {
                        Write-Host ("       - {0}" -f (Split-Path -Path $f -Leaf)) -ForegroundColor White
                    }
                }
                catch {
                    Write-Host ("  [ERROR] Export failed: {0}" -f $_.Exception.Message) -ForegroundColor Red
                }
            }
            '2' {
                [void](Install-DotNetUninstallTool -IsElevated $IsElevated -IsDryRun $IsDryRun)
            }
            '3' {
                Invoke-DotNetUninstallPreview -InventoryItems $AuditState.Inventory.Items
            }
            '4' {
                $changed = Invoke-DotNetUninstall `
                    -InventoryItems $AuditState.Inventory.Items `
                    -RegistryEntries $AuditState.Inventory.RegistryEntries `
                    -CompatibilityResults $AuditState.Compatibility `
                    -LifecycleCycles $AuditState.Lifecycle.Cycles `
                    -IsElevated $IsElevated `
                    -IsDryRun $IsDryRun

                if ($changed) {
                    Write-Host '  Refreshing installed .NET inventory...' -ForegroundColor Cyan
                    $AuditState.Inventory = Get-InstalledDotNet -LifecycleCycles $AuditState.Lifecycle.Cycles
                    $AuditState.Compatibility = @(Test-UpgradeCompatibility -DependentApps $AuditState.DependentApps -InstalledDotNet $AuditState.Inventory.Items -LifecycleCycles $AuditState.Lifecycle.Cycles)
                    Show-DotNetInventoryTable -InventoryItems $AuditState.Inventory.Items -LifecycleSource $AuditState.Lifecycle.Source
                }
            }
            '5' {
                $installed = Install-SupportedDotNet -IsElevated $IsElevated -IsDryRun $IsDryRun
                if ($installed) {
                    Write-Host '  Refreshing installed .NET inventory...' -ForegroundColor Cyan
                    $AuditState.Inventory = Get-InstalledDotNet -LifecycleCycles $AuditState.Lifecycle.Cycles
                    $AuditState.Compatibility = @(Test-UpgradeCompatibility -DependentApps $AuditState.DependentApps -InstalledDotNet $AuditState.Inventory.Items -LifecycleCycles $AuditState.Lifecycle.Cycles)
                    Show-DotNetInventoryTable -InventoryItems $AuditState.Inventory.Items -LifecycleSource $AuditState.Lifecycle.Source
                }
            }
            'R' {
                Write-Host '  Re-running Phase 1 & Phase 2 audit scan...' -ForegroundColor Cyan
                $AuditState.Lifecycle = Get-DotNetLifecycle
                $AuditState.Inventory = Get-InstalledDotNet -LifecycleCycles $AuditState.Lifecycle.Cycles
                Show-DotNetInventoryTable -InventoryItems $AuditState.Inventory.Items -LifecycleSource $AuditState.Lifecycle.Source
                if (-not $SkipAppScan) {
                    $AuditState.DependentApps = @(Find-DotNetDependentApps -AdditionalPaths $AdditionalScanPaths)
                    $AuditState.Compatibility = @(Test-UpgradeCompatibility -DependentApps $AuditState.DependentApps -InstalledDotNet $AuditState.Inventory.Items -LifecycleCycles $AuditState.Lifecycle.Cycles)
                }
                Show-DependencyImpactReport -CompatibilityResults $AuditState.Compatibility -ScanSkipped:$SkipAppScan
            }
            'Q' {
                Write-Host '  Exiting .NET SEoL Auditor. No further changes were made.' -ForegroundColor Cyan
                return
            }
            default {
                Write-Host '  Invalid choice. Select 1-5, R, or Q.' -ForegroundColor Yellow
            }
        }
    }
}

# ==============================================================================
# Region: Main Execution Entrypoint
# ==============================================================================

function Invoke-Main {
    $isElevated = Test-IsAdministrator
    $isDryRun = ($DryRun.IsPresent -or [bool]$WhatIfPreference)

    Write-Host ''
    Write-Host '====================================================================================' -ForegroundColor Cyan
    Write-Host ("  Windows .NET / .NET Core SEoL Auditor & Remediation Tool  v{0}" -f $script:ScriptVersion) -ForegroundColor White
    Write-Host ("  Host: {0}  |  PowerShell: {1}" -f $env:COMPUTERNAME, $PSVersionTable.PSVersion.ToString()) -ForegroundColor Gray
    Write-Host '====================================================================================' -ForegroundColor Cyan

    if (-not $isElevated) {
        Write-Host '  [NOTICE] Running WITHOUT Administrator privileges -> Read-Only AUDIT MODE active.' -ForegroundColor Yellow
        Write-Host '           Phase 1 & 2 scans, report exports, and previews work normally.' -ForegroundColor Gray
        Write-Host '           Relaunch as Administrator to install or uninstall .NET versions.' -ForegroundColor Gray
    }
    if ($isDryRun) {
        Write-Host '  [NOTICE] DRY-RUN / WHATIF mode active -> All destructive actions will be simulated.' -ForegroundColor Yellow
    }

    # Phase 1: Lifecycle + Installed .NET Inventory
    Write-Host ''
    Write-Host '  [Phase 1] Retrieving .NET lifecycle metadata and scanning installed runtimes/SDKs...' -ForegroundColor Cyan
    $lifecycle = Get-DotNetLifecycle
    $inventory = Get-InstalledDotNet -LifecycleCycles $lifecycle.Cycles
    Show-DotNetInventoryTable -InventoryItems $inventory.Items -LifecycleSource $lifecycle.Source

    # Phase 2: Dependent Software Discovery & Compatibility Analysis
    $dependentApps = @()
    $compatibility = @()
    if (-not $SkipAppScan) {
        Write-Host ''
        Write-Host '  [Phase 2] Scanning installed software directories for *.runtimeconfig.json...' -ForegroundColor Cyan
        $dependentApps = @(Find-DotNetDependentApps -AdditionalPaths $AdditionalScanPaths)
        $compatibility = @(Test-UpgradeCompatibility -DependentApps $dependentApps -InstalledDotNet $inventory.Items -LifecycleCycles $lifecycle.Cycles)
    }
    Show-DependencyImpactReport -CompatibilityResults $compatibility -ScanSkipped:$SkipAppScan

    # Optional immediate report export
    if (-not [string]::IsNullOrWhiteSpace($ExportReport)) {
        try {
            $written = Export-DotNetAuditReport `
                -OutputPath $ExportReport `
                -InventoryItems $inventory.Items `
                -CompatibilityResults $compatibility `
                -LifecycleSource $lifecycle.Source
            Write-Host ''
            Write-Host '  [OK] Audit report exported:' -ForegroundColor Green
            foreach ($f in $written) {
                Write-Host ("       {0}" -f $f) -ForegroundColor White
            }
        }
        catch {
            Write-Host ("  [ERROR] Failed to export report to '{0}': {1}" -f $ExportReport, $_.Exception.Message) -ForegroundColor Red
        }
    }

    # Phase 3: Interactive Remediation Menu
    if (-not $NonInteractive) {
        $auditState = [PSCustomObject]@{
            Lifecycle     = $lifecycle
            Inventory     = $inventory
            DependentApps = $dependentApps
            Compatibility = $compatibility
        }
        Invoke-RemediationMenu `
            -AuditState $auditState `
            -IsElevated $isElevated `
            -IsDryRun $isDryRun `
            -AdditionalScanPaths $AdditionalScanPaths `
            -SkipAppScan:$SkipAppScan
    }
}

# Only execute main workflow when run directly (allows dot-sourcing for automated unit tests)
if ($MyInvocation.InvocationName -ne '.') {
    Invoke-Main
}
