<#
.SYNOPSIS
  OPTIONAL: audit the WSL Linux (Ubuntu) on this Windows computer.

.DESCRIPTION
  To audit Windows itself, you do NOT need this script - just run
      python -m sysaudit --gui        (or double-click SysAudit.bat)
  Use this launcher only when you also want to audit the Linux system that
  runs inside WSL (Windows Subsystem for Linux) on the same computer.
  It does everything for you from PowerShell:
    1. checks that WSL and a Linux distribution (e.g. Ubuntu) are installed
    2. finds this folder from inside Linux
    3. starts SysAudit as root inside WSL (no sudo password needed)
    4. opens the dashboard in your normal Windows browser

  The audited system is the WSL Linux on THIS computer (always in scope).

.EXAMPLE
  .\run-wsl.ps1                 # open the dashboard (GUI)
.EXAMPLE
  .\run-wsl.ps1 -Cli            # audit in the terminal instead
.EXAMPLE
  .\run-wsl.ps1 -Cli --list-checks
.EXAMPLE
  .\run-wsl.ps1 -Cli --compare last -v
.EXAMPLE
  .\run-wsl.ps1 -Cli --history
.EXAMPLE
  .\run-wsl.ps1 -Distro Ubuntu-24.04

.NOTES
  If PowerShell says "running scripts is disabled", start it like this:
    powershell -ExecutionPolicy Bypass -File .\run-wsl.ps1
#>
# No param() block on purpose: SysAudit options such as -c, -t, -v or -f must be passed
# through unchanged, and PowerShell would otherwise treat them as its own parameters.
$Cli = $false; $Distro = ""; $NoBrowser = $false
$SysAuditArgs = @()
for ($i = 0; $i -lt $args.Count; $i++) {
    $a = $args[$i]
    if ($a -is [array]) { $a = $a -join "," }   # PowerShell turns ssh,accounts into an array
    $a = "$a"
    if ($a -ieq "-Cli") { $Cli = $true }
    elseif ($a -ieq "-NoBrowser") { $NoBrowser = $true }
    elseif ($a -ieq "-Distro" -and $i + 1 -lt $args.Count) { $i++; $Distro = "$($args[$i])" }
    else { $SysAuditArgs += $a }
}

$ErrorActionPreference = "Continue"   # errors are handled with $LASTEXITCODE (Windows PowerShell 5.1 would
                                     # otherwise stop on any harmless stderr line from wsl.exe)
$env:WSL_UTF8 = "1"   # make wsl.exe print UTF-8 instead of UTF-16

function Write-Step($text) { Write-Host "[*] $text" -ForegroundColor Cyan }
function Write-Bad($text)  { Write-Host "[!] $text" -ForegroundColor Yellow }

function Get-WslDistros {
    # wsl -l -q lists installed distributions (older WSL prints UTF-16 with NUL characters)
    $raw = & wsl.exe -l -q 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $raw) { return @() }
    $names = @()
    foreach ($line in $raw) {
        $name = ($line -replace "`0", "").Trim()
        if ($name -and $name -notmatch '^docker-desktop') { $names += $name }
    }
    return $names
}

function Show-InstallHelp {
    Write-Host ""
    Write-Bad "WSL (the Linux system built into Windows) is not ready yet."
    Write-Host "  SysAudit audits Linux, so it needs WSL with Ubuntu. To install it:"
    Write-Host "    1. Open PowerShell as Administrator (right-click Start > Terminal (Admin))"
    Write-Host "    2. Run:   wsl --install -d Ubuntu"
    Write-Host "    3. Restart the computer, open 'Ubuntu' from the Start menu once and"
    Write-Host "       create a Linux username and password"
    Write-Host "    4. Run this launcher again"
    Write-Host ""
    $answer = Read-Host "Start the installation now? It opens an Administrator window (y/N)"
    if ($answer -match '^(y|yes)$') {
        Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoExit', '-Command', 'wsl --install -d Ubuntu'
        Write-Host "When the installation finishes, restart Windows and run this launcher again."
    }
    exit 1
}

# ---------------------------------------------------------------- 1. WSL ready?
if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) { Show-InstallHelp }
$distros = @(Get-WslDistros)
if ($distros.Count -eq 0) { Show-InstallHelp }

if (-not $Distro) {
    $ubuntu = @($distros | Where-Object { $_ -match '^Ubuntu' })
    if ($ubuntu.Count -gt 0) { $Distro = $ubuntu[0] } else { $Distro = $distros[0] }
} elseif ($distros -notcontains $Distro) {
    Write-Bad "Distribution '$Distro' is not installed. Installed: $($distros -join ', ')"
    exit 1
}
Write-Step "Using WSL distribution: $Distro"

# ---------------------------------------------------------------- 2. find this folder in Linux
$projectDir = $PSScriptRoot
if (-not $projectDir) { $projectDir = (Get-Location).Path }
if (-not (Test-Path (Join-Path (Join-Path $projectDir "sysaudit") "__main__.py"))) {
    Write-Bad "Cannot find the 'sysaudit' package next to this script ($projectDir)."
    Write-Host "  Keep run-wsl.ps1 in the project folder (the one with README.md)."
    exit 1
}
$linuxDir = (& wsl.exe -d $Distro -- wslpath -a "$projectDir" 2>$null | Select-Object -First 1)
if ($LASTEXITCODE -ne 0 -or -not $linuxDir) {
    Write-Bad "WSL could not open the folder $projectDir"
    exit 1
}
$linuxDir = ($linuxDir -replace "`0", "").Trim()
Write-Step "Project folder in Linux: $linuxDir"

# ---------------------------------------------------------------- 3. Python 3 inside WSL?
& wsl.exe -d $Distro -u root -- python3 --version *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Bad "Python 3 is not installed inside $Distro."
    Write-Host "  Install it with:  wsl -d $Distro -u root -- apt install -y python3"
    exit 1
}

# ---------------------------------------------------------------- 4. run SysAudit
# -u root  : run as root inside WSL so every check can run (no sudo prompt)
# --cd     : start in the project folder
# python -u: unbuffered output, so the dashboard link appears immediately
$base = @("-d", $Distro, "-u", "root", "--cd", $linuxDir, "--", "python3", "-u", "-m", "sysaudit")

if ($Cli) {
    Write-Step "Starting SysAudit in the terminal (Ctrl+C = kill switch)"
    & wsl.exe @base @SysAuditArgs
    exit $LASTEXITCODE
}

Write-Step "Starting the SysAudit dashboard (press Ctrl+C here, or 'Close GUI' in the browser, to stop)"
$opened = $false
& wsl.exe @base "--gui" "--no-browser" @SysAuditArgs 2>&1 | ForEach-Object {
    $line = "$_"
    Write-Host $line
    if (-not $opened -and $line -match 'http://127\.0\.0\.1:\d+/\?t=[A-Za-z0-9_\-]+') {
        $opened = $true
        if ($NoBrowser) {
            Write-Step "Open the link above in your browser."
        } else {
            Write-Step "Opening the dashboard in your Windows browser..."
            Start-Process $Matches[0]
        }
    }
}
exit $LASTEXITCODE
