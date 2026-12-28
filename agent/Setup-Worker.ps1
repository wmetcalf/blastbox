# Windows host for a Linux engine in a prepared WSL2 distribution.
[CmdletBinding()]
param(
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$')]
    [string]$Distribution = 'Ubuntu',
    [ValidateSet('connect', 'status', 'repair', 'rejoin')]
    [string]$Action = 'connect'
)
$ErrorActionPreference = 'Stop'
$Action = $Action.ToLowerInvariant()
$wsl = Join-Path $env:SystemRoot 'System32\wsl.exe'
if (!(Test-Path $wsl)) { throw 'Install the managed WSL 2 worker distribution first.' }
$base = @('--distribution', $Distribution, '--exec')
$kernel = & $wsl @base uname -r
if ($LASTEXITCODE -ne 0 -or "$kernel" -notmatch 'WSL2') { throw 'Choose an installed WSL 2 distribution.' }
$init = & $wsl @base cat /proc/1/comm
if ($LASTEXITCODE -ne 0 -or "$init" -ne 'systemd') { throw 'Enable systemd in the worker distribution first.' }
& $wsl --distribution $Distribution --cd $PSScriptRoot --exec /bin/bash ./setup-worker.command $Action
if ($LASTEXITCODE -ne 0) { throw "Worker $Action failed. See the checks above." }
if ($Action -eq 'status') { return }

# Windows can shut down WSL even when systemd has running services. Hold
# a session while this user is signed in, including after the next login.
$startup = [Environment]::GetFolderPath('Startup')
$path = Join-Path $startup "Blastbox worker ($Distribution).lnk"
$shell = New-Object -ComObject WScript.Shell
$link = $shell.CreateShortcut($path)
$arguments = "--distribution $Distribution --exec /usr/bin/sleep infinity"
if (Test-Path $path) {
    if ($link.TargetPath -ne $wsl -or $link.Arguments -ne $arguments) {
        throw 'An unrelated startup shortcut already exists. Left unchanged.'
    }
} else {
    $link.TargetPath = $wsl
    $link.Arguments = $arguments
    $link.WindowStyle = 7
    $link.Save()
}
$running = Get-CimInstance Win32_Process -Filter "Name='wsl.exe'" |
    Where-Object { $_.CommandLine -and $_.CommandLine.EndsWith(" $arguments") }
if (!$running) { Start-Process -WindowStyle Hidden -FilePath $wsl -ArgumentList $arguments }
