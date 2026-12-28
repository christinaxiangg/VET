<#
.SYNOPSIS
One-time setup for vet on Windows: create .venv, install the CLI and desktop GUI,
and smoke-test the installation.

.DESCRIPTION
Run from anywhere in the repository:
  powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\setup.ps1

Options:
  -AddToPath      Add .venv\Scripts to your user PATH (new terminals pick it up).
  -Reinstall      Re-run the hash-pinned dependency install and editable vet install even if vet is already importable.
  -Recreate       Delete and rebuild .venv from scratch.
  -SkipSmokeTest  Skip the post-install offline self-checks.
#>
[CmdletBinding()]
param(
    [switch]$AddToPath,
    [switch]$Reinstall,
    [switch]$Recreate,
    [switch]$SkipSmokeTest
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$VenvDir = Join-Path $RepoRoot ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$VenvVet = Join-Path $VenvDir "Scripts\vet.exe"
$VenvVetGui = Join-Path $VenvDir "Scripts\vet-gui.exe"

function Write-Step {
    param([string]$Message)
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Fail {
    param([string]$Message)
    Write-Host "Error: $Message" -ForegroundColor Red
    exit 1
}

function Invoke-NativeQuiet {
    # Run a native command with all output (including stderr) discarded and
    # return its exit code. In Windows PowerShell 5.1 stderr from a native
    # command becomes an error record when redirected, so temporarily relax
    # $ErrorActionPreference while probing.
    param([string]$FilePath, [string[]]$Arguments = @())
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $FilePath @Arguments *> $null
        return $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previous
    }
}

function Add-UserPathEntry {
    # Add a directory to the user PATH while preserving the registry value kind.
    param([string]$Directory)
    $normalized = $Directory.TrimEnd("\")
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
    if ($null -eq $key) {
        throw "Cannot open HKCU\Environment."
    }
    try {
        $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        $raw = ""
        try {
            $kind = $key.GetValueKind("Path")
            $raw = [string]$key.GetValue(
                "Path",
                "",
                [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
            )
        }
        catch [System.IO.IOException] {
            # The user Path value does not exist yet; create it.
        }

        $entries = @($raw -split ";" | Where-Object { $_ -and $_.Trim() })
        foreach ($entry in $entries) {
            if ($entry.Trim().TrimEnd("\") -ieq $normalized) {
                return $false
            }
        }

        $newPath = if ($entries.Count -gt 0) {
            ($entries -join ";") + ";" + $Directory
        }
        else {
            $Directory
        }
        $key.SetValue("Path", $newPath, $kind)
        return $true
    }
    finally {
        $key.Close()
    }
}

function Send-EnvironmentChanged {
    if (-not ("Win32.NativeMethods" -as [type])) {
        Add-Type -Namespace Win32 -Name NativeMethods -MemberDefinition @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
'@
    }
    $result = [UIntPtr]::Zero
    [void][Win32.NativeMethods]::SendMessageTimeout(
        [IntPtr]0xffff,
        0x1A,
        [UIntPtr]::Zero,
        "Environment",
        2,
        5000,
        [ref]$result
    )
}

Set-Location -LiteralPath $RepoRoot

if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot "pyproject.toml"))) {
    Fail "pyproject.toml not found under $RepoRoot. Keep scripts\setup.ps1 inside the vet repository."
}

if ($Recreate -and (Test-Path -LiteralPath $VenvDir)) {
    Write-Step "Removing existing virtual environment at $VenvDir"
    try {
        Remove-Item -LiteralPath $VenvDir -Recurse -Force
    }
    catch {
        Fail "Could not remove $VenvDir. Close programs using .venv and re-run. ($($_.Exception.Message))"
    }
}

if (-not (Test-Path -LiteralPath $VenvPython)) {
    Write-Step "Looking for Python 3.11 or newer"
    $python = $null
    $candidates = @(
        @{ Name = "py"; Args = @("-3") },
        @{ Name = "python"; Args = @() },
        @{ Name = "python3"; Args = @() }
    )
    foreach ($candidate in $candidates) {
        if (-not (Get-Command $candidate.Name -ErrorAction SilentlyContinue)) {
            continue
        }
        $probeArgs = @($candidate.Args) + @(
            "-c",
            "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)"
        )
        if ((Invoke-NativeQuiet -FilePath $candidate.Name -Arguments $probeArgs) -eq 0) {
            $python = $candidate
            break
        }
    }
    if ($null -eq $python) {
        Fail "Python 3.11 or newer was not found. Install it from https://www.python.org/downloads/ (tick 'Add python.exe to PATH') and re-run this script."
    }

    Write-Step "Creating virtual environment at $VenvDir"
    $venvArgs = @($python.Args) + @("-m", "venv", $VenvDir)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $python.Name @venvArgs
        $venvCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previous
    }
    if ($venvCode -ne 0 -or -not (Test-Path -LiteralPath $VenvPython)) {
        Fail "Could not create the virtual environment. Close programs using .venv and re-run with -Recreate."
    }
}

$importCode = Invoke-NativeQuiet -FilePath $VenvPython -Arguments @("-c", "import vet")
$guiProbeCode = Invoke-NativeQuiet -FilePath $VenvPython -Arguments @("-c", "import tkinterdnd2, vet.gui")
$alreadyInstalled = ($importCode -eq 0) `
    -and (Test-Path -LiteralPath $VenvVet) `
    -and (Test-Path -LiteralPath $VenvVetGui) `
    -and ($guiProbeCode -eq 0)

if ($Reinstall -or -not $alreadyInstalled) {
    if ($importCode -eq 0 -and -not $Reinstall) {
        Write-Step "Updating the existing .venv with the desktop GUI extra"
    }
    $LockFile = Join-Path $RepoRoot "requirements.lock"
    if (-not (Test-Path -LiteralPath $LockFile)) {
        Fail "requirements.lock was not found at $LockFile."
    }
    Write-Step "Installing hash-pinned dependencies and vet (editable) into .venv"
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $VenvPython -m pip install --disable-pip-version-check --require-hashes -r $LockFile
        $installCode = $LASTEXITCODE
        if ($installCode -eq 0) {
            & $VenvPython -m pip install --disable-pip-version-check --no-deps --no-build-isolation -e $RepoRoot
            $installCode = $LASTEXITCODE
        }
    }
    finally {
        $ErrorActionPreference = $previous
    }
    if ($installCode -ne 0) {
        Fail "pip install failed. Check your network/proxy settings and re-run the script."
    }
}
else {
    Write-Step "vet is already installed in .venv (use -Reinstall to refresh dependencies)"
}

if (-not (Test-Path -LiteralPath $VenvVetGui)) {
    Fail "The desktop launcher .venv\Scripts\vet-gui.exe was not created. Re-run this script with -Reinstall."
}

if ($AddToPath) {
    $scriptsDir = Join-Path $VenvDir "Scripts"
    try {
        $added = Add-UserPathEntry -Directory $scriptsDir
    }
    catch {
        Fail "Could not update your user PATH: $($_.Exception.Message)"
    }
    if ($added) {
        Send-EnvironmentChanged
        Write-Host "    Added $scriptsDir to your user PATH. New terminals can run 'vet' or 'vet-gui' directly."
    }
    else {
        Write-Host "    $scriptsDir is already in your user PATH."
    }
    $sessionEntries = @($env:Path -split ";" | Where-Object { $_ -and $_.Trim() })
    $onSessionPath = $false
    foreach ($entry in $sessionEntries) {
        if ($entry.Trim().TrimEnd("\") -ieq $scriptsDir.TrimEnd("\")) {
            $onSessionPath = $true
            break
        }
    }
    if (-not $onSessionPath) {
        $env:Path = "$scriptsDir;$env:Path"
        Write-Host "    PATH is updated for this PowerShell session as well."
    }
}

if (-not $SkipSmokeTest) {
    Write-Step "Running smoke tests"
    $fixture = Join-Path $RepoRoot "tests\fixtures\hello.txt"
    $smokeArgs = @("scan", $fixture, "--plugin", "dummy")
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $VenvVet --version
        $versionCode = $LASTEXITCODE
        & $VenvVet @smokeArgs *> $null
        $smokeCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previous
    }
    if ($versionCode -ne 0) {
        Fail "vet --version failed."
    }
    if ($smokeCode -ne 0) {
        Fail "The offline dummy scan failed. Run '$VenvVet scan tests\fixtures\hello.txt --plugin dummy' to see the error."
    }
    Write-Host "    Offline dummy scan passed (PASS)."

    $guiImportCode = Invoke-NativeQuiet -FilePath $VenvPython -Arguments @(
        "-c",
        "import tkinter, tkinterdnd2, vet.gui.app"
    )
    if ($guiImportCode -ne 0) {
        Write-Host "    Warning: the desktop GUI could not be imported (Tkinter may be missing from this Python)." -ForegroundColor Yellow
        Write-Host "    The command-line vet still works. Install Python from python.org (which includes Tcl/Tk) and re-run this script to use vet-gui.cmd."
    }
    else {
        Write-Host "    Desktop GUI import check passed."
    }
}

Write-Host ""
Write-Host "vet is ready." -ForegroundColor Green
Write-Host "  Desktop GUI:               .\vet-gui.cmd  (double-click it, then drop a file onto the window)"
Write-Host "  From the repository root:  .\vet --help        (uses the repo-root vet.cmd launcher)"
Write-Host "  By full path:              $VenvVet --help"
Write-Host "  Desktop GUI by full path:  $VenvVetGui"
Write-Host "  With the venv activated:   .\.venv\Scripts\Activate.ps1; vet --help"
if (-not $AddToPath) {
    Write-Host "  To use bare 'vet' / 'vet-gui' in new terminals:  .\scripts\setup.ps1 -AddToPath"
}
