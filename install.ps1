# =============================================================================
# rvs - Windows Setup & Synchronization Tool
# =============================================================================
# PowerShell counterpart of install.sh.
#
# Provides the same capabilities as the Linux installer:
#   * Pre-flight dependency diagnostics (Python, Java, Apktool, radare2, Git, jq, Cargo)
#   * Build / download the `rvs` binary and install a CLI shim
#   * Register the MCP server with the detected AI agents
#   * Attach the SKILL.md definition
#   * Release notification + on-demand repository sync
#   * Clean uninstall
#
# Behaviour contract (identical to install.sh):
#   * Nothing is ever downloaded or updated automatically.
#   * The MCP proxy only *checks* GitHub once a day and records a marker.
#   * The notification is shown when the user runs this script again.
#   * Pulling, building and re-attaching happen only after the user
#     explicitly confirms the update.
#
# Usage:
#   .\install.ps1                # interactive menu
#   .\install.ps1 -Diagnostics   # non-interactive environment report
#   .\install.ps1 -Setup         # non-interactive agent setup (all detected)
#   .\install.ps1 -Update        # sync with GitHub after confirmation
#   .\install.ps1 -Uninstall     # remove MCP entries and skills
#   .\install.ps1 -CheckUpdate   # silent sync check (used by the MCP proxy)
#   .\install.ps1 -McpProxy      # MCP server launcher
# =============================================================================

[CmdletBinding()]
param(
    [switch]$Diagnostics,
    [switch]$Setup,
    [switch]$Update,
    [switch]$Uninstall,
    [switch]$McpProxy,
    [switch]$CheckUpdate,
    [switch]$Force,
    # A release without a published SHA256 is refused unless this is set.
    [switch]$AllowMissingChecksum
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# -----------------------------------------------------------------------------
# Helper: resolve the user home directory.
# Defined before the path constants below because they depend on it.
# -----------------------------------------------------------------------------
function Get-HomeDirectory {
    if ($env:USERPROFILE) { return $env:USERPROFILE }
    if ($env:HOME) { return $env:HOME }
    if ($env:HOMEDRIVE -and $env:HOMEPATH) { return "$env:HOMEDRIVE$env:HOMEPATH" }
    return $env:TEMP
}

# -----------------------------------------------------------------------------
# Paths & constants
# -----------------------------------------------------------------------------
# The script may run straight from the network, without a cloned repository.
# In that case the sources are not present next to the script, so the harness,
# the skill and the pre-built binary are kept in a dedicated directory instead.
#
# `$PSCommandPath` holds the path of the script file and is empty when the
# script is piped through `irm | iex`, so the directory falls back to the
# current location in that case.
$ScriptPath = $PSCommandPath
if ([string]::IsNullOrEmpty($ScriptPath)) {
    $ScriptDir = (Get-Location).Path
} else {
    $ScriptDir = Split-Path -Parent $ScriptPath
}
$RepoDir      = $ScriptDir
$PythonScript = Join-Path $RepoDir 'rvs_agent_harness.py'
$SkillSrc     = Join-Path $RepoDir 'SKILL.md'
$BinaryName   = 'rvs.exe'
$RvsBin       = Join-Path $RepoDir "target\release\$BinaryName"
$CacheDir     = Join-Path (Get-HomeDirectory) '.cache\rvs'
$PendingFile  = Join-Path $CacheDir 'pending_update'
$LastCheck    = Join-Path $CacheDir 'last_update_check'
$ManualConfig = Join-Path $RepoDir 'rvs_mcp_config.json'
$LocalBinDir  = Join-Path (Get-HomeDirectory) '.local\bin'
$RvsShim      = Join-Path $LocalBinDir 'rvs.cmd'
$ReleaseRepo  = 'Anhdeface/rvs'
$UpdateIntervalSec = 86400

# Where the standalone installation lives.
$InstallRoot  = Join-Path (Get-HomeDirectory) '.local\share\rvs'
$PayloadDir   = Join-Path $InstallRoot 'payload'

# Platform flags. Windows PowerShell 5.1 reports the platform as Win32NT,
# PowerShell Core as Windows, and a Unix host as Unix. A Unix host running
# under WSL reports Unix as well, so the Windows paths are not used there.
# The Platform key only exists on PowerShell Core, so it is probed through
# the member list, which the strict mode allows.
$platformKey = ''
foreach ($member in $PSVersionTable.PSObject.Members) {
    if ($member.Name -eq 'Platform') { $platformKey = [string]$member.Value }
}
$IsUnixHost = ($platformKey -eq 'Unix')
$IsWindows = ($env:OS -eq 'Windows_NT') -and (-not $IsUnixHost)
$IsMacOS = $false
if ($IsUnixHost) {
    $IsMacOS = ((& uname -s 2>$null) -eq 'Darwin')
}

# Whether the script was started next to a full source checkout. The value is
# captured once, because the standalone mode later repoints the paths above at
# the downloaded payload.
$IsSourceCheckout = ((Test-Path $PythonScript) -and (Test-Path $SkillSrc) -and
                     (Test-Path (Join-Path $RepoDir 'Cargo.toml')))

# -----------------------------------------------------------------------------
# Output helpers
# -----------------------------------------------------------------------------
function Write-Info    { param([string]$Message) Write-Host "[i] $Message" -ForegroundColor Cyan }
function Write-Success { param([string]$Message) Write-Host "[OK] $Message" -ForegroundColor Green }
function Write-Warn    { param([string]$Message) Write-Host "[!] $Message" -ForegroundColor Yellow }
function Write-Err     { param([string]$Message) Write-Host "[X] $Message" -ForegroundColor Red }

function Write-JsonText {
    <#
        Writes raw JSON text as UTF-8 without a BOM. Windows PowerShell 5.1's
        `-Encoding UTF8` emits a BOM, which several MCP clients reject when
        parsing the config file.
    #>
    param(
        [string]$Path,
        [string]$Text
    )
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Text, $utf8NoBom)
}

function Write-ShimText {
    <#
        Writes a `.cmd` shim as UTF-8 with a BOM.

        cmd.exe only interprets the shim as UTF-8 when a byte order mark is
        present. Without the BOM the bytes of a non-ASCII path are decoded
        using the active code page and the shim ends up pointing at a path
        that does not exist. The BOM is accepted by cmd.exe and by every
        program that executes the shim.
    #>
    param(
        [string]$Path,
        [string]$Text
    )
    $utf8Bom = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllText($Path, $Text, $utf8Bom)
}

# -----------------------------------------------------------------------------
# Helper: locate an executable on PATH (also matches .exe/.cmd/.bat)
# -----------------------------------------------------------------------------
function Get-CommandPath {
    param([string]$Name)
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

function Get-PythonCommand {
    <#
        Resolves the interpreter used to run the harness.
        Prefers `python3`, then `python`, then the Windows Store alias.
    #>
    foreach ($candidate in @('python3', 'python', 'py')) {
        $path = Get-CommandPath $candidate
        if ($path) {
            # The Microsoft Store stub exits immediately; probe it.
            try {
                $out = & $path -c "import sys; print(sys.version_info[0])" 2>$null
                if ($LASTEXITCODE -eq 0 -and $out -match '^[23]$') {
                    return @{ Path = $path; Args = @() }
                }
            } catch {
                continue
            }
        }
    }
    return $null
}

function Invoke-NativeCapture {
    <#
        Runs a native executable and returns its combined stdout+stderr as a
        single string, without PowerShell raising NativeCommandError on
        stderr output (which `java -version` and friends always produce).
        The process exit code is returned in `$script:NativeExitCode`.
    #>
    param(
        [Parameter(Mandatory)][string]$Path,
        [string[]]$Arguments = @()
    )
    $psi = New-ProcessStartInfo -FilePath $Path -Arguments $Arguments
    $proc = [System.Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    $script:NativeExitCode = $proc.ExitCode
    return ($stdout + $stderr).Trim()
}

function New-ProcessStartInfo {
    <#
        Builds a ProcessStartInfo that captures stdout and stderr separately
        and never shows a console window.
    #>
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$Arguments = @(),
        [int]$TimeoutMs = 0
    )
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $FilePath
    if ($Arguments.Count -gt 0) {
        # `ArgumentList` only exists on .NET Core; build the quoted string form
        # so this also works on Windows PowerShell 5.1.
        $psi.Arguments = (($Arguments | ForEach-Object { '"' + ($_ -replace '"', '\"') + '"' }) -join ' ')
    }
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    return $psi
}

function Invoke-GitRemote {
    <#
        Runs `git ls-remote` with a hard timeout and returns stdout only.

        The MCP proxy performs this check on startup, so a slow or unreachable
        network must never block the server. Mirrors run_with_timeout() in
        install.sh.
    #>
    param(
        [Parameter(Mandatory)][string[]]$Arguments,
        [int]$TimeoutMs = 4000
    )
    $git = Get-CommandPath 'git'
    if (-not $git) { return '' }
    # The subcommand is added here so every caller only passes the options.
    $psi = New-ProcessStartInfo -FilePath $git -Arguments (@('ls-remote') + $Arguments)
    $proc = [System.Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    try {
        [void]$proc.Start()
    } catch {
        return ''
    }
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit($TimeoutMs)) {
        try { $proc.Kill() } catch { }
        return ''
    }
    $stdout = $stdoutTask.Result
    $null = $stderrTask.Result
    return $stdout.Trim()
}

# -----------------------------------------------------------------------------
# 1. Pre-flight diagnostics
# -----------------------------------------------------------------------------
function Get-ApktoolLocation {
    <#
        Resolves an existing Apktool installation (executable or standalone JAR).
        Never downloads anything; only reports what is already on the host.
    #>
    if ($env:APKTOOL_PATH -and (Test-Path $env:APKTOOL_PATH)) { return $env:APKTOOL_PATH }
    $onPath = Get-CommandPath 'apktool'
    if ($onPath) { return $onPath }
    foreach ($name in @('apktool.cmd', 'apktool.bat', 'apktool.exe')) {
        $candidate = Join-Path $LocalBinDir $name
        if (Test-Path $candidate) { return $candidate }
    }
    $jarCandidates = @()
    if ($env:APKTOOL_JAR) { $jarCandidates += $env:APKTOOL_JAR }
    $home = Get-HomeDirectory
    $jarCandidates += @(
        (Join-Path $home '.local\opt\apktool\apktool.jar'),
        (Join-Path $home '.local\share\apktool\apktool.jar'),
        (Join-Path $home 'tools\apktool.jar'),
        (Join-Path $home 'apktool.jar'),
        (Join-Path $RepoDir 'apktool.jar')
    )
    foreach ($jar in $jarCandidates) {
        if (Test-Path $jar) { return $jar }
    }
    return $null
}

function Test-Dependencies {
    $result = @{
        Python     = @{ Ok = $false; Detail = 'missing'; Fatal = $true }
        Java       = @{ Ok = $false; Detail = 'missing'; Fatal = $false }
        Apktool    = @{ Ok = $false; Detail = 'not found (optional)'; Fatal = $false }
        Radare2    = @{ Ok = $false; Detail = 'missing'; Fatal = $false }
        Git        = @{ Ok = $false; Detail = 'missing'; Fatal = $true }
        Jq         = @{ Ok = $false; Detail = 'missing'; Fatal = $true }
        Cargo      = @{ Ok = $false; Detail = 'not found (optional)'; Fatal = $false }
        RvsBinary  = @{ Ok = $false; Detail = 'not built'; Fatal = $false }
        RvsCli     = @{ Ok = $false; Detail = 'not installed'; Fatal = $false }
    }

    # Python
    $py = Get-PythonCommand
    if ($py) {
        $ver = Invoke-NativeCapture $py.Path @('-c', 'import sys; print("%d.%d.%d" % sys.version_info[:3])')
        & $py.Path -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $result.Python = @{ Ok = $true; Detail = "OK (v$ver)"; Fatal = $false }
        } else {
            $result.Python = @{ Ok = $false; Detail = "outdated (v$ver, need >= 3.9)"; Fatal = $true }
        }
    }

    # Java
    $javaCmd = $null
    if ($env:JAVA_HOME -and (Test-Path (Join-Path $env:JAVA_HOME 'bin\java.exe'))) {
        $javaCmd = Join-Path $env:JAVA_HOME 'bin\java.exe'
    } else {
        $javaCmd = Get-CommandPath 'java'
    }
    if ($javaCmd) {
        # `java -version` writes to stderr; capture it natively instead of
        # through the error stream.
        $raw = Invoke-NativeCapture $javaCmd @('-version')
        $ver = 'unknown'
        if ($raw -match 'version\s+"([^"]+)"') { $ver = $Matches[1] }
        $type = 'JRE'
        $javac = if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME 'bin\javac.exe' } else { Get-CommandPath 'javac' }
        if ($javac -and (Test-Path $javac)) { $type = 'JDK' }
        $major = 0
        if ($ver -match '^1\.(\d+)') { $major = [int]$Matches[1] }
        elseif ($ver -match '^(\d+)') { $major = [int]$Matches[1] }
        if ($major -gt 0 -and $major -lt 8) {
            $result.Java = @{ Ok = $true; Detail = "outdated (v$ver, need >= 8)"; Fatal = $false }
        } else {
            $result.Java = @{ Ok = $true; Detail = "OK (v$ver, $type)"; Fatal = $false }
        }
    }

    # Apktool (optional). Never auto-installed: the script only reports where
    # to get it and how to point the engine at an existing installation.
    $apktool = Get-ApktoolLocation
    if ($apktool) {
        $result.Apktool = @{ Ok = $true; Detail = "OK ($apktool)"; Fatal = $false }
    }

    # radare2
    $r2 = Get-CommandPath 'radare2'
    if (-not $r2) { $r2 = Get-CommandPath 'r2' }
    if ($r2) {
        $ver = (Invoke-NativeCapture $r2 @('-v') -ErrorAction SilentlyContinue)
        if ($ver) { $ver = ($ver -split "`r?`n")[0] } else { $ver = 'detected' }
        $result.Radare2 = @{ Ok = $true; Detail = "OK ($ver)"; Fatal = $false }
    }

    # Git
    if (Get-CommandPath 'git') {
        $result.Git = @{ Ok = $true; Detail = 'OK'; Fatal = $false }
    }

    # jq (required: used for all JSON config merging, same as install.sh)
    if (Get-CommandPath 'jq') {
        $result.Jq = @{ Ok = $true; Detail = 'OK'; Fatal = $false }
    }

    # Cargo
    if (Get-CommandPath 'cargo') {
        # `cargo --version` may fail (e.g. rustup without a default toolchain);
        # capture it without letting stderr abort the whole diagnostics run.
        $ver = (Invoke-NativeCapture (Get-CommandPath 'cargo') @('--version') -ErrorAction SilentlyContinue)
        if ($ver) { $ver = ($ver -split "`r?`n")[0] } else { $ver = 'detected' }
        $result.Cargo = @{ Ok = $true; Detail = "OK ($ver)"; Fatal = $false }
    }

    # rvs binary
    if (Test-Path $RvsBin) {
        $result.RvsBinary = @{ Ok = $true; Detail = 'ready'; Fatal = $false }
    }

    # rvs CLI shim
    if (Test-Path $RvsShim) {
        $result.RvsCli = @{ Ok = $true; Detail = "OK ($RvsShim)"; Fatal = $false }
    }

    return $result
}

function Show-Diagnostics {
    $deps = Test-Dependencies

    Write-Host ''
    Write-Host 'Environment' -ForegroundColor White
    Write-Host "  User      : $env:USERNAME"
    Write-Host "  Repo      : $RepoDir"
    Write-Host "  rvs CLI   : $($deps.RvsCli.Detail)"
    Write-Host "  rvs binary: $($deps.RvsBinary.Detail)"
    Write-Host "  Python 3  : $($deps.Python.Detail)"
    Write-Host "  Java      : $($deps.Java.Detail)"
    Write-Host "  Apktool   : $($deps.Apktool.Detail)"
    Write-Host "  radare2   : $($deps.Radare2.Detail)"
    Write-Host "  Git       : $($deps.Git.Detail)"
    Write-Host "  jq        : $($deps.Jq.Detail)"
    Write-Host "  Cargo     : $($deps.Cargo.Detail)"
    Write-Host ('-' * 60)

    Write-Host 'Agents' -ForegroundColor White
    $agents = Get-DetectedAgents
    foreach ($key in @('Antigravity', 'Claude', 'Cursor', 'OpenCode')) {
        $mark = if ($agents[$key]) { 'yes' } else { 'no ' }
        Write-Host "  $key : $mark"
    }
    Write-Host ('-' * 60)

    $hasFatal = $false
    foreach ($key in @('Python', 'Git', 'Jq')) {
        if ($deps[$key].Fatal -and -not $deps[$key].Ok) {
            Write-Err "Missing required dependency: $key"
            $hasFatal = $true
        }
    }
    foreach ($key in @('Java', 'Radare2')) {
        if (-not $deps[$key].Ok) {
            Write-Warn "$($key) is missing; some features will be limited."
        }
    }
    if (-not $deps.Apktool.Ok) {
        # Report only: this installer never downloads third-party tools.
        Write-Warn 'Apktool is missing; `rvs apk unpack` falls back to the pure-Rust engine.'
        Write-Host ''
        Write-Host '  To install Apktool manually (no auto-download):' -ForegroundColor White
        Write-Host '    1) Download the standalone JAR:'
        Write-Host '       https://github.com/iBotPeaches/Apktool/releases'
        Write-Host '    2) Copy it to any directory of your choice, e.g. <tools>\apktool\apktool.jar'
        Write-Host '    3) Point the engine at it (either variable works):'
        Write-Host '       setx APKTOOL_JAR "<tools>\apktool\apktool.jar"'
        Write-Host '       setx APKTOOL_PATH "<tools>\apktool\apktool.cmd"'
        Write-Host '    4) Or drop the JAR next to the engine: <repo>\apktool.jar'
        Write-Host ''
    }
    return (-not $hasFatal)
}

# -----------------------------------------------------------------------------
# 2. Binary build & CLI shim
# -----------------------------------------------------------------------------
function Get-ReleaseBinaryName {
    <#
        Maps the current architecture onto the published asset name.

        The naming follows install.sh so both installers pull from the same
        release layout. The runtime architecture is consulted first because
        $env:PROCESSOR_ARCHITECTURE reports the emulated architecture under
        WoW64, and the emulated one is the binary that actually runs.
    #>
    $arch = ''
    try {
        $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    } catch {
        $arch = ''
    }
    if (-not $arch) {
        $arch = $env:PROCESSOR_ARCHITECTURE
    }

    switch ($arch) {
        'Arm64' { return 'rvs-windows-arm64.exe' }
        'X64'   { return 'rvs-windows-x86_64.exe' }
        'AMD64' { return 'rvs-windows-x86_64.exe' }
    }

    # Unknown architecture: fall back to the environment variable.
    if ($arch -match 'ARM64') { return 'rvs-windows-arm64.exe' }
    return 'rvs-windows-x86_64.exe'
}

function Get-RepoHeadCommit {
    <#
        Commit the current checkout points at.
    #>
    Push-Location $RepoDir
    try {
        $out = (& git rev-parse HEAD 2>$null)
        if ($out) { return ($out | Select-Object -First 1).Trim() }
    } catch {
        # not a git repository
    } finally {
        Pop-Location
    }
    return ''
}

function Get-RepoExactTag {
    <#
        Tag pointing exactly at HEAD, or an empty string when HEAD is not a tag.
    #>
    Push-Location $RepoDir
    try {
        $out = (& git describe --tags --exact-match 2>$null)
        if ($out) { return ($out | Select-Object -First 1).Trim() }
    } catch {
        # HEAD is not tagged
    } finally {
        Pop-Location
    }
    return ''
}

function Get-RepoNearestTag {
    <#
        Nearest reachable tag, used to report how far the checkout drifted.
    #>
    Push-Location $RepoDir
    try {
        $out = (& git describe --tags --abbrev=0 2>$null)
        if ($out) { return ($out | Select-Object -First 1).Trim() }
    } catch {
        # no tags reachable
    } finally {
        Pop-Location
    }
    return ''
}

function Get-TagCommit {
    param([string]$Tag)
    if (-not $Tag) { return '' }
    Push-Location $RepoDir
    try {
        $out = (& git rev-list -n 1 $Tag 2>$null)
        if ($out) { return ($out | Select-Object -First 1).Trim() }
    } catch {
        # unknown tag
    } finally {
        Pop-Location
    }
    return ''
}

function Get-BinaryBuildCommit {
    <#
        Commit a built binary was produced from, read back from the binary
        itself through `rvs build-info`.
    #>
    param([string]$Path)
    if (-not (Test-Path $Path)) { return '' }
    try {
        $raw = (& $Path build-info 2>$null | Out-String).Trim()
        if (-not $raw) { return '' }
        $parsed = $raw | ConvertFrom-Json
        if ($parsed.commit) { return "$($parsed.commit)".Trim() }
    } catch {
        # the binary does not expose build provenance
    }
    return ''
}

function Test-CommitsMatch {
    param([string]$A, [string]$B)
    if (-not $A -or -not $B) { return $false }
    return ($A -eq $B)
}

function Install-PrebuiltBinary {
    <#
        Downloads the published Windows binary from the project's own GitHub
        release and verifies its SHA256 checksum before installing it.
        Third-party tools are never downloaded. Returns $true on success.
    #>
    param([string]$Tag = 'latest')

    $asset = Get-ReleaseBinaryName
    if (-not $asset) { return $false }
    if ($Tag -eq 'latest') {
        $baseUrl = "https://github.com/$ReleaseRepo/releases/latest/download"
    } else {
        $baseUrl = "https://github.com/$ReleaseRepo/releases/download/$Tag"
    }
    $url = "$baseUrl/$asset"
    $tmp = Join-Path $env:TEMP "$asset.download"
    $shaTmp = "$tmp.sha256"

    try {
        Write-Info "Downloading pre-built binary ($asset)..."
        Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop
    } catch {
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
        Write-Warn "Pre-built binary not available ($asset). Falling back to a local build."
        return $false
    }

    # Supply-chain check: the published SHA256 must match. A missing checksum
    # is an error unless the user explicitly allows an unverified download.
    try {
        Invoke-WebRequest -Uri "$url.sha256" -OutFile $shaTmp -UseBasicParsing -TimeoutSec 20 -ErrorAction Stop
        $expected = ((Get-Content $shaTmp -Raw).Trim() -split '\s+')[0]
        $actual = (Get-FileHash -Path $tmp -Algorithm SHA256).Hash.ToLower()
        if (-not $expected -or -not $actual) {
            Write-Err 'Could not read the published SHA256.'
            Remove-Item $tmp, $shaTmp -Force -ErrorAction SilentlyContinue
            return $false
        }
        if ($expected.ToLower() -ne $actual) {
            Write-Err "Checksum mismatch for $asset. Download discarded."
            Remove-Item $tmp, $shaTmp -Force -ErrorAction SilentlyContinue
            return $false
        }
        Write-Success 'Checksum verified.'
    } catch {
        # No checksum published for this asset.
        if ($AllowMissingChecksum) {
            Write-Warn 'No SHA256 published for this asset; continuing without verification.'
        } else {
            Write-Err 'No SHA256 published for this asset; refusing to install an unverified binary.'
            Remove-Item $tmp -Force -ErrorAction SilentlyContinue
            return $false
        }
    } finally {
        Remove-Item $shaTmp -Force -ErrorAction SilentlyContinue
    }

    # Provenance check: the binary itself records the commit it was built
    # from. Verify it against the checkout so a mismatching binary is never
    # installed.
    $expectedCommit = Get-RepoHeadCommit
    $binaryCommit = Get-BinaryBuildCommit -Path $tmp
    if ($expectedCommit -and $binaryCommit) {
        if (-not (Test-CommitsMatch $expectedCommit $binaryCommit)) {
            $shortExpected = $expectedCommit.Substring(0, 7)
            $shortBinary = $binaryCommit.Substring(0, 7)
            Write-Err "Downloaded binary was built from $shortBinary, not from $shortExpected."
            Remove-Item $tmp -Force -ErrorAction SilentlyContinue
            return $false
        }
        Write-Success 'Provenance verified.'
    } else {
        Write-Warn 'Binary does not report its build commit; skipping provenance verification.'
    }

    $releaseDir = Join-Path $RepoDir 'target\release'
    if (-not (Test-Path $releaseDir)) { New-Item -ItemType Directory -Force -Path $releaseDir | Out-Null }
    Move-Item $tmp $RvsBin -Force
    Write-Success "Binary downloaded: $RvsBin"
    return $true
}

function Get-UnreleasedBuildContext {
    <#
        Describes how the current checkout relates to the nearest release tag.

        Returns a hashtable with:
          Ahead     - $true when HEAD is not the tagged commit
          Nearest   - the nearest reachable tag, or an empty string
          Head      - the commit HEAD points at
        An empty Nearest means no release could be established at all, which
        also counts as unreleased.
    #>
    $head = Get-RepoHeadCommit
    $nearest = Get-RepoNearestTag
    $ahead = $true

    if ($nearest) {
        $nearestCommit = Get-TagCommit $nearest
        if (Test-CommitsMatch $head $nearestCommit) { $ahead = $false }
    }

    return @{
        Ahead   = $ahead
        Nearest = $nearest
        Head    = $head
    }
}

function Confirm-UnreleasedBuild {
    <#
        Warns that the sources are not part of a published release and asks
        the user to accept the risk before a local build is performed.

        The wording is intentionally explicit: building unreleased code can
        fail, conflict or behave unexpectedly, and the author does not take
        responsibility for it.

        Returns $true when the build may proceed.
    #>
    param(
        [bool]$Interactive = $true,
        $Context
    )

    if (-not $Context.Ahead) {
        # The sources are a published release, the user only asked for a
        # local build instead of the published binary.
        Write-Warn "This checkout is exactly at release $($Context.Nearest)."
        Write-Warn 'A local build is still compiled from source and may behave differently.'
        Write-Host ''
    } else {
        if ($Context.Nearest) {
            Write-Warn "This checkout is ahead of release $($Context.Nearest)."
        } else {
            Write-Warn 'This checkout does not match any published release.'
        }
        Write-Warn 'The sources may be unstable and a local build can fail or conflict.'
        Write-Warn 'The author does not take responsibility for building unreleased code.'
        Write-Host ''
    }

    if (-not $Interactive) { return $false }

    $accept = Read-Host 'Type "yes, i accept" to build from these unreleased sources'
    if ($accept -cne 'yes, i accept') {
        Write-Info 'Confirmation not given. Skipping the local build.'
        return $false
    }
    Write-Host ''
    return $true
}

function Build-RvsBinaryLocal {
    <#
        Builds the binary from the current sources with Cargo.
    #>
    if (-not (Get-CommandPath 'cargo')) {
        Write-Warn 'Pre-built binary unavailable and Cargo is not installed. Skipping build.'
        return $false
    }
    Write-Info 'Building rvs with cargo from the current sources...'
    Push-Location $RepoDir
    try {
        & cargo build --release --bin rvs
        if ($LASTEXITCODE -eq 0) {
            Write-Success "Binary ready: $RvsBin"
            return $true
        }
        Write-Warn 'Cargo build failed.'
        return $false
    } finally {
        Pop-Location
    }
}

function Build-RvsBinary {
    <#
        Resolves the rvs binary for the current checkout.

        A published binary is only used when it provably corresponds to the
        local sources, which is decided by comparing commit hashes rather than
        version numbers: the author may change the project without bumping the
        version, so two commits can carry the same version string.

        When the checkout sits ahead of the nearest release tag, a local build
        is the only way to obtain a matching binary. That build runs against
        unreleased sources, so it is only performed after the user explicitly
        accepts the risk.
    #>
    param(
        [bool]$Interactive = $true,
        [switch]$Rebuild
    )

    # A standalone installation has no source checkout, so there is nothing
    # to compile. The release binary is already in place.
    if (-not (Test-SourceCheckout)) {
        if (Test-Path $RvsBin) {
            Write-Info "Using the release binary: $RvsBin"
            return $true
        }
        Write-Warn "No release binary at $RvsBin. Re-run the installer to fetch it."
        return $false
    }

    $context = Get-UnreleasedBuildContext

    # An explicit rebuild always compiles the current sources locally.
    if ($Rebuild) {
        if (-not (Confirm-UnreleasedBuild -Interactive $Interactive -Context $context)) {
            return $false
        }
        return (Build-RvsBinaryLocal)
    }

    if ((Test-Path $RvsBin) -and -not $Force) {
        Write-Info "Using existing binary: $RvsBin"
        return $true
    }

    $head = $context.Head
    $exactTag = Get-RepoExactTag

    # 1. The checkout sits exactly on a release tag: the published binary is
    #    guaranteed to match the sources.
    if ($head -and $exactTag) {
        $tagCommit = Get-TagCommit $exactTag
        if (Test-CommitsMatch $head $tagCommit) {
            Write-Info "Checkout matches release $exactTag exactly."
            if (Install-PrebuiltBinary -Tag $exactTag) { return $true }
            Write-Warn "Pre-built binary for $exactTag could not be downloaded."
        }
    }

    # 2. The checkout is ahead of the nearest release tag. The published
    #    binary would not correspond to these sources, so a local build is
    #    required, and that carries a risk of breakage or conflicts.
    if ($context.Ahead) {
        if (-not (Confirm-UnreleasedBuild -Interactive $Interactive -Context $context)) {
            return $false
        }
        return (Build-RvsBinaryLocal)
    }

    # 3. No release relationship could be established: build locally.
    return (Build-RvsBinaryLocal)
}

function Install-RvsCliShim {
    if (-not (Test-Path $RvsBin)) {
        Write-Warn "Binary not found at $RvsBin. Skipping CLI shim."
        return $false
    }
    if (-not (Test-Path $LocalBinDir)) { New-Item -ItemType Directory -Force -Path $LocalBinDir | Out-Null }
    $shim = "@echo off`r`n`"$RvsBin`" %*`r`n"
    # The shim must survive a repository path containing non-ASCII characters.
    # ASCII encoding replaces them with `?`, which makes the shim point at a
    # path that does not exist. UTF-8 with a BOM is understood by cmd.exe and
    # keeps the path intact.
    Write-ShimText -Path $RvsShim -Text $shim
    Write-Success "CLI shim installed: $RvsShim"

    # Make the shim callable from anywhere by adding the directory to the
    # user PATH. The change only affects newly started processes.
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $entries = @()
    if ($userPath) { $entries = $userPath -split ';' | Where-Object { $_ -ne '' } }
    if ($entries -notcontains $LocalBinDir) {
        try {
            [Environment]::SetEnvironmentVariable('Path', (($entries + $LocalBinDir) -join ';'), 'User')
            Write-Success "Added $LocalBinDir to your user PATH."
            Write-Info 'Open a new terminal for the `rvs` command to become available.'
        } catch {
            Write-Warn "Could not update the user PATH automatically."
            Write-Host "  Add this entry manually: $LocalBinDir"
        }
    }
    return $true
}

function Show-RvsVersion {
    if (Get-CommandPath 'rvs') {
        Write-Success "System CLI: $(& rvs --version 2>$null)"
    } elseif (Test-Path $RvsBin) {
        Write-Success "Local binary: $(& $RvsBin --version 2>$null)"
    } else {
        Write-Warn 'rvs is not built yet. Use the menu option to build it.'
    }
}

# -----------------------------------------------------------------------------
# 3. Agent detection & MCP configuration
# -----------------------------------------------------------------------------
function Get-ClaudeDesktopConfigPath {
    <#
        The Claude Desktop configuration file.

        Windows keeps it under %APPDATA%, macOS under ~/Library/Application
        Support and Linux under ~/.config.
    #>
    if ($IsWindows) {
        $appData = $env:APPDATA
        if ($appData) {
            return (Join-Path $appData 'Claude\claude_desktop_config.json')
        }
        return (Join-Path (Get-HomeDirectory) 'AppData\Roaming\Claude\claude_desktop_config.json')
    }
    if ($IsMacOS) {
        return (Join-Path (Get-HomeDirectory) 'Library\Application Support\Claude\claude_desktop_config.json')
    }
    return (Join-Path (Get-HomeDirectory) '.config\Claude\claude_desktop_config.json')
}

function Get-DetectedAgents {
    $userHome = Get-HomeDirectory
    $agents = @{}

    $agents['Antigravity'] = Test-Path (Join-Path $userHome '.gemini')
    $agents['Claude'] = (Test-Path (Split-Path -Parent (Get-ClaudeDesktopConfigPath))) -or
                         (Test-Path (Join-Path $userHome '.config\Claude')) -or
                         [bool](Get-CommandPath 'claude')
    $agents['Cursor'] = (Test-Path (Join-Path $userHome '.cursor')) -or
                        (Test-Path (Join-Path $userHome '.config\Cursor')) -or
                        (Test-Path (Join-Path $userHome 'Library\Application Support\Cursor'))
    $agents['OpenCode'] = (Test-Path (Join-Path $userHome '.config\opencode')) -or
                           [bool](Get-CommandPath 'opencode')
    return $agents
}

function Get-McpCommandSpec {
    <#
        Returns @{ Command = '...'; Args = @(...); ArgsJson = '[...]' } for the
        MCP server entry. Two modes mirror install.sh:
          * direct  -> the harness is launched directly (fast startup)
          * lazy    -> this script proxies the MCP server and performs a
                       background GitHub sync check once per day
    #>
    param([switch]$Lazy)

    # The lazy mode proxies through this script. It is only available when the
    # script runs next to a source checkout; a standalone installation has no
    # copy of the installer in its payload and uses the direct mode instead.
    if ($Lazy -and (Test-SourceCheckout)) {
        $psExe = (Get-Process -Id $PID).Path
        if (-not $psExe) { $psExe = 'powershell.exe' }
        $args = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPath, '-McpProxy')
        return @{
            Command = $psExe
            Args    = $args
            ArgsJson = ConvertTo-Json -InputObject $args -Compress
        }
    }

    $py = Get-PythonCommand
    if (-not $py) {
        Write-Err 'No usable Python 3 interpreter found (>= 3.9 required).'
        return $null
    }
    $args = @($PythonScript, '--mcp')
    if ($py.Args.Count -gt 0) {
        $args = @($py.Args + @($PythonScript, '--mcp'))
    }
    return @{
        Command = $py.Path
        Args    = $args
        ArgsJson = ConvertTo-Json -InputObject $args -Compress
    }
}

function Invoke-Jq {
    <#
        Runs jq with the given arguments and returns stdout.
        jq is a hard requirement (same as install.sh) and is used for every
        JSON config merge so both installers behave identically.
        Pass -Json to feed the JSON document through stdin.

        The arguments are handed to jq through an explicit process start
        info rather than through the PowerShell call operator. The call
        operator re-escapes the arguments, which corrupts a JSON document
        passed to `jq --argjson`; the explicit form quotes each argument
        exactly once.

        jq also writes parse errors to stderr. Under `$ErrorActionPreference =
        'Stop'` Windows PowerShell 5.1 turns that stderr output into a
        terminating error, which would abort the whole installer when a
        config file merely happens to be malformed. The native process is
        therefore started with stderr redirected, and the failure is
        reported through the exit code instead.
    #>
    param(
        [Parameter(Mandatory)][string[]]$Arguments,
        [string]$Json
    )
    $jq = Get-CommandPath 'jq'
    if (-not $jq) {
        Write-Err 'jq is not installed; it is required for JSON configuration.'
        return $null
    }

    $psi = New-ProcessStartInfo -FilePath $jq -Arguments $Arguments
    if ($PSBoundParameters.ContainsKey('Json')) {
        $psi.RedirectStandardInput = $true
    }
    $proc = [System.Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    try {
        [void]$proc.Start()
    } catch {
        return $null
    }

    if ($PSBoundParameters.ContainsKey('Json')) {
        $proc.StandardInput.Write($Json)
        $proc.StandardInput.Close()
    }
    $stdout = $proc.StandardOutput.ReadToEnd()
    $null = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    if ($proc.ExitCode -ne 0) { return $null }
    # `jq empty` succeeds without producing output. Returning that empty
    # string directly would be indistinguishable from a failure, because
    # PowerShell collapses an empty string into `$null`.
    if ([string]::IsNullOrEmpty($stdout)) { return '' }
    return $stdout
}
function Test-JsonValid {
    <#
        Reports whether the given file holds a valid JSON document.

        An empty file is treated as invalid: `jq empty` accepts it, but a
        zero-byte config carries no document and merging into it would
        silently produce nothing.
    #>
    param([string]$Path)
    if (-not (Test-Path $Path)) { return $false }
    $item = Get-Item $Path -ErrorAction SilentlyContinue
    if (-not $item -or $item.Length -eq 0) { return $false }
    # `Invoke-Jq` returns $null on failure and an empty string when jq
    # succeeded without output, which is exactly what `jq empty` does.
    $res = Invoke-Jq @('empty', $Path)
    return ($null -ne $res)
}

function Merge-McpConfig {
    <#
        Mirrors safe_merge_mcp_config() in install.sh: writes the MCP entry
        under "mcpServers" and restores the backup when jq fails.
    #>
    param(
        [string]$ConfigPath,
        [string]$Cmd,
        [string]$ArgsJson
    )
    $dir = Split-Path -Parent $ConfigPath
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }

    if (-not (Test-JsonValid $ConfigPath)) {
        Set-Content -Path $ConfigPath -Value '{"mcpServers":{}}' -Encoding ASCII
    }

    Copy-Item $ConfigPath "$ConfigPath.bak" -ErrorAction SilentlyContinue

    $updated = Invoke-Jq @(
        '--arg', 'cmd', $Cmd,
        '--argjson', 'args', $ArgsJson,
        '.mcpServers.rvs = { "command": $cmd, "args": $args }',
        $ConfigPath
    )
    if ($null -ne $updated -and $updated.Trim()) {
        $tmp = "$ConfigPath.tmp"
        Write-JsonText -Path $tmp -Text $updated.Trim()
        if (Test-JsonValid $tmp) {
            Move-Item $tmp $ConfigPath -Force
            return $true
        }
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    }

    Write-Err "Failed to generate valid JSON for $ConfigPath. Restored backup."
    Copy-Item "$ConfigPath.bak" $ConfigPath -Force -ErrorAction SilentlyContinue
    return $false
}

function Merge-OpenCodeConfig {
    <#
        OpenCode stores MCP servers under "mcp.servers" (not "mcpServers").
        Mirrors safe_merge_opencode_config() in install.sh.
    #>
    param(
        [string]$ConfigPath,
        [string]$Cmd,
        [string]$ArgsJson
    )
    $dir = Split-Path -Parent $ConfigPath
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }

    if (-not (Test-JsonValid $ConfigPath)) {
        Set-Content -Path $ConfigPath -Value '{"mcp":{"servers":{}}}' -Encoding ASCII
    }

    Copy-Item $ConfigPath "$ConfigPath.bak" -ErrorAction SilentlyContinue

    $updated = Invoke-Jq @(
        '--arg', 'cmd', $Cmd,
        '--argjson', 'args', $ArgsJson,
        '.mcp.servers.rvs = { "command": $cmd, "args": $args }',
        $ConfigPath
    )
    if ($null -ne $updated -and $updated.Trim()) {
        $tmp = "$ConfigPath.tmp"
        Write-JsonText -Path $tmp -Text $updated.Trim()
        if (Test-JsonValid $tmp) {
            Move-Item $tmp $ConfigPath -Force
            return $true
        }
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    }

    Write-Err "Failed to generate valid JSON for $ConfigPath. Restored backup."
    Copy-Item "$ConfigPath.bak" $ConfigPath -Force -ErrorAction SilentlyContinue
    return $false
}

function Set-Skill {
    <#
        Attaches SKILL.md to an agent directory.

        A plain copy goes stale after every `git pull`, so a live link is used
        instead:

          * 'symlink'  -> a file symlink (exact parity with install.sh).
                          Requires Windows Developer Mode or an elevated
                          shell; falls back to the junction mode otherwise.
          * 'junction' -> an NTFS junction pointing at the repository root.
                          Needs no elevation and always resolves to the
                          current repository content, so the skill stays in
                          sync automatically after `git pull`.
          * 'copy'     -> explicit fallback for exotic setups.

        The junction target is the repository root because Windows junctions
        can only point at directories, while SKILL.md lives at its root.
    #>
    param(
        [string]$TargetDir,
        [string]$AgentName,
        [string]$Mode = 'symlink'
    )

    $target = Join-Path $TargetDir 'SKILL.md'

    # 1. Preferred: file symlink (same semantics as the Linux installer).
    if ($Mode -ne 'copy') {
        if (Test-Path $TargetDir) {
            $existing = Get-Item $TargetDir -Force -ErrorAction SilentlyContinue
            if ($existing -and $existing.LinkType -eq 'Junction') {
                # Replace a previous junction with a real symlink when possible.
                & cmd /c rmdir "$TargetDir" 2>$null | Out-Null
            }
        }
        if (-not (Test-Path $TargetDir)) { New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null }
        if (Test-Path $target) { Remove-Item $target -Force -ErrorAction SilentlyContinue }
        try {
            New-Item -ItemType SymbolicLink -Path $target -Target $SkillSrc -ErrorAction Stop | Out-Null
            Write-Info "[$AgentName] Symlinked SKILL.md -> $target"
            return
        } catch {
            Write-Warn "[$AgentName] File symlink unavailable (enable Developer Mode or run elevated)."
        }
    }

    # 2. Fallback: junction to the repository root (live, no elevation).
    if ($Mode -ne 'copy') {
        $existing = Get-Item $TargetDir -Force -ErrorAction SilentlyContinue
        if ($existing -and $existing.LinkType -eq 'Junction') {
            Write-Info "[$AgentName] SKILL.md junction already active -> $TargetDir"
            return
        }
        if (Test-Path $target) { Remove-Item $target -Force -ErrorAction SilentlyContinue }
        if (@(Get-ChildItem $TargetDir -Force -ErrorAction SilentlyContinue).Count -eq 0) {
            Remove-Item $TargetDir -Force -ErrorAction SilentlyContinue
            try {
                New-Item -ItemType Junction -Path $TargetDir -Target $RepoDir -ErrorAction Stop | Out-Null
                Write-Info "[$AgentName] SKILL.md junction -> $RepoDir (stays in sync after git pull)"
                return
            } catch {
                Write-Warn "[$AgentName] Junction failed ($($_.Exception.Message)); falling back to copy."
                New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
            }
        }
    } else {
        if (-not (Test-Path $TargetDir)) { New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null }
    }

    Copy-Item $SkillSrc $target -Force
    Write-Info "[$AgentName] Copied SKILL.md -> $target"
}

function Remove-SkillLink {
    <#
        Removes an attached skill directory.

        Junctions are unlinked with `rmdir` and file symlinks with
        `Remove-Item`, because `Remove-Item -Recurse` on a junction deletes
        the target contents on Windows PowerShell 5.1.
    #>
    param([string]$TargetDir)
    if (-not (Test-Path $TargetDir)) { return }

    $item = Get-Item $TargetDir -Force -ErrorAction SilentlyContinue
    if ($item -and $item.LinkType -eq 'Junction') {
        & cmd /c rmdir "$TargetDir" 2>$null | Out-Null
        return
    }

    # A directory holding only a symlinked SKILL.md: unlink the file first so
    # the repository content is never touched, then drop the empty folder.
    $target = Join-Path $TargetDir 'SKILL.md'
    if (Test-Path $target) {
        $file = Get-Item $target -Force -ErrorAction SilentlyContinue
        if ($file -and $file.LinkType -eq 'SymbolicLink') {
            Remove-Item $target -Force -ErrorAction SilentlyContinue
            if (@(Get-ChildItem $TargetDir -Force -ErrorAction SilentlyContinue).Count -eq 0) {
                Remove-Item $TargetDir -Force -ErrorAction SilentlyContinue
            }
            return
        }
    }

    Remove-Item $TargetDir -Recurse -Force -ErrorAction SilentlyContinue
}

function Export-AntigravityTools {
    $schemasDir = Join-Path (Get-HomeDirectory) '.gemini\antigravity-cli\mcp\rvs'
    if (-not (Test-Path $schemasDir)) { New-Item -ItemType Directory -Force -Path $schemasDir | Out-Null }

    $py = Get-PythonCommand
    if (-not $py) { return }
    $toolsJson = & $py.Path $PythonScript --export-tools mcp 2>$null | Out-String
    if (-not $toolsJson.Trim()) { return }

    # Same jq projection as install.sh: name, description and the MCP
    # inputSchema exposed under the "parameters" key.
    $tools = Invoke-Jq @('-c', '.[] | {name, description, parameters: .inputSchema}') -Json $toolsJson
    if ($null -eq $tools) {
        Write-Warn 'Could not parse exported tool schemas.'
        return
    }
    $count = 0
    foreach ($line in ($tools -split "`r?`n")) {
        if (-not $line.Trim()) { continue }
        $parsed = $line | ConvertFrom-Json
        Write-JsonText -Path (Join-Path $schemasDir "$($parsed.name).json") -Text $line
        $count++
    }
    Write-Info "[Antigravity] Exported $count tool schemas"
}

function Configure-Agents {
    param(
        [string[]]$Agents,
        [string]$SkillMode = 'symlink',
        [switch]$Lazy
    )

    $spec = Get-McpCommandSpec -Lazy:$Lazy
    if (-not $spec) { return $false }
    $userHome = Get-HomeDirectory

    foreach ($agent in $Agents) {
        switch ($agent) {
            'Antigravity' {
                Merge-McpConfig -ConfigPath (Join-Path $userHome '.gemini\config\mcp_config.json') -Cmd $spec.Command -ArgsJson $spec.ArgsJson | Out-Null
                Export-AntigravityTools
                Set-Skill -TargetDir (Join-Path $userHome '.gemini\config\skills\rvs') -AgentName 'Antigravity' -Mode $SkillMode
                Write-Success 'Antigravity configured.'
            }
            'Claude' {
                $cfg = Get-ClaudeDesktopConfigPath
                if ((Test-Path (Split-Path -Parent $cfg)) -or (Test-Path $cfg)) {
                    Merge-McpConfig -ConfigPath $cfg -Cmd $spec.Command -ArgsJson $spec.ArgsJson | Out-Null
                }
                if (Get-CommandPath 'claude') {
                    & claude mcp remove rvs -s user 2>$null | Out-Null
                    & claude mcp add -s user rvs -- $spec.Command @($spec.Args) 2>$null | Out-Null
                }
                Set-Skill -TargetDir (Join-Path $userHome '.claude\skills\rvs') -AgentName 'Claude Code' -Mode $SkillMode
                Write-Success 'Claude configured.'
            }
            'Cursor' {
                Merge-McpConfig -ConfigPath (Join-Path $userHome '.cursor\mcp.json') -Cmd $spec.Command -ArgsJson $spec.ArgsJson | Out-Null
                Set-Skill -TargetDir (Join-Path $userHome '.cursor\skills\rvs') -AgentName 'Cursor' -Mode $SkillMode
                Write-Success 'Cursor configured.'
            }
            'OpenCode' {
                # OpenCode stores MCP servers under "mcp.servers" (not "mcpServers").
                # The CLI is preferred when present because it preserves JSONC
                # comments; otherwise the JSON config is written directly.
                $cfg = Join-Path $userHome '.config\opencode\opencode.json'
                if (Get-CommandPath 'opencode') {
                    Remove-OpenCodeEntry $cfg
                    Remove-OpenCodeEntry (Join-Path $userHome '.config\opencode\opencode.jsonc')
                    & opencode mcp add rvs --global -- $spec.Command @($spec.Args) 2>$null | Out-Null
                } elseif ((Test-Path (Split-Path -Parent $cfg)) -or (Test-Path $cfg)) {
                    Merge-OpenCodeConfig -ConfigPath $cfg -Cmd $spec.Command -ArgsJson $spec.ArgsJson | Out-Null
                }
                Set-Skill -TargetDir (Join-Path $userHome '.config\opencode\skills\rvs') -AgentName 'OpenCode' -Mode $SkillMode
                Write-Success 'OpenCode configured.'
            }
        }
    }
    return $true
}

function Export-ManualConfig {
    $spec = Get-McpCommandSpec
    if (-not $spec) { return }
    # Generated with jq, exactly like install.sh does.
    $json = Invoke-Jq @(
        '--arg', 'cmd', $spec.Command,
        '--argjson', 'args', $spec.ArgsJson,
        '{ "mcpServers": { "rvs": { "command": $cmd, "args": $args } } }',
        '-n'
    )
    if ($null -eq $json) {
        Write-Err 'Failed to generate the manual MCP configuration.'
        return
    }
    Write-JsonText -Path $ManualConfig -Text $json.Trim()
    Write-Host ''
    Write-Host 'Manual MCP config (saved to rvs_mcp_config.json)' -ForegroundColor White
    Get-Content $ManualConfig -Raw
    Write-Host ''
    Write-Host 'Add this block to:'
    Write-Host '  Antigravity    : ~/.gemini/config/mcp_config.json'
    Write-Host '  Claude Desktop : ~/.config/Claude/claude_desktop_config.json'
    Write-Host '  Claude Code    : claude mcp add rvs -- <command> <args>'
    Write-Host '  Cursor         : ~/.cursor/mcp.json'
    Write-Host '  OpenCode       : ~/.config/opencode/opencode.json (under "mcp"."servers")'
    Write-Host ''
    Write-Host "Skill: copy or link $SkillSrc"
    Write-Host ''
    Write-Info 'Manual setup does not enable background update checks.'
}

# -----------------------------------------------------------------------------
# 4. Repository sync & release notification
# -----------------------------------------------------------------------------
function Get-RemoteState {
    <#
        Returns a hashtable describing the local/remote relationship, or $null
        when the directory is not a usable git worktree.

        Only a published release tag triggers a notification, mirroring
        install.sh: a new commit on the branch is not announced on its own.
    #>
    if (-not (Get-CommandPath 'git')) { return $null }
    if (-not (Test-Path (Join-Path $RepoDir '.git'))) { return $null }

    Push-Location $RepoDir
    try {
        $local = (& git rev-parse HEAD 2>$null)
        if (-not $local) { return $null }
        $branch = (& git rev-parse --abbrev-ref HEAD 2>$null)
        if (-not $branch) { $branch = 'main' }

        # Latest published release tag (annotated dereference lines skipped).
        $latestTag = ''
        $tagOutput = Invoke-GitRemote @('--tags', '--sort=v:refname', 'origin')
        if ($tagOutput) {
            $tagLine = ($tagOutput -split "`r?`n" |
                        Where-Object { $_ -notmatch '\^\{\}$' } | Select-Object -Last 1)
            if ($tagLine) { $latestTag = (($tagLine -split '\s+')[1] -replace 'refs/tags/', '') }
        }

        $tagCommit = ''
        if ($latestTag) {
            $tagRemote = Invoke-GitRemote @('--tags', 'origin', "refs/tags/$latestTag*")
            if ($tagRemote) {
                $lastLine = ($tagRemote -split "`r?`n" | Select-Object -Last 1)
                if ($lastLine) { $tagCommit = ($lastLine -split '\s+')[0] }
            }
        }

        # A release is available when the published tag is not contained in
        # the local history. Nothing is ever pulled automatically.
        $releaseAvailable = $false
        $reason = ''
        if ($tagCommit -and $tagCommit -ne $local) {
            & git merge-base --is-ancestor $tagCommit $local 2>$null
            if ($LASTEXITCODE -ne 0) {
                $releaseAvailable = $true
                $reason = "New release $latestTag"
            }
        }

        return @{
            Local      = $local
            Branch     = $branch
            LatestTag  = $latestTag
            TagCommit  = $tagCommit
            OutOfSync  = $releaseAvailable
            Reason     = $reason
        }
    } catch {
        return $null
    } finally {
        Pop-Location
    }
}

function Save-PendingUpdate {
    param([string]$Reason)
    if (-not (Test-Path $CacheDir)) { New-Item -ItemType Directory -Force -Path $CacheDir | Out-Null }
    # UTF-8 without a BOM: Windows PowerShell 5.1's `-Encoding UTF8` adds a
    # BOM that would be shown as a stray character when the marker is read
    # back for the notification.
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($PendingFile, $Reason, $utf8NoBom)
}

function Clear-PendingUpdate {
    Remove-Item $PendingFile -Force -ErrorAction SilentlyContinue
}

function Invoke-SyncCheck {
    <#
        Refreshes the pending-update marker. Read-only: it inspects the
        remote and records a marker, but never pulls or modifies anything.
    #>
    $state = Get-RemoteState
    if (-not $state) { return $null }
    if ($state.OutOfSync) {
        Save-PendingUpdate -Reason $state.Reason
    } else {
        Clear-PendingUpdate
    }
    return $state
}

function Show-PendingNotification {
    if (-not (Test-Path $PendingFile)) { return }
    $msg = (Get-Content $PendingFile -Raw -ErrorAction SilentlyContinue)
    if ($msg) {
        Write-Host "  $($msg.Trim())" -ForegroundColor Yellow
        Write-Host '  Choose option 4 to review and sync.'
    }
}

function Update-Repository {
    <#
        Pulls the release and rebuilds, but only after the user confirms.
        Mirrors perform_update() in install.sh.
    #>
    Push-Location $RepoDir
    try {
        if (-not (Get-CommandPath 'git')) {
            Write-Err 'Git is not installed; cannot update.'
            return
        }
        if (& git status --porcelain -uno) {
            Write-Warn 'Uncommitted changes found. Skipping update.'
            return
        }

        $state = Invoke-SyncCheck
        if (-not $state) {
            Write-Err 'Not a Git repository.'
            return
        }
        if (-not $state.OutOfSync) {
            $label = $state.Branch
            if ($state.LatestTag) { $label = $state.LatestTag }
            $short = $state.Local
            if ($short.Length -gt 7) { $short = $short.Substring(0, 7) }
            Write-Success "Up to date ($label @ $short)."
            return
        }

        # Ask before touching the working tree.
        Write-Host ''
        Write-Host "  Current : $($state.LatestTag) @ $($state.Local.Substring(0,7))" -ForegroundColor White
        Write-Host "  Status  : $($state.Reason) available on GitHub" -ForegroundColor Yellow
        $answer = Read-Host 'Synchronize / pull updates from GitHub? [Y/n]'
        if ($answer -notmatch '^[Yy]') {
            Write-Info 'Canceled.'
            return
        }

        Write-Info 'Pulling updates...'
        & git pull origin $state.Branch -q 2>$null
        if ($LASTEXITCODE -ne 0) {
            & git fetch --tags origin -q 2>$null
        }
        Build-RvsBinary -Force:$Force | Out-Null
        Install-RvsCliShim | Out-Null
        if (Test-Path (Join-Path (Get-HomeDirectory) '.gemini\antigravity-cli\mcp\rvs')) {
            Export-AntigravityTools
        }
        Clear-PendingUpdate
        Write-Success 'Updated.'
    } finally {
        Pop-Location
    }
}

function Invoke-DailyUpdateCheck {
    <#
        Runs at most once a day and only records a marker.

        The check is performed inline (no detached process) so the installer
        never leaves anything running in the background on the user's
        machine. The remote is inspected; nothing is downloaded or changed.
    #>
    if (-not (Test-Path $CacheDir)) { New-Item -ItemType Directory -Force -Path $CacheDir | Out-Null }
    # The epoch seconds are taken from the API instead of the date format,
    # because the format string honours the locale and would produce a
    # decimal separator that [double]::Parse rejects.
    $now = [int][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $last = 0
    if (Test-Path $LastCheck) {
        $raw = (Get-Content $LastCheck -Raw -ErrorAction SilentlyContinue).Trim()
        if ($raw -match '^\d+$') { $last = [int]$raw }
    }
    if (($now - $last) -lt $UpdateIntervalSec) { return }
    Set-Content -Path $LastCheck -Value $now -Encoding ASCII
    Invoke-SyncCheck | Out-Null
}

# -----------------------------------------------------------------------------
# 5. Sparse-checkout management (include / exclude test suites)
# -----------------------------------------------------------------------------
function Configure-TestSuiteSparse {
    param([bool]$IncludeTests)
    if (-not (Get-CommandPath 'git')) { return }
    Push-Location $RepoDir
    try {
        if (-not (& git rev-parse --is-inside-work-tree 2>$null)) { return }
        if (-not $IncludeTests) {
            Write-Info 'Excluding tests...'
            & git sparse-checkout set --no-cone '/*' '!/tests' '!/.agents' 2>$null
            if ($LASTEXITCODE -eq 0) {
                Write-Success 'Tests excluded.'
            } else {
                Remove-Item (Join-Path $RepoDir 'tests') -Recurse -Force -ErrorAction SilentlyContinue
                Remove-Item (Join-Path $RepoDir '.agents') -Recurse -Force -ErrorAction SilentlyContinue
                Write-Info 'Removed local test folders.'
            }
        } else {
            Write-Info 'Restoring tests...'
            & git sparse-checkout disable 2>$null
            Write-Success 'Tests included.'
        }
    } finally {
        Pop-Location
    }
}

# -----------------------------------------------------------------------------
# 6. Uninstall
# -----------------------------------------------------------------------------
function Remove-McpEntry {
    <#
        Mirrors remove_legacy_mcp_entry() in install.sh: deletes the "rvs"
        entry with jq and keeps the file otherwise untouched.
    #>
    param([string]$ConfigPath)
    if (-not (Test-Path $ConfigPath)) { return }
    $tmp = "$ConfigPath.tmp"
    $out = Invoke-Jq @('del(.mcpServers.rvs)', $ConfigPath)
    if ($null -ne $out) {
        Write-JsonText -Path $tmp -Text $out.Trim()
        if (Test-JsonValid $tmp) {
            Move-Item $tmp $ConfigPath -Force
            return
        }
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    }
    Write-Warn "Could not clean $ConfigPath"
}

function Remove-OpenCodeEntry {
    <#
        Mirrors remove_opencode_mcp_server() in install.sh. JSONC files keep
        their comments and trailing commas because jq cannot parse them, so
        only the "rvs" block is stripped line by line.
    #>
    param([string]$ConfigPath)
    if (-not (Test-Path $ConfigPath)) { return }

    if ($ConfigPath -like '*.jsonc') {
        $lines = Get-Content $ConfigPath
        $out = New-Object System.Collections.Generic.List[string]
        $inServers = $false
        $serversIndent = ''
        $removing = $false
        $entryIndent = ''
        $removed = $false
        foreach ($line in $lines) {
            $serversMatch = [regex]::Match($line, '^(\s*)"servers"\s*:\s*\{')
            $rvsMatch = [regex]::Match($line, '^(\s*)"rvs"\s*:\s*\{')
            $closeMatch = [regex]::Match($line, '^(\s*)\}\s*,?\s*(//.*)?$')

            if (-not $inServers -and $serversMatch.Success) {
                $inServers = $true
                $serversIndent = $serversMatch.Groups[1].Value
            } elseif ($inServers -and $closeMatch.Success) {
                if ($closeMatch.Groups[1].Value -eq $serversIndent) { $inServers = $false }
            }

            if (-not $removing -and $inServers -and $rvsMatch.Success) {
                $removing = $true
                $removed = $true
                $entryIndent = $rvsMatch.Groups[1].Value
                continue
            }

            if ($removing) {
                if ($closeMatch.Success -and $closeMatch.Groups[1].Value -eq $entryIndent) {
                    $removing = $false
                }
                continue
            }

            $out.Add($line)
        }
        if ($removed -and -not $removing) {
            Write-JsonText -Path $ConfigPath -Text (($out -join "`r`n") + "`r`n")
        }
        return
    }

    $tmp = "$ConfigPath.tmp"
    $out = Invoke-Jq @('del(.mcp.servers.rvs)', $ConfigPath)
    if ($null -ne $out) {
        Write-JsonText -Path $tmp -Text $out.Trim()
        if (Test-JsonValid $tmp) {
            Move-Item $tmp $ConfigPath -Force
            return
        }
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    }
    Write-Warn "Could not clean $ConfigPath"
}

function Uninstall-Rvs {
    $userHome = Get-HomeDirectory
    Write-Host ''
    $answer = Read-Host 'Remove rvs MCP entries and skills from all agents? [y/N]'
    if ($answer -notmatch '^[Yy]') {
        Write-Info 'Canceled.'
        return
    }

    Remove-McpEntry (Join-Path $userHome '.gemini\config\mcp_config.json')
    Remove-Item (Join-Path $userHome '.gemini\antigravity-cli\mcp\rvs') -Recurse -Force -ErrorAction SilentlyContinue
    Remove-SkillLink (Join-Path $userHome '.gemini\config\skills\rvs')

    # Claude Desktop keeps its configuration under %APPDATA% on Windows.
    Remove-McpEntry (Get-ClaudeDesktopConfigPath)
    Remove-SkillLink (Join-Path $userHome '.claude\skills\rvs')

    Remove-McpEntry (Join-Path $userHome '.cursor\mcp.json')
    Remove-SkillLink (Join-Path $userHome '.cursor\skills\rvs')

    Remove-OpenCodeEntry (Join-Path $userHome '.config\opencode\opencode.json')
    Remove-OpenCodeEntry (Join-Path $userHome '.config\opencode\opencode.jsonc')
    Remove-SkillLink (Join-Path $userHome '.config\opencode\skills\rvs')

    if (Get-CommandPath 'claude') {
        & claude mcp remove rvs -s user 2>$null | Out-Null
    }

    Remove-Item $RvsShim -Force -ErrorAction SilentlyContinue
    Remove-Item $ManualConfig -Force -ErrorAction SilentlyContinue
    Remove-Item $CacheDir -Recurse -Force -ErrorAction SilentlyContinue

    # The standalone payload holds the binary, the harness and the skill. It
    # is only removed when the script is not running from inside it, so an
    # uninstall launched from the payload cannot delete itself halfway.
    $scriptInsidePayload = $ScriptPath -and
                           ($ScriptPath.StartsWith($PayloadDir, [System.StringComparison]::OrdinalIgnoreCase))
    if (-not $scriptInsidePayload) {
        Remove-Item $InstallRoot -Recurse -Force -ErrorAction SilentlyContinue
    }

    Write-Success 'rvs removed.'
}

# -----------------------------------------------------------------------------
# 7. Interactive menu
# -----------------------------------------------------------------------------
function Show-RvsCliMenu {
    while ($true) {
        Write-Host ''
        Write-Host 'rvs CLI' -ForegroundColor White
        $binState = if (Test-Path $RvsBin) { 'ready' } else { 'missing' }
        Write-Host "  Binary : $RvsBin ($binState)"
        $shimState = if (Test-Path $RvsShim) { 'installed' } else { 'not installed' }
        Write-Host "  CLI    : $RvsShim ($shimState)"
        Write-Host ''
        Write-Host '  1) Rebuild binary'
        Write-Host '  2) Create/update CLI shim'
        Write-Host '  3) Show version'
        Write-Host '  0) Back'
        Write-Host ''

        $choice = Read-Host 'Select [0-3]'
        switch ($choice) {
            '1' {
                # An explicit rebuild always compiles the current sources.
                Build-RvsBinary -Force:$Force -Rebuild | Out-Null
                Install-RvsCliShim | Out-Null
            }
            '2' {
                if (-not (Test-Path $RvsBin)) { Build-RvsBinary | Out-Null }
                Install-RvsCliShim | Out-Null
            }
            '3' { Show-RvsVersion }
            '0' { return }
            default { Write-Warn 'Invalid selection.' }
        }
    }
}

function Show-Menu {
    while ($true) {
        $updateBadge = ''
        if (Test-Path $PendingFile) { $updateBadge = ' (update)' }

        Write-Host ''
        Write-Host '1) Setup agents'
        Write-Host '2) Manage rvs CLI'
        Write-Host '3) Export manual config'
        Write-Host "4) Check for updates$updateBadge"
        Write-Host '5) Test suites'
        Write-Host '6) Diagnostics'
        Write-Host '7) Uninstall'
        Write-Host '0) Exit'
        Write-Host ''

        $choice = Read-Host 'Select [0-7]'
        switch ($choice) {
            '1' { Invoke-SetupWizard; return }
            '2' { Show-RvsCliMenu }
            '3' { Export-ManualConfig }
            '4' { Update-Repository }
            '5' {
                Write-Host ''
                Write-Host 'Tests' -ForegroundColor White
                Write-Host '  1) Exclude (saves disk)'
                Write-Host '  2) Include (restore tests/ and .agents/)'
                $t = Read-Host 'Select [1-2]'
                if ($t -eq '1') { Configure-TestSuiteSparse -IncludeTests $false }
                elseif ($t -eq '2') { Configure-TestSuiteSparse -IncludeTests $true }
            }
            '6' { Show-Diagnostics | Out-Null }
            '7' { Uninstall-Rvs }
            '0' { return }
            default { Write-Warn 'Invalid selection.' }
        }
    }
}

function Ensure-RvsCliSetup {
    <#
        Mirrors ensure_rvs_cli_setup() in install.sh: verify the binary exists,
        refresh the CLI shim and tell the user how to put it on PATH.
    #>
    if (-not (Test-Path $RvsBin)) {
        Write-Info 'Local binary missing. Fetching or building...'
        Build-RvsBinary | Out-Null
    }
    if (Test-Path $RvsShim) {
        Write-Info "rvs CLI already installed ($RvsShim)."
        return
    }
    Write-Host ''
    Write-Info 'rvs CLI is not installed.'
    $answer = Read-Host 'Install rvs CLI at ~/.local/bin/rvs? [Y/n]'
    if ($answer -match '^[Yy]') {
        Install-RvsCliShim | Out-Null
    } else {
        Write-Info 'Skipped CLI setup.'
    }
}

function Invoke-SetupWizard {
    # 1. Automatic rvs CLI verification (silent when the shim exists).
    Ensure-RvsCliSetup

    $detected = Get-DetectedAgents
    Write-Host ''
    Write-Host 'Detected agents:' -ForegroundColor White
    foreach ($key in $detected.Keys) {
        $mark = if ($detected[$key]) { 'yes' } else { 'no ' }
        Write-Host "  $key : $mark"
    }
    Write-Host ''
    $target = Read-Host 'Configure which agents? [all / comma-separated / Enter for detected]'
    if (-not $target) {
        $agents = @($detected.Keys | Where-Object { $detected[$_] })
    } elseif ($target -eq 'all') {
        $agents = @('Antigravity', 'Claude', 'Cursor', 'OpenCode')
    } else {
        $agents = @($target -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    }
    if (-not $agents -or $agents.Count -eq 0) {
        Write-Warn 'No agents selected.'
        return
    }

    Write-Host ''
    Write-Host 'Skill install' -ForegroundColor White
    Write-Host '  1) Live link (recommended - always in sync with git pull)'
    Write-Host '  2) Copy (fallback, must be refreshed manually after git pull)'
    $skillMode = 'symlink'
    $skillChoice = Read-Host 'Select [1-2] (default: 1)'
    if ($skillChoice -eq '2') { $skillMode = 'copy' }

    Write-Host ''
    Write-Host 'Background update check' -ForegroundColor White
    Write-Host '  Check GitHub once per day (notify only, never updates on its own).'
    $lazy = $false
    $lazyChoice = Read-Host 'Enable? [Y/n]'
    if ($lazyChoice -match '^[Yy]') { $lazy = $true }

    if (Configure-Agents -Agents $agents -SkillMode $skillMode -Lazy:$lazy) {
        Write-Success 'Setup complete.'
    }
}

# -----------------------------------------------------------------------------
# Standalone installation
# -----------------------------------------------------------------------------
# The installer can run straight from the network, without a cloned
# repository. In that case the sources are not present next to the script, so
# the harness, the skill and the pre-built binary are fetched into a dedicated
# directory and used from there. Everything else stays identical.

function Test-SourceCheckout {
    <#
        True when the script was started next to a full source checkout.
    #>
    return $IsSourceCheckout
}

function Get-LatestReleaseTag {
    <#
        Resolves the latest published release tag.

        The releases page redirects to the tag, so no API call and no rate
        limit is involved.
    #>
    try {
        $resp = Invoke-WebRequest -Uri "https://github.com/$ReleaseRepo/releases/latest" `
            -MaximumRedirection 0 -ErrorAction SilentlyContinue -UseBasicParsing
        $location = $resp.Headers.Location
        if (-not $location) { return '' }
        $tag = ($location -split '/')[-1]
        if ($tag -notmatch '^v?[0-9]+(\.[0-9]+)*([a-zA-Z0-9._-]+)?$') { return '' }
        return $tag
    } catch {
        # A redirect is reported as an exception when the redirection is not
        # followed, so the location is read from the error record instead.
        $location = $_.Exception.Response.Headers.Location
        if (-not $location) { return '' }
        $tag = ($location -split '/')[-1]
        if ($tag -notmatch '^v?[0-9]+(\.[0-9]+)*([a-zA-Z0-9._-]+)?$') { return '' }
        return $tag
    }
}

function Get-ReleaseFile {
    <#
        Downloads a single file of a release into the standalone directory.
    #>
    param([string]$Tag, [string]$Name, [string]$Destination)
    $url = "https://raw.githubusercontent.com/$ReleaseRepo/$Tag/$Name"
    try {
        Invoke-WebRequest -Uri $url -OutFile $Destination -UseBasicParsing -TimeoutSec 60 -ErrorAction Stop
        return $true
    } catch {
        return $false
    }
}

function Install-StandaloneBinary {
    <#
        Fetches the pre-built binary of a release into the standalone
        directory. The release binary is what makes a source checkout
        unnecessary.
    #>
    param([string]$Tag)

    $asset = Get-ReleaseBinaryName
    if (-not $asset) {
        Write-Err 'No pre-built Windows binary is published for this architecture.'
        return $false
    }

    $url = "https://github.com/$ReleaseRepo/releases/download/$Tag/$asset"
    $tmp = Join-Path $InstallRoot "$asset.download"

    Write-Info "Downloading pre-built binary ($asset)..."
    try {
        Invoke-WebRequest -Uri $url -OutFile $tmp -UseBasicParsing -TimeoutSec 120 -ErrorAction Stop
    } catch {
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
        Write-Err "Could not download $asset for $Tag."
        return $false
    }

    # The release publishes a checksum next to every binary.
    $shaTmp = "$tmp.sha256"
    try {
        Invoke-WebRequest -Uri "$url.sha256" -OutFile $shaTmp -UseBasicParsing -TimeoutSec 30 -ErrorAction Stop
        $expected = ((Get-Content $shaTmp -Raw).Trim() -split '\s+')[0]
        $actual = (Get-FileHash -Path $tmp -Algorithm SHA256).Hash.ToLower()
        if (-not $expected -or -not $actual) {
            Write-Err 'Could not read the published SHA256.'
            Remove-Item $tmp, $shaTmp -Force -ErrorAction SilentlyContinue
            return $false
        }
        if ($expected.ToLower() -ne $actual) {
            Write-Err "Checksum mismatch for $asset. Download discarded."
            Remove-Item $tmp, $shaTmp -Force -ErrorAction SilentlyContinue
            return $false
        }
        Write-Success 'Checksum verified.'
    } catch {
        if ($AllowMissingChecksum) {
            Write-Warn 'No SHA256 published for this asset; continuing without verification.'
        } else {
            Write-Err 'No SHA256 published for this asset; refusing to install an unverified binary.'
            Remove-Item $tmp -Force -ErrorAction SilentlyContinue
            return $false
        }
    } finally {
        Remove-Item $shaTmp -Force -ErrorAction SilentlyContinue
    }

    if (-not (Test-Path $InstallRoot)) { New-Item -ItemType Directory -Force -Path $InstallRoot | Out-Null }
    Move-Item $tmp $RvsBin -Force
    Write-Success "Binary downloaded: $RvsBin"
    return $true
}

function Ensure-StandaloneMode {
    <#
        Switches the script into standalone mode when it does not run next to
        a source checkout. Returns $true when the standalone layout is ready.
    #>
    if (Test-SourceCheckout) { return $true }

    $tag = $env:RVS_RELEASE_TAG
    if (-not $tag) { $tag = Get-LatestReleaseTag }
    if (-not $tag) {
        Write-Err "Could not determine the latest release of $ReleaseRepo."
        return $false
    }

    if (-not (Test-Path $PayloadDir)) {
        New-Item -ItemType Directory -Force -Path $PayloadDir | Out-Null
    }

    Write-Info "Fetching the release payload ($tag)..."
    if (-not (Get-ReleaseFile -Tag $tag -Name 'rvs_agent_harness.py' -Destination (Join-Path $PayloadDir 'rvs_agent_harness.py'))) {
        Write-Err "Could not download rvs_agent_harness.py for $tag."
        return $false
    }
    if (-not (Get-ReleaseFile -Tag $tag -Name 'SKILL.md' -Destination (Join-Path $PayloadDir 'SKILL.md'))) {
        Write-Err "Could not download SKILL.md for $tag."
        return $false
    }
    # The installer is part of the payload so the lazy MCP proxy can be
    # started from a location that survives the original script.
    $payloadInstaller = Join-Path $PayloadDir 'install.ps1'
    if (Get-ReleaseFile -Tag $tag -Name 'install.ps1' -Destination $payloadInstaller) {
        # The installer is kept free of a byte order mark and stays ASCII
        # only, so it loads through `irm | iex` on any console code page.
        $bytes = [System.IO.File]::ReadAllBytes($payloadInstaller)
        if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
            [System.IO.File]::WriteAllBytes($payloadInstaller, $bytes[3..($bytes.Length - 1)])
        }
    } else {
        Write-Warn 'Could not download install.ps1; the MCP server will run directly.'
    }

    # Point the rest of the script at the standalone payload.
    $script:RepoDir      = $PayloadDir
    $script:PythonScript = Join-Path $PayloadDir 'rvs_agent_harness.py'
    $script:SkillSrc     = Join-Path $PayloadDir 'SKILL.md'
    $script:RvsBin       = Join-Path $PayloadDir 'rvs.exe'
    $script:ManualConfig = Join-Path $PayloadDir 'rvs_mcp_config.json'

    # A binary from a previous run is kept when the release does not publish
    # one for this platform, so an interrupted installation stays usable.
    if (Test-Path $RvsBin) {
        Write-Info "Using the existing release binary: $RvsBin"
        return $true
    }

    if (-not (Install-StandaloneBinary -Tag $tag)) { return $false }
    return $true
}

# -----------------------------------------------------------------------------
# Entrypoint
# -----------------------------------------------------------------------------
if ($McpProxy) {
    Invoke-DailyUpdateCheck
    $py = Get-PythonCommand
    if (-not $py) {
        Write-Err 'No usable Python 3 interpreter found (>= 3.9 required).'
        exit 1
    }
    & $py.Path $PythonScript '--mcp'
    exit $LASTEXITCODE
}

if ($CheckUpdate) {
    Invoke-SyncCheck | Out-Null
    exit 0
}

if ($Diagnostics) {
    # A network installation has no source checkout next to the script, so the
    # release payload is fetched first to report the real paths.
    Ensure-StandaloneMode | Out-Null
    if (-not (Show-Diagnostics)) { exit 1 }
    exit 0
}

if ($Setup) {
    # A network installation has no source checkout next to the script, so the
    # release payload is fetched first.
    if (-not (Ensure-StandaloneMode)) { exit 1 }
    $detected = Get-DetectedAgents
    $agents = @($detected.Keys | Where-Object { $detected[$_] })
    if ($agents.Count -eq 0) { $agents = @('Cursor') }
    # Non-interactive: a local build from unreleased sources is only allowed
    # when the user opted in explicitly.
    if (Build-RvsBinary -Interactive $false) {
        Install-RvsCliShim | Out-Null
        Configure-Agents -Agents $agents | Out-Null
        Write-Success 'Setup complete.'
    } else {
        Write-Warn 'Setup skipped: no matching binary and no confirmed local build.'
    }
    exit 0
}

if ($Update) {
    Update-Repository
    exit 0
}

if ($Uninstall) {
    Uninstall-Rvs
    exit 0
}

# A network installation has no source checkout next to the script, so the
# release payload is fetched before anything else.
if (-not (Ensure-StandaloneMode)) { exit 1 }

Show-Diagnostics | Out-Null
Invoke-DailyUpdateCheck
Show-PendingNotification
Show-Menu