# =============================================================================
# rvs — Windows Setup & Synchronization Tool
# =============================================================================
# PowerShell counterpart of install.sh.
#
# Provides the same capabilities as the Linux installer:
#   * Pre-flight dependency diagnostics (Python, Java, Apktool, radare2, jq, Git)
#   * Build / download the `rvs` binary
#   * Register the MCP server with the detected AI agents
#   * Attach the SKILL.md definition
#   * Repository sync / update
#   * Clean uninstall
#
# Usage:
#   .\install.ps1                # interactive menu
#   .\install.ps1 --diagnostics   # non-interactive environment report
#   .\install.ps1 --setup         # non-interactive agent setup (all detected)
# =============================================================================

[CmdletBinding()]
param(
    [switch]$Diagnostics,
    [switch]$Setup,
    [switch]$Update,
    [switch]$Uninstall,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# `$IsWindows` only exists in PowerShell Core; derive it portably so the
# script also runs under Windows PowerShell 5.1.
$OnWindows = ($PSVersionTable.PSVersion.Major -lt 6) -or $IsWindows

# -----------------------------------------------------------------------------
# Paths & constants
# -----------------------------------------------------------------------------
$ScriptDir    = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoDir      = (Resolve-Path $ScriptDir).Path
$PythonScript = Join-Path $RepoDir 'rvs_agent_harness.py'
$SkillSrc     = Join-Path $RepoDir 'SKILL.md'
$BinaryName   = 'rvs.exe'
$RvsBin       = Join-Path $RepoDir "target\release\$BinaryName"
$CacheDir     = Join-Path $(if ($env:USERPROFILE) { $env:USERPROFILE } else { $env:HOME }) '.cache\rvs'
$PendingFile  = Join-Path $CacheDir 'pending_update'
$ManualConfig = Join-Path $RepoDir 'rvs_mcp_config.json'

# -----------------------------------------------------------------------------
# Output helpers
# -----------------------------------------------------------------------------
function Write-Info    { param([string]$Message) Write-Host "[i] $Message" -ForegroundColor Cyan }
function Write-Success { param([string]$Message) Write-Host "[OK] $Message" -ForegroundColor Green }
function Write-Warn    { param([string]$Message) Write-Host "[!] $Message" -ForegroundColor Yellow }
function Write-Err     { param([string]$Message) Write-Host "[X] $Message" -ForegroundColor Red }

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

function Get-HomeDirectory {
    if ($env:USERPROFILE) { return $env:USERPROFILE }
    return $env:USERPROFILE
}

function Invoke-NativeCapture {
    <#
        Runs a native executable and returns its combined stdout+stderr as a
        single string, without PowerShell raising NativeCommandError on
        stderr output (which `java -version` and friends always produce).
    #>
    param(
        [Parameter(Mandatory)][string]$Path,
        [string[]]$Arguments = @()
    )
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $Path
    if ($Arguments.Count -gt 0) {
        # `ArgumentList` only exists on .NET Core; build the quoted string form
        # so this also works on Windows PowerShell 5.1.
        $psi.Arguments = (($Arguments | ForEach-Object { '"' + ($_ -replace '"', '\"') + '"' }) -join ' ')
    }
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $proc = [System.Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    return ($stdout + $stderr).Trim()
}

# -----------------------------------------------------------------------------
# 1. Pre-flight diagnostics
# -----------------------------------------------------------------------------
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
        # `java -version` writes to stderr; PowerShell turns that into error
        # records, so relax the error policy while capturing and then restore.
        $raw = (Invoke-NativeCapture $javaCmd @('-version'))
        $ver = 'unknown'
        if ($raw -match 'version\s+"([^"]+)"') { $ver = $Matches[1] }
        $type = 'JRE'
        $javac = if ($env:JAVA_HOME) { Join-Path $env:JAVA_HOME 'bin\javac.exe' } else { Get-CommandPath 'javac' }
        if ($javac -and (Test-Path $javac)) { $type = 'JDK' }
        $result.Java = @{ Ok = $true; Detail = "OK (v$ver, $type)"; Fatal = $false }
    }

    # Apktool (optional). Never auto-installed: the script only reports where
    # to get it and how to point the engine at an existing installation.
    $apktool = Get-CommandPath 'apktool'
    if (-not $apktool -and $env:APKTOOL_PATH -and (Test-Path $env:APKTOOL_PATH)) {
        $apktool = $env:APKTOOL_PATH
    }
    if (-not $apktool) {
        $jarCandidates = @(
            (Join-Path (Get-HomeDirectory) '.local\opt\apktool\apktool.jar'),
            (Join-Path (Get-HomeDirectory) 'apktool.jar'),
            (Join-Path $RepoDir 'apktool.jar')
        )
        if ($env:APKTOOL_JAR) { $jarCandidates = @($env:APKTOOL_JAR) + $jarCandidates }
        foreach ($jar in $jarCandidates) {
            if (Test-Path $jar) {
                $apktool = $jar
                break
            }
        }
    }
    if ($apktool) {
        $result.Apktool = @{ Ok = $true; Detail = "OK ($apktool)"; Fatal = $false }
    }

    # radare2
    $r2 = Get-CommandPath 'radare2'
    if (-not $r2) { $r2 = Get-CommandPath 'r2' }
    if ($r2) {
        $ver = (& $r2 -v 2>$null | Select-Object -First 1)
        $result.Radare2 = @{ Ok = $true; Detail = "OK ($ver)"; Fatal = $false }
    }

    # Git
    if (Get-CommandPath 'git') {
        $result.Git = @{ Ok = $true; Detail = 'OK'; Fatal = $false }
    }

    # jq
    if (Get-CommandPath 'jq') {
        $result.Jq = @{ Ok = $true; Detail = 'OK'; Fatal = $false }
    }

    # Cargo
    if (Get-CommandPath 'cargo') {
        $ver = (& cargo --version 2>$null | Select-Object -First 1)
        $result.Cargo = @{ Ok = $true; Detail = "OK ($ver)"; Fatal = $false }
    }

    # rvs binary
    if (Test-Path $RvsBin) {
        $result.RvsBinary = @{ Ok = $true; Detail = 'ready'; Fatal = $false }
    }

    return $result
}

function Show-Diagnostics {
    $deps = Test-Dependencies

    Write-Host ''
    Write-Host 'Environment' -ForegroundColor White
    Write-Host "  User      : $env:USERNAME"
    Write-Host "  Repo      : $RepoDir"
    Write-Host "  rvs CLI   : $(if ($deps.RvsBinary.Ok) { 'ready' } else { 'not built' })"
    Write-Host "  Python 3  : $($deps.Python.Detail)"
    Write-Host "  Java      : $($deps.Java.Detail)"
    Write-Host "  Apktool   : $($deps.Apktool.Detail)"
    Write-Host "  radare2   : $($deps.Radare2.Detail)"
    Write-Host "  Git       : $($deps.Git.Detail)"
    Write-Host "  jq        : $($deps.Jq.Detail)"
    Write-Host "  Cargo     : $($deps.Cargo.Detail)"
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
        # Report only: this installer never downloads anything.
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
# 2. Binary build
# -----------------------------------------------------------------------------
function Build-RvsBinary {
    if ((Test-Path $RvsBin) -and -not $Force) {
        Write-Info "Using existing binary: $RvsBin"
        return $true
    }
    if (-not (Get-CommandPath 'cargo')) {
        Write-Warn 'Cargo is not installed; cannot build the rvs binary.'
        return $false
    }
    Write-Info 'Building rvs with cargo...'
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

# -----------------------------------------------------------------------------
# 3. Agent detection & MCP configuration
# -----------------------------------------------------------------------------
function Get-DetectedAgents {
    $userHome = Get-HomeDirectory
    $agents = @{}

    $agents['Antigravity'] = Test-Path (Join-Path $userHome '.gemini')
    $agents['Claude'] = (Test-Path (Join-Path $userHome '.config\Claude')) -or
                         (Test-Path (Join-Path $userHome 'Library\Application Support\Claude')) -or
                         [bool](Get-CommandPath 'claude')
    $agents['Cursor'] = Test-Path (Join-Path $userHome '.cursor')
    $agents['OpenCode'] = (Test-Path (Join-Path $userHome '.config\opencode')) -or
                           [bool](Get-CommandPath 'opencode')
    return $agents
}

function Get-McpCommandSpec {
    <#
        Returns @{ Command = '...'; Args = @(...) } for the MCP server entry.
        The harness is launched directly (no shell wrapper) so it starts fast
        and does not depend on a POSIX shell being present.
    #>
    $py = Get-PythonCommand
    if (-not $py) {
        Write-Err 'No usable Python 3 interpreter found (>= 3.9 required).'
        return $null
    }
    $cmd = $py.Path
    $args = @($PythonScript, '--mcp')
    if ($py.Args.Count -gt 0) {
        $cmd = $py.Path
        $args = @($py.Args + @($PythonScript, '--mcp'))
    }
    return @{ Command = $cmd; Args = $args }
}

function Merge-McpConfig {
    param(
        [string]$ConfigPath,
        [hashtable]$Spec
    )
    $dir = Split-Path -Parent $ConfigPath
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }

    $config = @{}
    if (Test-Path $ConfigPath) {
        try {
            $raw = Get-Content $ConfigPath -Raw -Encoding UTF8
            if ($raw.Trim()) { $config = $raw | ConvertFrom-Json }
        } catch {
            Write-Warn "Could not parse $ConfigPath; starting from an empty config."
            $config = $null
        }
    }

    if (-not $config) { $config = [pscustomobject]@{} }
    if (-not $config.PSObject.Properties['mcpServers']) {
        $config | Add-Member -NotePropertyName 'mcpServers' -NotePropertyValue ([pscustomobject]@{}) -Force
    }

    $entry = [pscustomobject]@{
        command = $Spec.Command
        args    = $Spec.Args
    }
    $config.mcpServers | Add-Member -NotePropertyName 'rvs' -NotePropertyValue $entry -Force

    Copy-Item $ConfigPath "$ConfigPath.bak" -ErrorAction SilentlyContinue
    $config | ConvertTo-Json -Depth 10 | Set-Content $ConfigPath -Encoding UTF8
}

function Set-SkillLink {
    param(
        [string]$TargetDir,
        [string]$AgentName
    )
    if (-not (Test-Path $TargetDir)) { New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null }
    $target = Join-Path $TargetDir 'SKILL.md'
    Copy-Item $SkillSrc $target -Force
    Write-Info "[$AgentName] Copied SKILL.md -> $target"
}

function Export-AntigravityTools {
    $schemasDir = Join-Path (Get-HomeDirectory) '.gemini\antigravity-cli\mcp\rvs'
    if (-not (Test-Path $schemasDir)) { New-Item -ItemType Directory -Force -Path $schemasDir | Out-Null }

    $py = Get-PythonCommand
    if (-not $py) { return }
    $toolsJson = & $py.Path $PythonScript --export-tools mcp 2>$null | Out-String
    if (-not $toolsJson.Trim()) { return }

    try {
        $tools = $toolsJson | ConvertFrom-Json
    } catch {
        Write-Warn 'Could not parse exported tool schemas.'
        return
    }
    foreach ($tool in $tools) {
        $payload = [pscustomobject]@{
            name        = $tool.name
            description = $tool.description
            inputSchema = $tool.inputSchema
        }
        $payload | ConvertTo-Json -Depth 20 | Set-Content (Join-Path $schemasDir "$($tool.name).json") -Encoding UTF8
    }
    Write-Info "[Antigravity] Exported $($tools.Count) tool schemas"
}

function Configure-Agents {
    param(
        [string[]]$Agents,
        [switch]$SkipSkill
    )

    $spec = Get-McpCommandSpec
    if (-not $spec) { return $false }
    $userHome = Get-HomeDirectory

    foreach ($agent in $Agents) {
        switch ($agent) {
            'Antigravity' {
                Merge-McpConfig -ConfigPath (Join-Path $userHome '.gemini\config\mcp_config.json') -Spec $spec
                Export-AntigravityTools
                if (-not $SkipSkill) {
                    Set-SkillLink -TargetDir (Join-Path $userHome '.gemini\config\skills\rvs') -AgentName 'Antigravity'
                }
                Write-Success 'Antigravity configured.'
            }
            'Claude' {
                $cfg = Join-Path $userHome '.config\Claude\claude_desktop_config.json'
                if ((Test-Path (Split-Path -Parent $cfg)) -or (Test-Path $cfg)) {
                    Merge-McpConfig -ConfigPath $cfg -Spec $spec
                }
                if (Get-CommandPath 'claude') {
                    & claude mcp remove rvs -s user 2>$null | Out-Null
                    & claude mcp add -s user rvs -- $spec.Command @($spec.Args) 2>$null | Out-Null
                }
                if (-not $SkipSkill) {
                    Set-SkillLink -TargetDir (Join-Path $userHome '.claude\skills\rvs') -AgentName 'Claude Code'
                }
                Write-Success 'Claude configured.'
            }
            'Cursor' {
                Merge-McpConfig -ConfigPath (Join-Path $userHome '.cursor\mcp.json') -Spec $spec
                if (-not $SkipSkill) {
                    Set-SkillLink -TargetDir (Join-Path $userHome '.cursor\skills\rvs') -AgentName 'Cursor'
                }
                Write-Success 'Cursor configured.'
            }
            'OpenCode' {
                $cfg = Join-Path $userHome '.config\opencode\opencode.json'
                if ((Test-Path $cfg) -or (Get-CommandPath 'opencode')) {
                    Merge-McpConfig -ConfigPath $cfg -Spec $spec
                }
                if (-not $SkipSkill) {
                    Set-SkillLink -TargetDir (Join-Path $userHome '.config\opencode\skills\rvs') -AgentName 'OpenCode'
                }
                Write-Success 'OpenCode configured.'
            }
        }
    }
    return $true
}

function Export-ManualConfig {
    $spec = Get-McpCommandSpec
    if (-not $spec) { return }
    $config = [pscustomobject]@{
        mcpServers = [pscustomobject]@{
            rvs = [pscustomobject]@{
                command = $spec.Command
                args    = $spec.Args
            }
        }
    }
    $config | ConvertTo-Json -Depth 10 | Set-Content $ManualConfig -Encoding UTF8
    Write-Host ''
    Write-Host 'Manual MCP config (saved to rvs_mcp_config.json)' -ForegroundColor White
    Get-Content $ManualConfig -Raw
    Write-Host ''
    Write-Info 'Add this block to your agent MCP configuration.'
}

# -----------------------------------------------------------------------------
# 4. Repository sync
# -----------------------------------------------------------------------------
function Test-RepositorySync {
    if (-not (Test-Path (Join-Path $RepoDir '.git'))) { return $false }
    Push-Location $RepoDir
    try {
        $local = (& git rev-parse HEAD 2>$null)
        if (-not $local) { return $false }
        & git fetch --tags origin 2>$null | Out-Null
        $remote = (& git rev-parse 'origin/HEAD' 2>$null)
        if (-not $remote) {
            $branch = (& git rev-parse --abbrev-ref HEAD 2>$null)
            $remote = (& git rev-parse "origin/$branch" 2>$null)
        }
        if (-not $remote) { return $false }
        return ($local -ne $remote)
    } catch {
        return $false
    } finally {
        Pop-Location
    }
}

function Update-Repository {
    Push-Location $RepoDir
    try {
        if (& git status --porcelain -uno) {
            Write-Warn 'Uncommitted changes found. Skipping update.'
            return
        }
        Write-Info 'Pulling updates...'
        & git pull --ff-only 2>$null | Out-Null
        Build-RvsBinary -Force:$Force
        Write-Success 'Updated.'
    } finally {
        Pop-Location
    }
}

# -----------------------------------------------------------------------------
# 5. Uninstall
# -----------------------------------------------------------------------------
function Remove-McpEntry {
    param([string]$ConfigPath)
    if (-not (Test-Path $ConfigPath)) { return }
    try {
        $config = Get-Content $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($config.PSObject.Properties['mcpServers'] -and $config.mcpServers.PSObject.Properties['rvs']) {
            $config.mcpServers.PSObject.Properties.Remove('rvs')
            $config | ConvertTo-Json -Depth 10 | Set-Content $ConfigPath -Encoding UTF8
        }
    } catch {
        Write-Warn "Could not clean $ConfigPath"
    }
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
    Remove-Item (Join-Path $userHome '.gemini\config\skills\rvs') -Recurse -Force -ErrorAction SilentlyContinue

    Remove-McpEntry (Join-Path $userHome '.config\Claude\claude_desktop_config.json')
    Remove-Item (Join-Path $userHome '.claude\skills\rvs') -Recurse -Force -ErrorAction SilentlyContinue

    Remove-McpEntry (Join-Path $userHome '.cursor\mcp.json')
    Remove-Item (Join-Path $userHome '.cursor\skills\rvs') -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item (Join-Path $userHome '.config\opencode\skills\rvs') -Recurse -Force -ErrorAction SilentlyContinue

    Remove-Item $ManualConfig -Force -ErrorAction SilentlyContinue
    Remove-Item $CacheDir -Recurse -Force -ErrorAction SilentlyContinue
    Write-Success 'rvs removed.'
}

# -----------------------------------------------------------------------------
# 6. Interactive menu
# -----------------------------------------------------------------------------
function Show-Menu {
    while ($true) {
        Write-Host ''
        Write-Host '1) Setup agents'
        Write-Host '2) Build rvs binary'
        Write-Host '3) Export manual config'
        Write-Host '4) Check for updates'
        Write-Host '5) Diagnostics'
        Write-Host '6) Uninstall'
        Write-Host '0) Exit'
        Write-Host ''

        $choice = Read-Host 'Select [0-6]'
        switch ($choice) {
            '1' { Invoke-SetupWizard }
            '2' { Build-RvsBinary -Force:$Force }
            '3' { Export-ManualConfig }
            '4' {
                if (Test-RepositorySync) { Update-Repository } else { Write-Success 'Already up to date.' }
            }
            '5' { Show-Diagnostics | Out-Null }
            '6' { Uninstall-Rvs }
            '0' { return }
            default { Write-Warn 'Invalid selection.' }
        }
    }
}

function Invoke-SetupWizard {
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
        $agents = $target -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
    }
    if (-not $agents -or $agents.Count -eq 0) {
        Write-Warn 'No agents selected.'
        return
    }
    if (Configure-Agents -Agents $agents) {
        Write-Success 'Setup complete.'
    }
}
# -----------------------------------------------------------------------------
# Entrypoint
# -----------------------------------------------------------------------------
if ($Diagnostics) {
    if (-not (Show-Diagnostics)) { exit 1 }
    exit 0
}

if ($Setup) {
    $detected = Get-DetectedAgents
    $agents = @($detected.Keys | Where-Object { $detected[$_] })
    if ($agents.Count -eq 0) { $agents = @('Cursor') }
    if (Build-RvsBinary) {
        Configure-Agents -Agents $agents | Out-Null
        Write-Success 'Setup complete.'
    }
    exit 0
}

if ($Update) {
    if (Test-RepositorySync) { Update-Repository } else { Write-Success 'Already up to date.' }
    exit 0
}

if ($Uninstall) {
    Uninstall-Rvs
    exit 0
}

Show-Diagnostics | Out-Null
Show-Menu

