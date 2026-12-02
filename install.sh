#!/usr/bin/env bash
# =============================================================================
# rvs — AI Agent Setup & Synchronization Tool
# =============================================================================
# POSIX re-exec header: ensure execution under bash if invoked via sh/dash
if [ -z "${BASH_VERSION:-}" ]; then
    if command -v bash >/dev/null 2>&1; then
        exec bash "$0" "$@"
    else
        echo "Error: rvs installer requires GNU Bash, but bash was not found in PATH." >&2
        exit 1
    fi
fi

set -Eeuo pipefail
shopt -s inherit_errexit 2>/dev/null || true

# Signal trap for clean exit on interrupt
trap 'echo -e "\nAborted by user."; exit 130' INT TERM

# Dynamic directory detection (resolves real physical path for current user/system)
# `BASH_SOURCE[0]` does not exist when the script is piped through
# `curl ... | bash`, so the current directory is used in that case.
if [[ -n "${BASH_SOURCE[0]:-}" ]]; then
    SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
else
    SCRIPT_DIR="$(pwd -P)"
fi
REPO_DIR="$SCRIPT_DIR"
HARNESS_PATH="$REPO_DIR/rvs_agent_harness.py"
SKILL_SRC="$REPO_DIR/SKILL.md"
RVS_BIN="$REPO_DIR/target/release/rvs"
CACHE_DIR="$HOME/.cache/rvs"
LAST_CHECK_FILE="$CACHE_DIR/last_update_check"
PENDING_UPDATE_FILE="$CACHE_DIR/pending_update"
MANUAL_CONFIG_FILE="$REPO_DIR/rvs_mcp_config.json"
OPENCODE_CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/opencode"

# Where the standalone installation lives. A user who runs the installer
# straight from the network never clones the repository, so the harness, the
# skill and the binary are kept in a dedicated directory instead.
INSTALL_ROOT="${XDG_DATA_HOME:-$HOME/.local/share}/rvs"
RELEASE_REPO="Anhdeface/rvs"

# Whether the script was started next to a full source checkout. The value is
# captured once, because the standalone mode later repoints the paths above at
# the downloaded payload.
IS_SOURCE_CHECKOUT=false
if [[ -f "$HARNESS_PATH" && -f "$SKILL_SRC" && -f "$REPO_DIR/Cargo.toml" ]]; then
    IS_SOURCE_CHECKOUT=true
fi

# A release without a published SHA256 is refused unless the user passes
# --allow-missing-checksum.
ALLOW_MISSING_CHECKSUM=false

# Formatting
C_RESET=$'\033[0m'
C_BOLD=$'\033[1m'
C_DIM=$'\033[2m'
C_RED=$'\033[0;31m'
C_GREEN=$'\033[0;32m'
C_YELLOW=$'\033[1;33m'
C_BLUE=$'\033[0;34m'
C_CYAN=$'\033[0;36m'

log()     { echo -e "${C_BLUE}[*]${C_RESET} $*"; }
info()    { echo -e "${C_CYAN}[i]${C_RESET} $*"; }
success() { echo -e "${C_GREEN}[✓]${C_RESET} ${C_BOLD}$*${C_RESET}"; }
warn()    { echo -e "${C_YELLOW}[!]${C_RESET} $*"; }
error()   { echo -e "${C_RED}[✗]${C_RESET} ${C_BOLD}$*${C_RESET}" >&2; }

# Portable timeout runner
run_with_timeout() {
    local duration="$1"
    shift
    if command -v timeout &>/dev/null; then
        timeout "$duration" "$@"
    elif command -v gtimeout &>/dev/null; then
        gtimeout "$duration" "$@"
    else
        "$@"
    fi
}

check_repo_sync_status() {
    cd -- "$REPO_DIR" || return 0

    if ! git rev-parse --is-inside-work-tree &>/dev/null; then
        return 0
    fi

    if ! git remote get-url origin &>/dev/null; then
        return 0
    fi

    local local_commit
    local_commit=$(git rev-parse HEAD 2>/dev/null || true)
    [[ -z "$local_commit" ]] && return 0

    # Only a published release tag triggers a notification. New commits on the
    # branch are not announced on their own; the user pulls them when they
    # explicitly ask for it.
    local latest_tag tag_commit=""
    latest_tag=$(run_with_timeout 4 git ls-remote --tags --sort="v:refname" origin 2>/dev/null | grep -v '\^{}' | tail -n1 | sed 's/.*refs\/tags\///' || true)
    if [[ -n "$latest_tag" && "$latest_tag" =~ ^v?[0-9]+(\.[0-9]+)*([a-zA-Z0-9._-]+)?$ ]]; then
        tag_commit=$(run_with_timeout 4 git ls-remote --tags origin "refs/tags/$latest_tag*" 2>/dev/null | tail -n1 | awk '{print $1}')
    fi

    local is_synced=true
    local update_reason=""

    if [[ -n "$tag_commit" && "$tag_commit" != "$local_commit" ]]; then
        if ! git merge-base --is-ancestor "$tag_commit" "$local_commit" 2>/dev/null; then
            is_synced=false
            update_reason="New release ${latest_tag}"
        fi
    fi

    mkdir -p -m 700 "$CACHE_DIR"
    if [[ "$is_synced" == false ]]; then
        local temp_pending="${PENDING_UPDATE_FILE}.tmp.$$"
        echo "${update_reason}" > "$temp_pending"
        mv -f "$temp_pending" "$PENDING_UPDATE_FILE"
        chmod 600 "$PENDING_UPDATE_FILE" 2>/dev/null || true
    else
        rm -f "$PENDING_UPDATE_FILE"
    fi
}

check_and_print_pending_notification() {
    # Check sync dynamically with rate-limit
    local now
    now=$(date +%s)
    local last=0
    [[ -f "$LAST_CHECK_FILE" ]] && last=$(cat "$LAST_CHECK_FILE" 2>/dev/null || echo 0)
    [[ "$last" =~ ^[0-9]+$ ]] || last=0

    if (( (now - last) >= 300 )) || [[ ! -f "$PENDING_UPDATE_FILE" ]]; then
        mkdir -p "$CACHE_DIR"
        echo "$now" > "$LAST_CHECK_FILE"
        check_repo_sync_status
    fi

    if [[ -f "$PENDING_UPDATE_FILE" ]]; then
        local pending_msg
        pending_msg=$(cat "$PENDING_UPDATE_FILE" 2>/dev/null || true)
        if [[ -n "$pending_msg" ]]; then
            echo -e "${C_YELLOW}${pending_msg}${C_RESET}"
            echo "  Choose option 4 to review and sync."
            echo -e "${C_DIM}------------------------------------------------------------${C_RESET}"
        fi
    fi
}

print_banner() {
    echo -e "${C_BOLD}rvs — AI Agent Setup & Sync${C_RESET}"
    echo -e "${C_DIM}------------------------------------------------------------${C_RESET}"
    check_and_print_pending_notification
}

# Prompt user for input with safe default fallback and EOF resilience
prompt_input() {
    local prompt="$1"
    local default_val="$2"
    local var_name="$3"

    local input=""
    # When the script is piped through `curl ... | bash`, stdin carries the
    # script itself, so the answer has to be read from the terminal instead.
    if [[ -t 0 ]]; then
        if ! read -r -p "$prompt" input; then
            echo ""
            input="$default_val"
        fi
    elif [[ -e /dev/tty ]]; then
        if ! read -r -p "$prompt" input < /dev/tty; then
            echo ""
            input="$default_val"
        fi
    else
        input="$default_val"
    fi
    printf -v "$var_name" "%s" "${input:-$default_val}"
}
# Set AG_* flags once; shared by diagnostics and the setup wizard.
detect_agents() {
    AG_ANTIGRAVITY=false
    AG_CLAUDE=false
    AG_CURSOR=false
    AG_OPENCODE=false

    [[ -d "$HOME/.gemini" ]] && AG_ANTIGRAVITY=true
    (command -v claude &>/dev/null || [[ -d "$HOME/.config/Claude" || -d "$HOME/Library/Application Support/Claude" ]]) && AG_CLAUDE=true
    ([[ -d "$HOME/.cursor" || -d "$HOME/Library/Application Support/Cursor" || -d "$HOME/.config/Cursor" ]]) && AG_CURSOR=true
    (command -v opencode &>/dev/null || [[ -d "$OPENCODE_CONFIG_DIR" ]]) && AG_OPENCODE=true
    return 0
}

# =============================================================================
# 1. Pre-flight Dependency & Agent Diagnostic (Notification-Only, No Auto-Install)
# =============================================================================
run_preflight_diagnostics() {
    local show_summary="${1:-false}"
    local has_errors=false
    local missing_required=()
    local missing_warnings=()

    # 1. Python 3 Check (Version >= 3.9)
    local py_status="${C_RED}missing${C_RESET}"
    if command -v python3 &>/dev/null; then
        local py_ver
        py_ver=$(python3 -c 'import sys; print(f"v{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")' 2>/dev/null || echo "detected")
        if python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null; then
            py_status="${C_GREEN}OK${C_RESET} ($py_ver)"
        else
            py_status="${C_YELLOW}outdated${C_RESET} ($py_ver, need >= 3.9)"
            missing_required+=("python3")
            has_errors=true
        fi
    else
        missing_required+=("python3")
        has_errors=true
    fi

    # 2. Java Runtime Environment / JDK Check (Version >= 8 for APK analysis)
    local java_status="${C_YELLOW}missing${C_RESET}"
    local java_cmd=""
    if [[ -n "${JAVA_HOME:-}" && -x "${JAVA_HOME}/bin/java" ]]; then
        java_cmd="${JAVA_HOME}/bin/java"
    elif command -v java &>/dev/null; then
        java_cmd="java"
    fi

    if [[ -n "$java_cmd" ]]; then
        local raw_ver=""
        if raw_ver=$(run_with_timeout 3 "$java_cmd" -version 2>&1) && [[ -n "$raw_ver" ]]; then
            local java_ver=""
            if [[ "$raw_ver" =~ version[[:space:]]+\"([^\"]+)\" ]]; then
                java_ver="${BASH_REMATCH[1]}"
            elif [[ "$raw_ver" =~ build[[:space:]]+([0-9]+(\.[0-9]+)*) ]]; then
                java_ver="${BASH_REMATCH[1]}"
            fi

            local java_type="JRE"
            local javac_cmd=""
            if [[ -n "${JAVA_HOME:-}" && -x "${JAVA_HOME}/bin/javac" ]]; then
                javac_cmd="${JAVA_HOME}/bin/javac"
            elif command -v javac &>/dev/null; then
                javac_cmd="javac"
            fi
            if [[ -n "$javac_cmd" ]] && run_with_timeout 2 "$javac_cmd" -version &>/dev/null; then
                java_type="JDK"
            fi

            local major_ver=0
            if [[ "$java_ver" =~ ^1\.([0-9]+) ]]; then
                major_ver="${BASH_REMATCH[1]}"
            elif [[ "$java_ver" =~ ^([0-9]+) ]]; then
                major_ver="${BASH_REMATCH[1]}"
            fi

            if [[ $major_ver -gt 0 && $major_ver -lt 8 ]]; then
                java_status="${C_YELLOW}outdated${C_RESET} (v${java_ver:-unknown}, need >= 8)"
                missing_warnings+=("Java is outdated (v${java_ver:-unknown}); version >= 8 is recommended for APK analysis.")
            elif [[ -n "$java_ver" ]]; then
                java_status="${C_GREEN}OK${C_RESET} (v${java_ver}, ${java_type})"
            else
                java_status="${C_GREEN}OK${C_RESET} (${java_type})"
            fi
        else
            missing_warnings+=("Java is missing; APK deep analysis will be limited.")
        fi
    else
        missing_warnings+=("Java is missing; APK deep analysis will be limited.")
    fi

    # 2b. Apktool Check (Binary in PATH or standalone JAR via Java; Non-Fatal & Optional)
    local apktool_status="${C_DIM}not found (optional)${C_RESET}"
    local apktool_cmd=""
    local apktool_jar=""

    # Check 1: Binary executable in PATH or explicit APKTOOL_PATH
    if [[ -n "${APKTOOL_PATH:-}" ]]; then
        if [[ -x "$APKTOOL_PATH" ]]; then
            apktool_cmd="$APKTOOL_PATH"
        fi
    elif command -v apktool &>/dev/null; then
        apktool_cmd="apktool"
    elif [[ -x "$HOME/.local/bin/apktool" ]]; then
        apktool_cmd="$HOME/.local/bin/apktool"
    elif [[ -x "/usr/local/bin/apktool" ]]; then
        apktool_cmd="/usr/local/bin/apktool"
    elif [[ -x "/usr/bin/apktool" ]]; then
        apktool_cmd="/usr/bin/apktool"
    fi

    # Check 2: Standalone JAR file in standard locations
    if [[ -z "$apktool_cmd" ]]; then
        if [[ -n "${APKTOOL_JAR:-}" ]]; then
            if [[ -f "$APKTOOL_JAR" ]]; then
                apktool_jar="$APKTOOL_JAR"
            fi
        else
            local jar_candidates=(
                "$HOME/.local/opt/apktool/apktool.jar"
                "$HOME/.local/share/apktool/apktool.jar"
                "/usr/local/bin/apktool.jar"
                "/usr/local/share/apktool/apktool.jar"
                "/usr/share/java/apktool.jar"
                "/usr/share/java/apktool/apktool.jar"
                "/opt/apktool/apktool.jar"
                "/usr/local/lib/apktool.jar"
            )
            for cand in "${jar_candidates[@]}"; do
                if [[ -f "$cand" ]]; then
                    apktool_jar="$cand"
                    break
                fi
            done
        fi
    fi

    # Check 3: Extract version string if runner or jar+java exists
    local apktool_raw=""
    if [[ -n "$apktool_cmd" ]]; then
        apktool_raw=$(run_with_timeout 3 "$apktool_cmd" --version 2>&1 || run_with_timeout 3 "$apktool_cmd" -version 2>&1 || true)
    elif [[ -n "$apktool_jar" && -n "$java_cmd" ]]; then
        apktool_raw=$(run_with_timeout 3 "$java_cmd" -jar "$apktool_jar" --version 2>&1 || run_with_timeout 3 "$java_cmd" -jar "$apktool_jar" -version 2>&1 || true)
    fi

    if [[ -n "$apktool_cmd" || ( -n "$apktool_jar" && -n "$java_cmd" ) ]]; then
        local apktool_ver=""
        if [[ "$apktool_raw" =~ ([0-9]+(\.[0-9]+)+(-[a-zA-Z0-9._]+)?) ]]; then
            apktool_ver="${BASH_REMATCH[1]}"
            apktool_ver="${apktool_ver#v}"
            apktool_status="${C_GREEN}OK${C_RESET} (v${apktool_ver})"
        else
            apktool_status="${C_GREEN}OK${C_RESET}"
        fi
    fi

    # 3. radare2 (r2) Check
    local r2_status="${C_YELLOW}not found${C_RESET}"
    if command -v radare2 &>/dev/null; then
        local r2_ver
        r2_ver=$(radare2 -v 2>/dev/null | head -n1 | awk '{print $2}' || echo "detected")
        r2_status="${C_GREEN}OK${C_RESET} (v$r2_ver)"
    else
        missing_warnings+=("radare2 is missing; static/ESIL analysis will be limited.")
    fi

    # 4. Core CLI tools (git, jq)
    local git_status="${C_RED}missing${C_RESET}"
    if command -v git &>/dev/null; then
        git_status="${C_GREEN}OK${C_RESET}"
    else
        missing_required+=("git")
        has_errors=true
    fi

    local jq_status="${C_RED}missing${C_RESET}"
    if command -v jq &>/dev/null; then
        jq_status="${C_GREEN}OK${C_RESET}"
    else
        missing_required+=("jq")
        has_errors=true
    fi

    # 5. Cargo (Optional, for building from source)
    local cargo_status="${C_DIM}not found${C_RESET}"
    if command -v cargo &>/dev/null; then
        local cargo_ver
        cargo_ver=$(cargo --version 2>/dev/null | awk '{print $2}' || echo "detected")
        cargo_status="${C_GREEN}OK${C_RESET} ($cargo_ver)"
    fi

    # 6. rvs CLI Shortcut & Symlink Diagnostic
    local rvs_cli_status="${C_DIM}not installed${C_RESET}"
    if [[ -L "$HOME/.local/bin/rvs" ]]; then
        local link_dest
        link_dest="$(readlink "$HOME/.local/bin/rvs" 2>/dev/null || echo "symlink")"
        rvs_cli_status="${C_GREEN}OK${C_RESET} (symlink -> $link_dest)"
    elif [[ -e "$HOME/.local/bin/rvs" ]]; then
        rvs_cli_status="${C_YELLOW}static binary (symlink recommended)${C_RESET}"
        missing_warnings+=("$HOME/.local/bin/rvs is not a symlink; re-link it to $RVS_BIN.")
    fi

    # 7. Agent Detection
    detect_agents

    # Display Diagnostic Table
    if [[ "$show_summary" == true || "$has_errors" == true ]]; then
        echo -e "${C_BOLD}Environment${C_RESET}"
        echo -e "  User      : ${C_CYAN}${USER:-$(whoami)}${C_RESET}"
        echo -e "  Repo      : ${C_CYAN}$REPO_DIR${C_RESET}"
        echo -e "  rvs CLI   : $rvs_cli_status"
        echo -e "  Python 3  : $py_status"
        echo -e "  Java      : $java_status"
        echo -e "  Apktool   : $apktool_status"
        echo -e "  radare2   : $r2_status"
        echo -e "  Git       : $git_status"
        echo -e "  jq        : $jq_status"
        echo -e "  Cargo     : $cargo_status"
        echo ""
        echo -e "${C_BOLD}Agents${C_RESET}"
        echo -e "  Antigravity : $([[ "$AG_ANTIGRAVITY" == true ]] && echo "${C_GREEN}yes${C_RESET}" || echo "${C_DIM}no${C_RESET}")"
        echo -e "  Claude      : $([[ "$AG_CLAUDE" == true ]] && echo "${C_GREEN}yes${C_RESET}" || echo "${C_DIM}no${C_RESET}")"
        echo -e "  Cursor      : $([[ "$AG_CURSOR" == true ]] && echo "${C_GREEN}yes${C_RESET}" || echo "${C_DIM}no${C_RESET}")"
        echo -e "  OpenCode    : $([[ "$AG_OPENCODE" == true ]] && echo "${C_GREEN}yes${C_RESET}" || echo "${C_DIM}no${C_RESET}")"
        echo -e "${C_DIM}------------------------------------------------------------${C_RESET}"

        if [[ ${#missing_required[@]} -gt 0 ]]; then
            echo ""
            error "Missing required dependencies: ${missing_required[*]}"
            echo ""
            return 1
        fi

        if [[ ${#missing_warnings[@]} -gt 0 ]]; then
            for w in "${missing_warnings[@]}"; do
                warn "$w"
            done
            echo ""
        fi
    fi

    return 0
}

# =============================================================================
# 2. MCP Proxy (Non-blocking launcher for Agents)
# =============================================================================
run_mcp_launcher() {
    # Notify-only release check. The check runs inline (no detached process),
    # is rate-limited to once a day and only records a marker; it never
    # downloads, pulls or rebuilds anything on its own.
    local now
    now=$(date +%s)
    local last=0

    if [[ -f "$LAST_CHECK_FILE" ]]; then
        local raw_last
        raw_last=$(cat "$LAST_CHECK_FILE" 2>/dev/null || echo 0)
        [[ "$raw_last" =~ ^[0-9]+$ ]] && last="$raw_last"
    fi

    if (( (now - last) >= 86400 )); then
        mkdir -p "$CACHE_DIR"
        echo "$now" > "$LAST_CHECK_FILE"
        check_repo_sync_status
    fi

    exec python3 "$HARNESS_PATH" --mcp
}

# =============================================================================
# 3. Binary Resolution (Pre-built download or fast Cargo build)
# =============================================================================

# Commit the current checkout points at.
repo_head_commit() {
    git -C "$REPO_DIR" rev-parse HEAD 2>/dev/null || true
}

# Tag that points exactly at HEAD, or an empty string when HEAD is not a tag.
repo_exact_tag() {
    git -C "$REPO_DIR" describe --tags --exact-match 2>/dev/null || true
}

# Nearest tag with its distance, e.g. "v0.4.4-4-g63df233".
repo_describe_tag() {
    git -C "$REPO_DIR" describe --tags --abbrev=0 2>/dev/null || true
}

# Commit the given tag points at.
tag_commit() {
    git -C "$REPO_DIR" rev-list -n 1 "$1" 2>/dev/null || true
}

# Commit a built binary was produced from, read back from the binary itself.
binary_build_commit() {
    local bin="$1"
    [[ -x "$bin" ]] || return 1
    local raw
    raw=$("$bin" build-info 2>/dev/null) || return 1
    printf '%s' "$raw" | jq -r '.commit // ""' 2>/dev/null || true
}

# True when both commits are known and identical.
commits_match() {
    local a="$1" b="$2"
    [[ -n "$a" && -n "$b" ]] || return 1
    [[ "$a" == "$b" ]]
}

# Releases whose binaries match the current checkout exactly.
# Only a tag pointing at HEAD qualifies; a tag on an older commit does not,
# because the sources may have changed without a version bump.
matching_release_tag() {
    local head="$1" tag="$2"
    local tag_commit_value
    tag_commit_value=$(tag_commit "$tag")
    commits_match "$head" "$tag_commit_value"
}

download_prebuilt_binary() {
    local tag="$1"
    local os_arch=""

    case "$(uname -s)-$(uname -m)" in
        Linux-x86_64)   os_arch="linux-x86_64" ;;
        Linux-aarch64)  os_arch="linux-aarch64" ;;
        Darwin-arm64)   os_arch="macos-arm64" ;;
        Darwin-x86_64)  os_arch="macos-x86_64" ;;
        *)              return 1 ;;
    esac

    # Sanitize tag parameter to prevent command/URL manipulation
    if [[ ! "$tag" =~ ^(latest|v?[0-9]+(\.[0-9]+)*([a-zA-Z0-9._-]+)?)$ ]]; then
        warn "Invalid release tag format: $tag"
        return 1
    fi

    local base_url="https://github.com/Anhdeface/rvs/releases/download/${tag}"
    [[ "$tag" == "latest" ]] && base_url="https://github.com/Anhdeface/rvs/releases/latest/download"
    local download_url="${base_url}/rvs-${os_arch}"
    local checksum_url="${download_url}.sha256"

    log "Downloading pre-built binary ($os_arch)..."
    mkdir -p -m 755 "$REPO_DIR/target/release"
    local temp_bin="$REPO_DIR/target/release/rvs.tmp.$$"

    if run_with_timeout 120 curl -fsSL -o "$temp_bin" "$download_url" 2>/dev/null; then
        # Supply-chain integrity check: the SHA256 published next to the
        # binary must match. A missing checksum is an error unless the user
        # explicitly allows an unverified download.
        local temp_sha="${temp_bin}.sha256"
        if run_with_timeout 15 curl -fsSL -o "$temp_sha" "$checksum_url" 2>/dev/null; then
            local expected_hash actual_hash
            expected_hash=$(awk '{print $1}' "$temp_sha" 2>/dev/null || true)
            if command -v sha256sum &>/dev/null; then
                actual_hash=$(sha256sum "$temp_bin" | awk '{print $1}')
            elif command -v shasum &>/dev/null; then
                actual_hash=$(shasum -a 256 "$temp_bin" | awk '{print $1}')
            fi

            rm -f "$temp_sha"
            if [[ -z "$expected_hash" || -z "$actual_hash" ]]; then
                error "Could not read the published SHA256 for $os_arch."
                rm -f "$temp_bin"
                return 1
            fi
            if [[ "$expected_hash" != "$actual_hash" ]]; then
                error "Checksum mismatch for $download_url"
                rm -f "$temp_bin"
                return 1
            fi
            info "Checksum verified."
        elif [[ "$ALLOW_MISSING_CHECKSUM" == true ]]; then
            # The user accepted an unverified download.
            rm -f "$temp_sha"
            warn "No SHA256 published for $os_arch; continuing without verification."
        else
            rm -f "$temp_sha"
            error "No SHA256 published for $os_arch; refusing to install an unverified binary."
            rm -f "$temp_bin"
            return 1
        fi

        # Provenance check: the binary itself records the commit it was built
        # from. Verify it against the checkout so a mismatching binary is
        # never installed.
        local expected_commit binary_commit_value
        expected_commit=$(repo_head_commit)
        binary_commit_value=$(binary_build_commit "$temp_bin")
        if [[ -n "$expected_commit" && -n "$binary_commit_value" ]]; then
            if ! commits_match "$expected_commit" "$binary_commit_value"; then
                error "Downloaded binary was built from ${binary_commit_value:0:7}, not from ${expected_commit:0:7}."
                rm -f "$temp_bin"
                return 1
            fi
            info "Provenance verified."
        else
            warn "Binary does not report its build commit; skipping provenance verification."
        fi

        mv -f "$temp_bin" "$RVS_BIN"
        chmod 755 "$RVS_BIN"
        success "Binary downloaded: $RVS_BIN"
        return 0
    fi

    rm -f "$temp_bin" "${temp_bin}.sha256"
    return 1
}

# Resolves the release tag whose binary matches the current checkout.
# A tag only qualifies when it points at exactly the same commit as HEAD.
resolve_matching_tag() {
    local head="$1"
    local exact_tag="$2"

    if [[ -n "$exact_tag" ]] && matching_release_tag "$head" "$exact_tag"; then
        printf '%s' "$exact_tag"
        return 0
    fi
    return 1
}

# Reports whether the checkout differs from the nearest release tag.
checkout_is_ahead_of_release() {
    local head="$1" nearest="$2"
    local nearest_commit
    nearest_commit=$(tag_commit "$nearest")
    commits_match "$head" "$nearest_commit" && return 1
    return 0
}

# Describes how the current checkout relates to the nearest release tag.
# Sets: UNRELEASED_AHEAD, UNRELEASED_NEAREST, UNRELEASED_HEAD.
unreleased_build_context() {
    UNRELEASED_HEAD=$(repo_head_commit)
    UNRELEASED_NEAREST=$(repo_describe_tag)
    UNRELEASED_AHEAD=true

    if [[ -n "$UNRELEASED_NEAREST" ]]; then
        if ! checkout_is_ahead_of_release "$UNRELEASED_HEAD" "$UNRELEASED_NEAREST"; then
            UNRELEASED_AHEAD=false
        fi
    fi
}

# Warns that the sources are not part of a published release and asks the
# user to accept the risk before a local build is performed.
# The wording is intentionally explicit: building unreleased code can fail,
# conflict or behave unexpectedly, and the author does not take responsibility.
confirm_unreleased_build() {
    local interactive="${1:-true}"

    if [[ "${UNRELEASED_AHEAD:-true}" == false ]]; then
        # The sources are a published release, the user only asked for a
        # local build instead of the published binary.
        warn "This checkout is exactly at release ${UNRELEASED_NEAREST:-unknown}."
        warn "A local build is still compiled from source and may behave differently."
        echo ""
    else
        if [[ -n "${UNRELEASED_NEAREST:-}" ]]; then
            warn "This checkout is ahead of release $UNRELEASED_NEAREST."
        else
            warn "This checkout does not match any published release."
        fi
        warn "The sources may be unstable and a local build can fail or conflict."
        warn "The author does not take responsibility for building unreleased code."
        echo ""
    fi

    if [[ "$interactive" != true ]]; then
        return 1
    fi

    local accept=""
    printf 'Type "yes, i accept" to build from these unreleased sources: '
    # The answer comes from the terminal, not from a piped script.
    if [[ -t 0 ]]; then
        read -r accept || accept=""
    elif [[ -e /dev/tty ]]; then
        read -r accept < /dev/tty || accept=""
    else
        accept=""
    fi
    if [[ -z "$accept" ]]; then
        echo ""
        info "Canceled."
        return 1
    fi
    if [[ "$accept" != "yes, i accept" ]]; then
        info "Confirmation not given. Skipping the local build."
        return 1
    fi
    echo ""
    return 0
}

# Builds the binary locally from the current sources.
build_rvs_binary_local() {
    if ! command -v cargo &>/dev/null; then
        warn "Pre-built binary unavailable and Cargo is not installed. Skipping build."
        return 1
    fi

    log "Building rvs with cargo from the current sources..."
    if (cd "$REPO_DIR" && cargo build --release --bin rvs); then
        success "Binary ready: $RVS_BIN"
        return 0
    fi
    warn "Cargo build failed. Continuing with harness/existing binary."
    return 1
}

build_rvs_binary() {
    local interactive="${1:-true}"
    local mode="${2:-auto}"
    local head exact_tag

    # A standalone installation has no source checkout, so there is nothing
    # to compile. The release binary is already in place.
    if ! has_source_checkout; then
        if [[ -f "$RVS_BIN" ]]; then
            info "Using the release binary: $RVS_BIN"
            return 0
        fi
        warn "No release binary at $RVS_BIN. Re-run the installer to fetch it."
        return 1
    fi

    unreleased_build_context
    head="$UNRELEASED_HEAD"
    exact_tag=$(repo_exact_tag)

    # An explicit rebuild always compiles the current sources locally.
    if [[ "$mode" == "local" ]]; then
        confirm_unreleased_build "$interactive" || return 1
        build_rvs_binary_local
        return $?
    fi

    # 1. The checkout sits exactly on a release tag: the published binary is
    #    guaranteed to match the sources, so use it.
    local matching_tag=""
    matching_tag=$(resolve_matching_tag "$head" "$exact_tag")
    if [[ -n "$matching_tag" ]]; then
        info "Checkout matches release $matching_tag exactly."
        if download_prebuilt_binary "$matching_tag"; then
            return 0
        fi
        warn "Pre-built binary for $matching_tag could not be downloaded."
    fi

    # 2. The checkout is ahead of the nearest release tag. The published
    #    binary would not correspond to these sources, so a local build is
    #    required. This always carries a risk of conflicts or breakage, which
    #    the user has to accept explicitly.
    if [[ "$UNRELEASED_AHEAD" == true ]]; then
        confirm_unreleased_build "$interactive" || return 1
        build_rvs_binary_local
        return $?
    fi

    # 3. No release relationship could be established: build locally.
    build_rvs_binary_local
}

setup_terminal_shortcut() {
    if [[ -f "$RVS_BIN" ]]; then
        mkdir -p "$HOME/.local/bin"
        ln -sfn "$RVS_BIN" "$HOME/.local/bin/rvs"
        success "Linked $HOME/.local/bin/rvs -> $RVS_BIN"
        ensure_local_bin_in_path
    else
        warn "Binary not found at $RVS_BIN. Skipping shortcut."
    fi
}

ensure_local_bin_in_path() {
    # Make the CLI reachable from anywhere. Most distributions already ship a
    # ~/.profile entry for ~/.local/bin, so this is usually a no-op.
    local profile="$HOME/.profile"
    if [[ ":${PATH:-}:" == *":$HOME/.local/bin:"* ]]; then
        return 0
    fi

    local rc_file=""
    for candidate in "$HOME/.bashrc" "$HOME/.zshrc" "$profile"; do
        [[ -f "$candidate" ]] && { rc_file="$candidate"; break; }
    done
    if [[ -z "$rc_file" ]]; then
        rc_file="$profile"
        touch "$rc_file"
    fi

    if ! grep -qF "$HOME/.local/bin" "$rc_file" 2>/dev/null; then
        printf '\n# Added by the rvs installer\nexport PATH="$HOME/.local/bin:$PATH"\n' >> "$rc_file"
        success "Added $HOME/.local/bin to PATH in $rc_file."
        info "Open a new terminal for the 'rvs' command to become available."
    fi
}

ensure_rvs_cli_setup() {
    local interactive="${1:-true}"
    local rvs_target="$HOME/.local/bin/rvs"

    if [[ -L "$rvs_target" ]]; then
        local link_dest
        link_dest="$(readlink "$rvs_target" 2>/dev/null || echo "target/release/rvs")"
        info "rvs CLI already linked ($rvs_target -> $link_dest)."
        if [[ ! -f "$RVS_BIN" ]]; then
            log "Local binary missing. Fetching or building..."
            build_rvs_binary
        fi
        return 0
    elif [[ -e "$rvs_target" ]]; then
        echo ""
        warn "$rvs_target is a static binary, not a symlink."
        echo "  Re-link it to $RVS_BIN so updates apply automatically."
        if [[ "$interactive" == true ]]; then
            local fix_sym="Y"
            prompt_input "  Convert to symlink? [Y/n]: " "Y" fix_sym
            if [[ "$fix_sym" =~ ^[Yy]$ ]]; then
                [[ ! -f "$RVS_BIN" ]] && build_rvs_binary
                mkdir -p "$HOME/.local/bin"
                ln -sfn "$RVS_BIN" "$rvs_target"
                success "Linked: $rvs_target -> $RVS_BIN"
            else
                info "Keeping the existing binary."
            fi
        fi
        return 0
    else
        # Not installed yet: ask for the first time
        echo ""
        log "rvs CLI is not installed."
        if [[ "$interactive" == true ]]; then
            local install_cli="Y"
            prompt_input "Install rvs CLI at ~/.local/bin/rvs? [Y/n]: " "Y" install_cli
            if [[ "$install_cli" =~ ^[Yy]$ ]]; then
                [[ ! -f "$RVS_BIN" ]] && build_rvs_binary
                setup_terminal_shortcut
            else
                info "Skipped CLI setup."
            fi
        fi
        return 0
    fi
}

manage_rvs_cli_menu() {
    while true; do
        echo ""
        echo -e "${C_BOLD}rvs CLI${C_RESET}"
        echo "  Binary : $RVS_BIN ($([[ -f "$RVS_BIN" ]] && echo "${C_GREEN}ready${C_RESET}" || echo "${C_YELLOW}missing${C_RESET}"))"
        local link_info="${C_DIM}not installed${C_RESET}"
        if [[ -L "$HOME/.local/bin/rvs" ]]; then
            link_info="${C_GREEN}-> $(readlink "$HOME/.local/bin/rvs")${C_RESET}"
        elif [[ -e "$HOME/.local/bin/rvs" ]]; then
            link_info="${C_YELLOW}static file${C_RESET}"
        fi
        echo -e "  CLI    : $HOME/.local/bin/rvs ($link_info)"
        echo ""
        echo "  1) Rebuild binary"
        echo "  2) Create/update symlink"
        echo "  3) Show version"
        echo "  0) Back"
        echo ""
        local cli_choice=""
        prompt_input "Select [0-3]: " "" cli_choice
        [[ -z "$cli_choice" ]] && return 0
        case "$cli_choice" in
            1)
                build_rvs_binary true local
                setup_terminal_shortcut
                echo ""
                prompt_input "Press Enter to return..." "" unused
                ;;
            2)
                [[ ! -f "$RVS_BIN" ]] && build_rvs_binary
                setup_terminal_shortcut
                echo ""
                prompt_input "Press Enter to return..." "" unused
                ;;
            3)
                if command -v rvs &>/dev/null; then
                    success "System CLI: $(rvs --version)"
                elif [[ -f "$RVS_BIN" ]]; then
                    success "Local Binary: $("$RVS_BIN" --version)"
                else
                    warn "rvs is not found in PATH or target/release/rvs."
                fi
                echo ""
                prompt_input "Press Enter to return..." "" unused
                ;;
            0|q|Q)
                return 0
                ;;
            *)
                warn "Invalid selection."
                sleep 1
                ;;
        esac
    done
}

# =============================================================================
# 4. Sparse-Checkout Management (Include / Exclude Test Suites)
# =============================================================================
configure_test_suite_sparse() {
    local include_tests="$1"
    if ! git rev-parse --is-inside-work-tree &>/dev/null; then
        return 0
    fi

    if [[ "$include_tests" == false ]]; then
        log "Excluding tests..."
        if git sparse-checkout set --no-cone '/*' '!/tests' '!/.agents' 2>/dev/null; then
            success "Tests excluded."
        else
            rm -rf "$REPO_DIR/tests" "$REPO_DIR/.agents"
            info "Removed local test folders."
        fi
    else
        log "Restoring tests..."
        git sparse-checkout disable 2>/dev/null || true
        success "Tests included."
    fi
}

# =============================================================================
# 5. Manual Setup Export (Zero automated modifications)
# =============================================================================
export_manual_mcp_config() {
    # Dynamically generated config with exact local user paths. The path is
    # passed through jq so a directory containing quotes or backslashes cannot
    # break the JSON.
    local args_json
    args_json=$(jq -cn --arg harness "$HARNESS_PATH" '[$harness, "--mcp"]') || return 0

    cat << JSON_EOF > "$MANUAL_CONFIG_FILE"
{
  "mcpServers": {
    "rvs": {
      "command": "python3",
      "args": $args_json
    }
  }
}
JSON_EOF

    echo ""
    echo -e "${C_BOLD}Manual MCP config${C_RESET} (saved to $MANUAL_CONFIG_FILE)"
    echo -e "${C_DIM}Repo: $REPO_DIR${C_RESET}"
    echo ""
    echo -e "${C_CYAN}$(cat "$MANUAL_CONFIG_FILE")${C_RESET}"
    echo ""
    echo "Add this block to:"
    echo "  Antigravity    : ~/.gemini/config/mcp_config.json"
    echo "  Claude Desktop : ~/.config/Claude/claude_desktop_config.json"
    echo "  Claude Code    : claude mcp add rvs -- python3 \"$HARNESS_PATH\" --mcp"
    echo "  Cursor         : ~/.cursor/mcp.json"
    echo "  OpenCode       : opencode mcp add rvs --global -- python3 \"$HARNESS_PATH\" --mcp"
    echo ""
    echo "Skill: copy or link $SKILL_SRC"
    echo ""
    info "Manual setup does not enable the release notification check."
}

# =============================================================================
# 6. Core Agent Configuration
# =============================================================================
attach_skill_to_dir() {
    local target_dir="$1"
    local agent_name="$2"
    local mode="$3"

    mkdir -p "$target_dir"
    local target_file="$target_dir/SKILL.md"

    if [[ "$mode" == "copy" ]]; then
        cp -f "$SKILL_SRC" "$target_file"
        info "[$agent_name] Copied SKILL.md"
    else
        ln -sfn "$SKILL_SRC" "$target_file"
        info "[$agent_name] Symlinked SKILL.md"
    fi
}

get_mcp_cmd_and_args() {
    local use_lazy="$1"
    # The lazy mode proxies through this script. It is only available in a
    # source checkout: a standalone installation has no repository, so the
    # daily sync check would have nothing to compare against. Both installers
    # start the harness directly in that case.
    if [[ "$use_lazy" == true && "$IS_SOURCE_CHECKOUT" == true ]]; then
        echo "$REPO_DIR/install.sh"
        echo '["--mcp-proxy"]'
    else
        # The path is escaped by jq so a directory containing quotes or
        # backslashes cannot break the JSON.
        local args_json
        args_json=$(jq -cn --arg harness "$HARNESS_PATH" '[$harness, "--mcp"]') || args_json='[]'
        echo "python3"
        echo "$args_json"
    fi
}

safe_merge_mcp_config() {
    local config_file="$1"
    local mcp_cmd="$2"
    local mcp_args="$3"

    local config_dir
    config_dir="$(dirname -- "$config_file")"
    mkdir -p -m 755 "$config_dir"

    # Avoid writing through unexpected or dangling symlinks
    if [[ -L "$config_file" ]]; then
        local resolved_target
        resolved_target="$(readlink -f "$config_file" 2>/dev/null || true)"
        if [[ -n "$resolved_target" ]]; then
            config_file="$resolved_target"
        fi
    fi

    if [[ ! -s "$config_file" ]] || ! jq empty "$config_file" 2>/dev/null; then
        echo '{"mcpServers":{}}' > "$config_file"
    fi

    cp -f "$config_file" "${config_file}.bak"

    local updated_json
    if updated_json=$(jq \
        --arg cmd "$mcp_cmd" \
        --argjson args "$mcp_args" \
        '.mcpServers.rvs = { "command": $cmd, "args": $args }' \
        "$config_file" 2>/dev/null); then
        if [[ -n "$updated_json" ]] && echo "$updated_json" | jq empty 2>/dev/null; then
            local temp_cfg="${config_file}.tmp.$$"
            echo "$updated_json" > "$temp_cfg"
            mv -f "$temp_cfg" "$config_file"
            chmod 644 "$config_file" 2>/dev/null || true
            return 0
        fi
    fi

    error "Failed to generate valid JSON for $config_file. Restored backup."
    cp -f "${config_file}.bak" "$config_file"
    return 1
}

safe_merge_opencode_config() {
    # OpenCode stores MCP servers under "mcp.servers" instead of "mcpServers".
    local config_file="$1"
    local mcp_cmd="$2"
    local mcp_args="$3"

    local config_dir
    config_dir="$(dirname -- "$config_file")"
    mkdir -p -m 755 "$config_dir"

    if [[ ! -s "$config_file" ]] || ! jq empty "$config_file" 2>/dev/null; then
        echo '{"mcp":{"servers":{}}}' > "$config_file"
    fi

    cp -f "$config_file" "${config_file}.bak"

    local updated_json
    if updated_json=$(jq \
        --arg cmd "$mcp_cmd" \
        --argjson args "$mcp_args" \
        '.mcp.servers.rvs = { "command": $cmd, "args": $args }' \
        "$config_file" 2>/dev/null); then
        if [[ -n "$updated_json" ]] && echo "$updated_json" | jq empty 2>/dev/null; then
            local temp_cfg="${config_file}.tmp.$$"
            echo "$updated_json" > "$temp_cfg"
            mv -f "$temp_cfg" "$config_file"
            chmod 644 "$config_file" 2>/dev/null || true
            return 0
        fi
    fi

    error "Failed to generate valid JSON for $config_file. Restored backup."
    cp -f "${config_file}.bak" "$config_file"
    return 1
}

export_antigravity_tools() {
    local schemas_dir="$HOME/.gemini/antigravity-cli/mcp/rvs"
    mkdir -p "$schemas_dir"

    local tools_json
    tools_json=$(python3 "$HARNESS_PATH" --export-tools mcp 2>/dev/null) || return 0
    echo "$tools_json" | jq -c '.[] | {name, description, parameters: .inputSchema}' | while read -r tool; do
        local tool_name
        tool_name=$(echo "$tool" | jq -r .name)
        echo "$tool" > "$schemas_dir/${tool_name}.json"
    done
}

configure_antigravity_core() {
    local use_lazy="$1"
    local skill_mode="$2"

    local cmd args_json
    { read -r cmd; read -r args_json; } < <(get_mcp_cmd_and_args "$use_lazy")

    local config_file="$HOME/.gemini/config/mcp_config.json"
    safe_merge_mcp_config "$config_file" "$cmd" "$args_json"
    export_antigravity_tools

    attach_skill_to_dir "$HOME/.gemini/config/skills/rvs" "Antigravity" "$skill_mode"
    success "Antigravity configured."
}

configure_claude_core() {
    local use_lazy="$1"
    local skill_mode="$2"

    local cmd args_json
    { read -r cmd; read -r args_json; } < <(get_mcp_cmd_and_args "$use_lazy")

    local claude_desktop_cfg="$HOME/.config/Claude/claude_desktop_config.json"
    [[ "$(uname -s)" == "Darwin" ]] && claude_desktop_cfg="$HOME/Library/Application Support/Claude/claude_desktop_config.json"

    if [[ -d "$(dirname -- "$claude_desktop_cfg")" || -f "$claude_desktop_cfg" ]]; then
        safe_merge_mcp_config "$claude_desktop_cfg" "$cmd" "$args_json"
    fi

    if command -v claude &>/dev/null; then
        claude mcp remove rvs -s user &>/dev/null || true
        if [[ "$use_lazy" == true ]]; then
            claude mcp add -s user rvs -- "$REPO_DIR/install.sh" --mcp-proxy &>/dev/null || true
        else
            claude mcp add -s user rvs -- python3 "$HARNESS_PATH" --mcp &>/dev/null || true
        fi
    fi

    attach_skill_to_dir "$HOME/.claude/skills/rvs" "Claude Code" "$skill_mode"
    success "Claude configured."
}

configure_cursor_core() {
    local use_lazy="$1"
    local skill_mode="$2"
    local cmd args_json
    { read -r cmd; read -r args_json; } < <(get_mcp_cmd_and_args "$use_lazy")

    local cursor_cfg="$HOME/.cursor/mcp.json"
    safe_merge_mcp_config "$cursor_cfg" "$cmd" "$args_json"

    attach_skill_to_dir "$HOME/.cursor/skills/rvs" "Cursor" "$skill_mode"
    success "Cursor configured."
}

configure_opencode_core() {
    local use_lazy="$1"
    local skill_mode="$2"
    local mcp_configured=false

    local -a mcp_command
    local cmd args_json
    { read -r cmd; read -r args_json; } < <(get_mcp_cmd_and_args "$use_lazy")
    mcp_command=("$cmd")
    while IFS= read -r arg; do
        [[ -n "$arg" ]] && mcp_command+=("$arg")
    done < <(printf '%s' "$args_json" | jq -r '.[]?' 2>/dev/null)

    if command -v opencode &>/dev/null; then
        # OpenCode V2 has no MCP remove command, so drop the stale entry first.
        remove_opencode_mcp_server "$OPENCODE_CONFIG_DIR/opencode.json"
        remove_opencode_mcp_server "$OPENCODE_CONFIG_DIR/opencode.jsonc"

        if opencode mcp add rvs --global -- "${mcp_command[@]}" >/dev/null; then
            mcp_configured=true
        else
            warn "Failed to configure the OpenCode MCP server."
        fi
    else
        # No CLI available: write the JSON config directly when the OpenCode
        # configuration directory exists.
        if [[ -d "$OPENCODE_CONFIG_DIR" ]]; then
            local opencode_cfg="$OPENCODE_CONFIG_DIR/opencode.json"
            if safe_merge_opencode_config "$opencode_cfg" "$cmd" "$args_json"; then
                mcp_configured=true
            else
                warn "Failed to write the OpenCode MCP configuration."
            fi
        else
            warn "OpenCode CLI not found. Skipping MCP configuration."
        fi
    fi

    attach_skill_to_dir "$OPENCODE_CONFIG_DIR/skills/rvs" "OpenCode" "$skill_mode"
    if [[ "$mcp_configured" == true ]]; then
        success "OpenCode configured."
    else
        success "OpenCode skill attached."
    fi
}

# OpenCode V2 has no MCP remove command, so remove the global entry directly.
remove_opencode_mcp_server() {
    local config_file="$1"
    [[ -f "$config_file" ]] || return 0

    local temp_config="${config_file}.tmp.$$"

    # Keep JSONC comments/trailing commas by removing only the multiline rvs block.
    if [[ "$config_file" == *.jsonc ]]; then
        local removing=false
        local removed=false
        local entry_indent=""
        local in_servers=false
        local servers_indent=""
        local line=""
        local servers_pattern='^([[:space:]]*)"servers"[[:space:]]*:[[:space:]]*\{'
        local rvs_pattern='^([[:space:]]*)"rvs"[[:space:]]*:[[:space:]]*\{'
        local close_pattern='^([[:space:]]*)\}[[:space:]]*,?[[:space:]]*(//.*)?$'

        while IFS= read -r line || [[ -n "$line" ]]; do
            if [[ "$in_servers" == false && "$line" =~ $servers_pattern ]]; then
                in_servers=true
                servers_indent="${BASH_REMATCH[1]}"
            elif [[ "$in_servers" == true && "$line" =~ $close_pattern ]]; then
                [[ "${BASH_REMATCH[1]}" == "$servers_indent" ]] && in_servers=false
            fi

            if [[ "$removing" == false && "$in_servers" == true && "$line" =~ $rvs_pattern ]]; then
                removing=true
                removed=true
                entry_indent="${BASH_REMATCH[1]}"
                continue
            fi

            if [[ "$removing" == true ]]; then
                if [[ "$line" =~ $close_pattern ]]; then
                    [[ "${BASH_REMATCH[1]}" == "$entry_indent" ]] && removing=false
                fi
                continue
            fi

            printf '%s\n' "$line"
        done < "$config_file" > "$temp_config"

        if [[ "$removed" == true && "$removing" == false ]]; then
            mv -f "$temp_config" "$config_file"
        else
            rm -f "$temp_config"
        fi
    elif jq 'del(.mcp.servers.rvs)' "$config_file" > "$temp_config" 2>/dev/null; then
        mv -f "$temp_config" "$config_file"
    else
        rm -f "$temp_config"
    fi
}

# =============================================================================
# 7. GitHub Repository Sync & On-Demand Upgrade
# =============================================================================
check_update_silent() {
    check_repo_sync_status
}

perform_update() {
    local silent="${1:-false}"
    cd -- "$REPO_DIR"

    if ! git rev-parse --is-inside-work-tree &>/dev/null; then
        [[ "$silent" == false ]] && error "Not a Git repository."
        return 1
    fi

    if [[ -n "$(git status --porcelain -uno 2>/dev/null)" ]]; then
        [[ "$silent" == false ]] && warn "Uncommitted changes found. Skipping update."
        return 0
    fi

    [[ "$silent" == false ]] && log "Checking repository sync with GitHub..."

    check_repo_sync_status

    local current_commit head_tag current_branch
    current_commit=$(git rev-parse HEAD 2>/dev/null || true)
    head_tag=$(git describe --tags --exact-match 2>/dev/null || true)
    current_branch=$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo "main")

    if [[ -f "$PENDING_UPDATE_FILE" ]]; then
        local pending_msg
        pending_msg=$(cat "$PENDING_UPDATE_FILE" 2>/dev/null || true)
        if [[ "$silent" == false ]]; then
            echo -e "  Current : ${head_tag:-${current_branch} @ ${current_commit:0:7}}"
            echo -e "  Status  : ${C_YELLOW}${pending_msg} available on GitHub${C_RESET}"
            local do_up="Y"
            prompt_input "Synchronize / pull updates from GitHub? [Y/n]: " "Y" do_up
            if [[ ! "$do_up" =~ ^[Yy]$ ]]; then
                info "Canceled."
                return 0
            fi
        fi

        [[ "$silent" == false ]] && log "Pulling updates..."
        if [[ "$current_branch" != "HEAD" ]]; then
            git pull origin "$current_branch" -q 2>/dev/null || git fetch --tags origin -q 2>/dev/null || return 0
        else
            git fetch --tags origin -q 2>/dev/null || return 0
        fi

        build_rvs_binary
        [[ -d "$HOME/.gemini/antigravity-cli/mcp/rvs" ]] && export_antigravity_tools

        rm -f "$PENDING_UPDATE_FILE"
        [[ "$silent" == false ]] && success "Updated."
    else
        rm -f "$PENDING_UPDATE_FILE"
        [[ "$silent" == false ]] && success "Up to date (${head_tag:-${current_branch} @ ${current_commit:0:7}})."
    fi
}

# =============================================================================
# 8. Clean Uninstall
# =============================================================================
remove_legacy_mcp_entry() {
    local config_file="$1"
    [[ -f "$config_file" ]] || return 0

    local temp_config="${config_file}.tmp.$$"
    if jq 'del(.mcpServers.rvs)' "$config_file" > "$temp_config" 2>/dev/null; then
        mv -f "$temp_config" "$config_file"
    else
        rm -f "$temp_config"
    fi
}

perform_uninstall() {
    echo ""
    echo -e "${C_YELLOW}Remove rvs MCP entries and skills from all agents?${C_RESET}"
    local confirm="N"
    prompt_input "Proceed? [y/N]: " "N" confirm
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
        info "Canceled."
        return 0
    fi

    local gemini_cfg="$HOME/.gemini/config/mcp_config.json"
    remove_legacy_mcp_entry "$gemini_cfg"
    rm -rf "$HOME/.gemini/antigravity-cli/mcp/rvs" "$HOME/.gemini/config/skills/rvs"

    local claude_cfg="$HOME/.config/Claude/claude_desktop_config.json"
    [[ "$(uname -s)" == "Darwin" ]] && claude_cfg="$HOME/Library/Application Support/Claude/claude_desktop_config.json"
    remove_legacy_mcp_entry "$claude_cfg"
    command -v claude &>/dev/null && claude mcp remove rvs -s user &>/dev/null || true
    rm -rf "$HOME/.claude/skills/rvs"

    remove_legacy_mcp_entry "$HOME/.cursor/mcp.json"
    rm -rf "$HOME/.cursor/skills/rvs"

    remove_opencode_mcp_server "$OPENCODE_CONFIG_DIR/opencode.json"
    remove_opencode_mcp_server "$OPENCODE_CONFIG_DIR/opencode.jsonc"
    rm -rf "$OPENCODE_CONFIG_DIR/skills/rvs"

    rm -f "$HOME/.local/bin/rvs" "$MANUAL_CONFIG_FILE"
    rm -rf "$CACHE_DIR"

    # The standalone payload holds the binary, the harness and the skill. It
    # is only removed when the script is not running from inside it, so an
    # uninstall launched from the payload cannot delete itself halfway.
    if [[ "$SCRIPT_DIR" != "$INSTALL_ROOT"* ]]; then
        rm -rf "$INSTALL_ROOT"
    fi

    success "rvs removed."
}

# =============================================================================
# 9. Interactive Setup Wizard (Agent MCP & Skills Configuration)
# =============================================================================
run_installation_wizard() {
    # 1. Automatic rvs CLI verification (silent if symlink exists; warning if static binary; prompt if first time)
    ensure_rvs_cli_setup true

    # Step 1: Target Agents
    echo ""
    echo -e "${C_BOLD}[1/3] Agents${C_RESET}"
    echo "  1) All detected"
    echo "  2) Antigravity"
    echo "  3) Claude"
    echo "  4) Cursor"
    echo "  5) OpenCode"
    echo "  6) Manual config only"
    echo "  7) Skip"
    local agent_choice="1"
    prompt_input "  Select [1-7] (default: 1): " "1" agent_choice

    # Step 2: Skill Linking Method (if not manual or skip)
    local skill_mode="symlink"
    if [[ "$agent_choice" =~ ^[1-5]$ ]]; then
        echo ""
        echo -e "${C_BOLD}[2/3] Skill install${C_RESET}"
        echo "  1) Symlink (recommended)"
        echo "  2) Copy"
        local skill_choice="1"
        prompt_input "  Select [1-2] (default: 1): " "1" skill_choice
        [[ "$skill_choice" == "2" ]] && skill_mode="copy"
    fi

    # Step 3: Release Notification Check
    local use_lazy=false
    if [[ "$agent_choice" =~ ^[1-5]$ ]]; then
        echo ""
        echo -e "${C_BOLD}[3/3] Update check${C_RESET}"
        echo "  Check GitHub once per day (notify only; never updates on its own)."
        local lazy_choice="Y"
        prompt_input "  Enable? [Y/n]: " "Y" lazy_choice
        [[ "$lazy_choice" =~ ^[Yy]$ ]] && use_lazy=true
    fi

    local agent_label="Unknown"
    case "$agent_choice" in
        1) agent_label="All detected" ;;
        2) agent_label="Antigravity" ;;
        3) agent_label="Claude" ;;
        4) agent_label="Cursor" ;;
        5) agent_label="OpenCode" ;;
        6) agent_label="Manual config" ;;
        7) agent_label="Skip" ;;
    esac

    # Summary
    echo ""
    echo -e "${C_DIM}------------------------------------------------------------${C_RESET}"
    echo "Summary"
    echo "  Agents : $agent_label"
    if [[ "$agent_choice" =~ ^[1-5]$ ]]; then
        echo "  Skill  : $skill_mode"
        echo "  Updates: $([ "$use_lazy" == true ] && echo "on" || echo "off")"
    fi
    echo -e "${C_DIM}------------------------------------------------------------${C_RESET}"

    local confirm_apply="Y"
    prompt_input "Apply changes? [Y/n]: " "Y" confirm_apply
    if [[ ! "$confirm_apply" =~ ^[Yy]$ ]]; then
        info "Aborted."
        return 0
    fi

    echo ""
    detect_agents

    case "$agent_choice" in
        1)
            [[ "$AG_ANTIGRAVITY" == true ]] && configure_antigravity_core "$use_lazy" "$skill_mode"
            [[ "$AG_CLAUDE" == true ]] && configure_claude_core "$use_lazy" "$skill_mode"
            [[ "$AG_CURSOR" == true ]] && configure_cursor_core "$use_lazy" "$skill_mode"
            [[ "$AG_OPENCODE" == true ]] && configure_opencode_core "$use_lazy" "$skill_mode"
            if [[ "$AG_ANTIGRAVITY" == false && "$AG_CLAUDE" == false && "$AG_CURSOR" == false && "$AG_OPENCODE" == false ]]; then
                configure_antigravity_core "$use_lazy" "$skill_mode"
                configure_claude_core "$use_lazy" "$skill_mode"
            fi
            ;;
        2)
            configure_antigravity_core "$use_lazy" "$skill_mode"
            ;;
        3)
            configure_claude_core "$use_lazy" "$skill_mode"
            ;;
        4)
            configure_cursor_core "$use_lazy" "$skill_mode"
            ;;
        5)
            configure_opencode_core "$use_lazy" "$skill_mode"
            ;;
        6)
            export_manual_mcp_config
            ;;
        7)
            info "Skipped agent configuration."
            ;;
        *)
            warn "Invalid selection."
            ;;
    esac

    echo ""
    success "Setup complete."
    exit 0
}

# =============================================================================
# 10. Main Menu
# =============================================================================
interactive_menu() {
    while true; do
        local update_badge=""
        if [[ -f "$PENDING_UPDATE_FILE" ]]; then
            update_badge=" ${C_YELLOW}(update)${C_RESET}"
        fi

        echo ""
        echo "1) Setup agents"
        echo "2) Manage rvs CLI"
        echo "3) Export manual config"
        echo -e "4) Check for updates${update_badge}"
        echo "5) Test suites"
        echo "6) Diagnostics"
        echo "7) Uninstall"
        echo "0) Exit"
        echo ""
        local main_choice=""
        prompt_input "Select [0-7]: " "" main_choice
        # An empty answer means the terminal gave nothing, so the menu is
        # shown again instead of ending the installer.
        [[ -z "$main_choice" ]] && continue

        case "$main_choice" in
            1)
                run_installation_wizard
                exit 0
                ;;
            2)
                manage_rvs_cli_menu
                ;;
            3)
                export_manual_mcp_config
                echo ""
                prompt_input "Press Enter to return..." "" unused
                ;;
            4)
                echo ""
                perform_update false
                echo ""
                prompt_input "Press Enter to return..." "" unused
                ;;
            5)
                echo ""
                echo -e "${C_BOLD}Tests${C_RESET}"
                echo "  1) Exclude (saves disk)"
                echo "  2) Include (restore tests/ and .agents/)"
                local t_choice="1"
                prompt_input "Select [1-2]: " "1" t_choice
                if [[ "$t_choice" == "1" ]]; then
                    configure_test_suite_sparse false
                else
                    configure_test_suite_sparse true
                fi
                echo ""
                prompt_input "Press Enter to return..." "" unused
                ;;
            6)
                echo ""
                run_preflight_diagnostics true
                echo ""
                prompt_input "Press Enter to return..." "" unused
                ;;
            7)
                perform_uninstall
                echo ""
                prompt_input "Press Enter to return..." "" unused
                ;;
            0|q|Q)
                exit 0
                ;;
            *)
                warn "Invalid selection."
                sleep 1
                ;;
        esac
    done
}

# =============================================================================
# 11. Standalone installation
# =============================================================================
# The installer can run straight from the network, without a cloned
# repository. In that case the sources are not present next to the script, so
# the harness, the skill and the pre-built binary are fetched into a dedicated
# directory and used from there. Everything else stays identical.

# True when the script runs next to a full source checkout.
has_source_checkout() {
    [[ "$IS_SOURCE_CHECKOUT" == true ]]
}

# Resolves the latest published release tag. The redirect of the releases page
# points at the tag, so no API call and no rate limit is involved.
resolve_latest_tag() {
    local url
    url=$(run_with_timeout 10 curl -fsSL -o /dev/null -w '%{url_effective}' \
        "https://github.com/${RELEASE_REPO}/releases/latest" 2>/dev/null || true)
    [[ "$url" == *"/releases/tag/"* ]] || return 1
    local tag="${url##*/releases/tag/}"
    [[ "$tag" =~ ^v?[0-9]+(\.[0-9]+)*([a-zA-Z0-9._-]+)?$ ]] || return 1
    printf '%s' "$tag"
}

# Downloads a single file of a release into the standalone directory.
download_release_file() {
    local tag="$1" name="$2" dest="$3"
    local url="https://raw.githubusercontent.com/${RELEASE_REPO}/${tag}/${name}"
    run_with_timeout 30 curl -fsSL -o "$dest" "$url" 2>/dev/null
}

# Prepares the standalone installation directory and returns the paths the
# rest of the script has to use.
setup_standalone_layout() {
    local tag="$1"
    local root="$INSTALL_ROOT"
    local payload="$root/payload"

    mkdir -p -m 755 "$payload" || return 1

    log "Fetching the release payload ($tag)..."
    if ! download_release_file "$tag" "rvs_agent_harness.py" "$payload/rvs_agent_harness.py"; then
        error "Could not download rvs_agent_harness.py for $tag."
        return 1
    fi
    if ! download_release_file "$tag" "SKILL.md" "$payload/SKILL.md"; then
        error "Could not download SKILL.md for $tag."
        return 1
    fi
    # The installer is part of the payload so the lazy MCP proxy can be
    # started from a location that survives the original script.
    if ! download_release_file "$tag" "install.sh" "$payload/install.sh"; then
        warn "Could not download install.sh for $tag; the MCP server will run directly."
    else
        chmod 755 "$payload/install.sh"
    fi

    REPO_DIR="$payload"
    HARNESS_PATH="$REPO_DIR/rvs_agent_harness.py"
    SKILL_SRC="$REPO_DIR/SKILL.md"
    RVS_BIN="$REPO_DIR/rvs"
    MANUAL_CONFIG_FILE="$REPO_DIR/rvs_mcp_config.json"
    return 0
}

# Fetches the pre-built binary of a release into the standalone directory.
# The release binary is what makes a source checkout unnecessary.
download_standalone_binary() {
    local tag="$1"
    local os_arch=""

    case "$(uname -s)-$(uname -m)" in
        Linux-x86_64)   os_arch="linux-x86_64" ;;
        Linux-aarch64)  os_arch="linux-aarch64" ;;
        Darwin-arm64)   os_arch="macos-arm64" ;;
        Darwin-x86_64)  os_arch="macos-x86_64" ;;
        *)              return 1 ;;
    esac

    local base_url="https://github.com/${RELEASE_REPO}/releases/download/${tag}"
    local download_url="${base_url}/rvs-${os_arch}"
    local temp_bin="${INSTALL_ROOT}/rvs.download.$$"

    log "Downloading pre-built binary ($os_arch)..."
    if ! run_with_timeout 60 curl -fsSL -o "$temp_bin" "$download_url" 2>/dev/null; then
        rm -f "$temp_bin"
        return 1
    fi

    # The release publishes a checksum next to every binary.
    local temp_sha="${temp_bin}.sha256"
    if run_with_timeout 15 curl -fsSL -o "$temp_sha" "${download_url}.sha256" 2>/dev/null; then
        local expected_hash actual_hash=""
        expected_hash=$(awk '{print $1}' "$temp_sha" 2>/dev/null || true)
        if command -v sha256sum &>/dev/null; then
            actual_hash=$(sha256sum "$temp_bin" | awk '{print $1}')
        elif command -v shasum &>/dev/null; then
            actual_hash=$(shasum -a 256 "$temp_bin" | awk '{print $1}')
        fi
        rm -f "$temp_sha"
        if [[ -z "$expected_hash" || -z "$actual_hash" ]]; then
            error "Could not read the published SHA256 for $os_arch."
            rm -f "$temp_bin"
            return 1
        fi
        if [[ "$expected_hash" != "$actual_hash" ]]; then
            error "Checksum mismatch for $download_url"
            rm -f "$temp_bin"
            return 1
        fi
        info "Checksum verified."
    elif [[ "$ALLOW_MISSING_CHECKSUM" == true ]]; then
        rm -f "$temp_sha"
        warn "No SHA256 published for $os_arch; continuing without verification."
    else
        rm -f "$temp_sha"
        error "No SHA256 published for $os_arch; refusing to install an unverified binary."
        rm -f "$temp_bin"
        return 1
    fi

    mv -f "$temp_bin" "$RVS_BIN"
    chmod 755 "$RVS_BIN"
    success "Binary downloaded: $RVS_BIN"
    return 0
}

# Switches the script into standalone mode when it does not run next to a
# source checkout. Returns 0 when the standalone layout is ready.
ensure_standalone_mode() {
    has_source_checkout && return 0

    local tag="${RVS_RELEASE_TAG:-}"
    if [[ -z "$tag" ]]; then
        tag=$(resolve_latest_tag) || {
            error "Could not determine the latest release of ${RELEASE_REPO}."
            return 1
        }
    fi
    RVS_RELEASE_TAG="$tag"

    setup_standalone_layout "$tag" || return 1

    # A binary from a previous run is kept when the release does not publish
    # one for this platform, so an interrupted installation stays usable.
    if [[ -f "$RVS_BIN" ]]; then
        info "Using the existing release binary: $RVS_BIN"
        return 0
    fi

    download_standalone_binary "$tag" || {
        error "No pre-built binary is published for $tag on this platform."
        return 1
    }
    return 0
}

# =============================================================================
# 12. Entrypoint
# =============================================================================
main() {
    # The checksum override is accepted in any position.
    local args=()
    for arg in "$@"; do
        case "$arg" in
            --allow-missing-checksum) ALLOW_MISSING_CHECKSUM=true ;;
            *) args+=("$arg") ;;
        esac
    done
    set -- "${args[@]+"${args[@]}"}"

    if [[ "${1:-}" == "--mcp-proxy" ]]; then
        run_mcp_launcher
        exit 0
    fi

    if [[ "${1:-}" == "--check-update-silent" || "${1:-}" == "--update-silent" ]]; then
        check_update_silent
        exit 0
    fi

    if [[ "${1:-}" == "--diagnostics" || "${1:-}" == "--check" ]]; then
        print_banner
        # A network installation has no source checkout next to the script, so
        # the release payload is fetched first to report the real paths.
        ensure_standalone_mode >/dev/null 2>&1 || true
        run_preflight_diagnostics true
        exit $?
    fi

    print_banner

    # A network installation has no source checkout next to the script, so the
    # release payload is fetched first.
    if ! ensure_standalone_mode; then
        exit 1
    fi

    # Pre-flight diagnostic layer: only notifies, never auto-installs
    if ! run_preflight_diagnostics true; then
        exit 1
    fi

    interactive_menu
}

main "$@"

