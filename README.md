# rvs — Binary Analysis, Dynamic RE, Debugging & Instrumentation Engine

[![Version](https://img.shields.io/badge/version-v0.4.4-blue.svg)](Cargo.toml)
[![Rust](https://img.shields.io/badge/rust-2021_edition-orange.svg)](https://www.rust-lang.org)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org)
[![MCP](https://img.shields.io/badge/protocol-MCP_Compliant-purple.svg)](https://modelcontextprotocol.io/)
[![License](https://img.shields.io/badge/license-GPL--3.0-green.svg)](LICENSE)

`rvs` is a systems-level binary analysis, instruction-level dynamic emulation, native
interactive debugging, live runtime instrumentation (`r2frida`), Android APK reverse
engineering, and deterministic binary patching engine. It is built as
machine-readable infrastructure for autonomous AI coding agents (Antigravity, Claude
Code, Cursor, OpenCode) and security researchers.

---

## Installation

```bash
git clone https://github.com/Anhdeface/rvs.git
cd rvs
./install.sh          # Linux / macOS
```

```powershell
git clone https://github.com/Anhdeface/rvs.git
cd rvs
.\install.ps1         # Windows
```

The installer checks prerequisites, builds the `rvs` binary, installs a CLI shim
(`~/.local/bin/rvs`), exports MCP tool schemas, registers the server with the detected
AI agents, and attaches `SKILL.md` to each one.

**Requirements:** Python 3.9+, Git and jq are required. Java, Apktool, radare2 and Cargo
are optional and unlock the corresponding features. Run `./install.sh --diagnostics` or
`.\install.ps1 -Diagnostics` to see what is present on your machine.

The installer **never downloads third-party tools**; missing optional ones are only
reported with manual setup instructions. The only download it performs is the project's
own pre-built `rvs` binary from its GitHub release (SHA256-verified).

Pre-built binaries are published for Linux (x86_64, aarch64), macOS (arm64, x86_64)
and Windows (x86_64, arm64) with every release.

#### Binary provenance

The binary records the exact commit it was built from (`rvs build-info`). The installers
compare that commit with `git rev-parse HEAD` of your checkout, so a downloaded binary
is only used when it provably matches your sources. Version numbers are deliberately
not used for this: the project may change without a version bump, so two different
commits can carry the same version.

- Checkout sits exactly on a release tag → the published binary is used.
- Checkout is ahead of the nearest release tag → a local build is required, and the
  installer warns that the sources are unreleased before asking you to type
  `yes, i accept`. Nothing is built without that confirmation.

Rebuilding the binary is always an explicit action — use the installer's
`Manage rvs CLI` menu, or re-run the installer after a `git pull`. The installer never
rebuilds in the background and never leaves background processes running on your
machine.

The CLI shim lives at `~/.local/bin/rvs` (`rvs.cmd` on Windows); the installer adds that
directory to your user `PATH` so `rvs` works from anywhere.

#### Optional: Apktool

`rvs apk unpack` falls back to the pure-Rust engine without Apktool, but the Apktool
path yields richer smali and resource output. Install it manually from
[iBotPeaches/Apktool releases](https://github.com/iBotPeaches/Apktool/releases), then
point the engine at it:

```powershell
setx APKTOOL_JAR "<tools>\apktool\apktool.jar"
```

Alternatively drop the JAR next to the engine: `<repo>\apktool.jar`.

#### Keeping the skill in sync with `git pull`

The attached `SKILL.md` is a live link, not a copy, so it always reflects the current
repository content after a `git pull`. On Windows the installer first tries a file
symlink and falls back to an NTFS junction (no elevation required).

#### Platform notes

- The binary is `rvs.exe` on Windows; all commands behave identically.
- `apktool` may be a `.jar`; `rvs` locates it via `PATH`, `JAVA_HOME`, `APKTOOL_JAR`,
  `APKTOOL_PATH`, or the well-known directories under `%USERPROFILE%`.
- `rvs dynamic debug ...` (ptrace) is **Linux-only**. On Windows use the
  `rvs frida ...` tools for live debugging.
- Tests that execute Linux ELF binaries are skipped automatically on Windows.

---

## MCP Configuration

The installer writes these files for you:

| Agent | Config path | Server key |
|:---|:---|:---|
| Antigravity | `~/.gemini/config/mcp_config.json` | `mcpServers` |
| Claude Desktop | `~/.config/Claude/claude_desktop_config.json` | `mcpServers` |
| Claude Code | via `claude mcp add` | `mcpServers` |
| Cursor | `~/.cursor/mcp.json` | `mcpServers` |
| OpenCode | `~/.config/opencode/opencode.json` | `mcp.servers` |

Manual entry looks like this (use `python3` on Linux/macOS, `python` on Windows, and
Windows path separators):

```json
{
  "mcpServers": {
    "rvs": {
      "command": "python3",
      "args": ["/absolute/path/to/rvs/rvs_agent_harness.py", "--mcp"]
    }
  }
}
```

OpenCode uses the nested form instead:

```json
{
  "mcp": {
    "servers": {
      "rvs": {
        "command": "python3",
        "args": ["/absolute/path/to/rvs/rvs_agent_harness.py", "--mcp"]
      }
    }
  }
}
```

---

## Tooling Catalog (50 tools)

All tools are reachable over MCP JSON-RPC 2.0 stdio and through the `rvs` CLI.

### 1. Reconnaissance & Static Metadata (4 tools)
| Tool Name | Parameters | Description | CLI Equivalent |
|:---|:---|:---|:---|
| `rvs_info` | `file, compact` | Extract binary format, architecture, bitness, and security mitigations (PIE, Canary, NX, RELRO). | `rvs -f <file> info` |
| `rvs_strings` | `file, min_len, filter, limit, compact` | Extract printable strings with byte offsets. | `rvs -f <file> strings` |
| `rvs_symbols` | `file, filter, limit, compact` | Resolve imported, exported, and internal symbols. | `rvs -f <file> symbols` |
| `rvs_agent_triage` | `file, compact` | Profile binary and rank functions by cyclomatic complexity. | `rvs -f <file> agent triage` |

### 2. Static Flow & Decompilation (5 tools)
| Tool Name | Parameters | Description | CLI Equivalent |
|:---|:---|:---|:---|
| `rvs_functions` | `file, filter, limit, compact` | Enumerate function offsets, sizes, and complexity. | `rvs -f <file> analyze functions` |
| `rvs_disasm` | `file, target, max_instructions, compact` | Disassemble function blocks or address ranges. | `rvs -f <file> analyze blocks <target>` |
| `rvs_decompile` | `file, function, compact` | Decompile target function into annotated pseudo-C. | `rvs -f <file> agent decompile <func>` |
| `rvs_flow` | `file, function, compact` | Analyze decision gates, branch conditions, and jump targets. | `rvs -f <file> agent flow <func>` |
| `rvs_xrefs` | `file, target, direction, compact` | Trace cross-references to/from symbols, addresses, or strings. | `rvs -f <file> agent xrefs <target>` |

### 3. Dynamic Analysis & ESIL Emulation (3 tools)
| Tool Name | Parameters | Description | CLI Equivalent |
|:---|:---|:---|:---|
| `rvs_dynamic_emulate` | `file, target, steps, until, reg_set, read_mem, mem_len, compact` | User-space VM emulation capturing registers, stop reasons, and memory buffers. | `rvs -f <file> dynamic emulate <target>` |
| `rvs_dynamic_trace` | `file, target, steps, reg_set, compact` | Instruction execution trace emitting modified register diffs. | `rvs -f <file> dynamic trace <target>` |
| `rvs_dynamic_step` | `file, target, count, reg_set, compact` | Single-step N instructions advancing the program counter. | `rvs -f <file> dynamic step <target>` |

### 4. Native Interactive Debugging (ptrace, Linux-only) (9 tools)
| Tool Name | Parameters | Description | CLI Equivalent |
|:---|:---|:---|:---|
| `rvs_debug_spawn` | `file, args, stdin, no_aslr, compact` | Spawn executable under managed debugger session. | `rvs dynamic debug spawn <file>` |
| `rvs_debug_attach` | `file, pid, compact` | Attach debugger to running process by PID. | `rvs dynamic debug attach <pid>` |
| `rvs_debug_continue` | `file, session, until, compact` | Continue execution until breakpoint or termination. | `rvs dynamic debug continue <session>` |
| `rvs_debug_step` | `file, session, step_type, count, compact` | Single-step N native instructions under debugger. | `rvs dynamic debug step <session>` |
| `rvs_debug_breakpoint` | `file, session, action, addr, hw, compact` | Set, list, or clear software/hardware breakpoints. | `rvs dynamic debug bp <session> <action>` |
| `rvs_debug_registers` | `file, session, reg_set, diff, compact` | Read or mutate architectural CPU registers. | `rvs dynamic debug registers <session>` |
| `rvs_debug_memory` | `file, session, action, addr, len, data, compact` | Read or write raw memory bytes in live process space. | `rvs dynamic debug memory <session> <addr>` |
| `rvs_debug_kill` | `file, session, compact` | Terminate debuggee process and release resources. | `rvs dynamic debug kill <session>` |
| `rvs_debug_sessions` | `compact` | List active debugger sessions. | `rvs dynamic debug list-sessions` |

### 5. Live Runtime Instrumentation (r2frida) (15 tools)
| Tool Name | Parameters | Description | CLI Equivalent |
|:---|:---|:---|:---|
| `rvs_frida_env_check` | `compact` | Verify r2frida installation and host capabilities. | `rvs frida env-check` |
| `rvs_frida_attach` | `target, package, device, timeout, compact` | Attach Frida to process by PID, name, or URI. | `rvs frida attach <target>` |
| `rvs_frida_spawn` | `path, package, args, device, timeout, compact` | Spawn executable under dynamic Frida instrumentation. | `rvs frida spawn <path>` |
| `rvs_frida_modules` | `target, filter, limit, offset, compact` | Enumerate loaded shared libraries and memory bases. | `rvs frida modules -t <target>` |
| `rvs_frida_symbols` | `target, module, filter, limit, offset, compact` | Enumerate exported symbols in target process/module. | `rvs frida symbols -t <target>` |
| `rvs_frida_classes` | `target, filter, limit, offset, compact` | Enumerate Objective-C, Swift, or Java classes in memory. | `rvs frida classes -t <target>` |
| `rvs_frida_hook` | `target, addr, format, compact` | Hook function entry/exit to log parameters and return. | `rvs frida hook -t <target> -A <addr>` |
| `rvs_frida_trace_regs` | `target, addr, regs, compact` | Trace CPU register values at function entry/exit. | `rvs frida trace-regs -t <target> -A <addr> -r <regs>` |
| `rvs_frida_hook_return` | `target, addr, retval, compact` | Dynamically intercept and force function return values. | `rvs frida hook-return -t <target> -A <addr> --retval <val>` |
| `rvs_frida_hooks_list` | `target, compact` | List all active dynamic hooks. | `rvs frida hooks-list -t <target>` |
| `rvs_frida_hook_remove` | `target, id, compact` | Remove active dynamic hook by ID. | `rvs frida hook-remove -t <target> --id <id>` |
| `rvs_frida_script` | `target, code, script_file, timeout, compact` | Inject and evaluate custom JavaScript snippet or file. | `rvs frida script -t <target> --code <code>` |
| `rvs_frida_rpc` | `target, method, args, timeout, compact` | Invoke exported Frida RPC method (`rpc.exports`). | `rvs frida rpc -t <target> -m <method>` |
| `rvs_frida_mem_read` | `target, addr, len, compact` | Read raw bytes from live process memory. | `rvs frida mem-read -t <target> -A <addr>` |
| `rvs_frida_mem_write` | `target, addr, data, protect, compact` | Live patch memory bytes in running process. | `rvs frida mem-write -t <target> -A <addr> -d <data>` |

### 6. Binary Patching & Composite Workflows (8 tools)
| Tool Name | Parameters | Description | CLI Equivalent |
|:---|:---|:---|:---|
| `rvs_patch_instruction` | `file, addr, assembly, nop_bytes, backup` | Patch assembly instruction or write NOP sled with backup. | `rvs -f <file> patch instruction --addr <addr> --assembly <asm>` |
| `rvs_patch_string` | `file, new_string, addr, backup` | Overwrite string literal with overflow protection. | `rvs -f <file> patch string --addr <addr> --new <str>` |
| `rvs_patch_bytes` | `file, addr, hex_bytes, backup` | Write raw hex bytes at specified binary offset. | `rvs -f <file> patch bytes --addr <addr> --hex <hex>` |
| `rvs_agent_patch_plan` | `file, plan, dry_run` | Execute multi-step patch plan with dry-run verification. | `rvs -f <file> agent patch-plan --plan <plan>` |
| `rvs_triage_crash` | `file, args, timeout, compact` | Autonomous crash triage, fault address, and registers. | *(composite workflow)* |
| `rvs_bypass_decision_gate` | `file, gate_addr, timeout, compact` | Analyze gate and synthesize bypass patch. | *(composite workflow)* |
| `rvs_dump_decrypted_buffer` | `file, function, buffer_addr, buffer_len, compact` | Dump decrypted memory buffer at runtime breakpoint. | *(composite workflow)* |
| `rvs_detect_anti_debug` | `file, compact` | Detect ptrace anti-debugging and anti-analysis gates. | *(composite workflow)* |

### 7. Android APK & Multi-Language Analysis (6 tools)
| Tool Name | Parameters | Description | CLI Equivalent |
|:---|:---|:---|:---|
| `rvs_apk_info` | `file, compact` | Package metadata, manifest summary, DEX/SO inventory, multi-language detection. | `rvs apk inspect <file>` |
| `rvs_apk_manifest` | `file, compact` | Permissions, activities, services, receivers, SDK bounds, debuggable flag. | `rvs apk manifest <file>` |
| `rvs_apk_dex` | `file, dex_file, class, method, disasm, decompile, compact` | Dalvik DEX analysis, method disassembly, Smali formatting, pseudo-Java decompilation. | `rvs apk dex <file>` |
| `rvs_apk_native` | `file, abi, library, symbol, xrefs, compact` | Native `.so` libraries, JNI exports, dynamic `RegisterNatives`, cross-references. | `rvs apk so <file>` |
| `rvs_apk_resources` | `file, type, name, dump, compact` | Inspect and dump resources, ARSC string tables, layouts, assets. | `rvs apk resources <file>` |
| `rvs_apk_signature` | `file, verify, compact` | Extract and verify v1 JAR signatures, v2/v3 signing blocks, X.509 certs. | `rvs apk signature <file>` |

---

## CLI Examples

### Native binary analysis
```bash
# Triage mitigations and function complexity
rvs -f ./crackme -c agent triage

# Decompile a validation routine and trace its decision gate
rvs -f ./crackme -c agent decompile sym.validate_key
rvs -f ./crackme -c agent flow sym.validate_key

# Emulate with the ESIL VM
rvs -f ./crackme -c dynamic emulate sym.validate_key --steps 50 --reg rdi=0x1337

# Patch an instruction (writes a .bak backup)
rvs -f ./crackme patch instruction --addr 0x1180 --assembly "jmp 0x1195" --backup
```

### Android APK analysis
```bash
# Package overview and multi-language detection
rvs apk inspect app.apk -c

# Unpack into a structured directory
rvs apk unpack app.apk --output ./unpacked_app

# Search classes, disassemble Dalvik bytecode, format Smali
rvs apk dex app.apk --class "MainActivity" --disasm --smali -c

# Native libraries and JNI entry points for arm64-v8a
rvs apk so app.apk --abi arm64-v8a --xrefs -c

# Verify signing block and certificate fingerprints
rvs apk signature app.apk --verify -c
```

### Debugging & live instrumentation
```bash
# ptrace debugger session (Linux)
rvs dynamic debug spawn ./crackme
rvs dynamic debug bp <SESSION_ID> 0x1180 --action add
rvs dynamic debug continue <SESSION_ID>

# Live Frida hook (cross-platform)
rvs frida hook -t 1234 -A 0x1140 --format "iz"
rvs frida hook-return -t 1234 -A 0x1140 --retval 1
```

Global flags: `-f/--file`, `-c/--compact` (agent-optimized JSON, ~60–75% smaller),
`--format` (`json`, `agent`, `jsonl`, `markdown`, `ascii`, `tree`, `dot`, `mermaid`),
`--arch`, `--bits`, `--timeout`, `--pretty`, `--quiet`.

---

## Exit Codes

| Exit Code | Identifier | Meaning | Remediation |
|:---:|:---|:---|:---|
| `0` | `SUCCESS` | Operation finished successfully. | None required. |
| `1` | `INVALID_ARGUMENT` | Malformed CLI arguments, invalid hex syntax, or missing arguments. | Verify `0x` hex prefixes, instruction syntax, or required flags. |
| `2` | `FILE_ERROR` | File not found, permission denied, or zero-byte target. | Check file path and filesystem permissions (`chmod +rx`). |
| `3` | `ANALYSIS_ERROR` | Symbol not found, disassembly failure, or emulation fault. | Verify symbol names with `rvs_symbols` or valid code offsets. |
| `4` | `PATCH_ERROR` | Assembly error, string length overflow, or patch verification failure. | Check replacement length against original or instruction size. |
| `5` | `TIMEOUT_ERROR` | Execution exceeded specified timeout deadline. | Reduce instruction count / step budget or increase `--timeout`. |
| `6` | `INTERNAL_ERROR` | Subprocess pipe error, crash, or driver fault. | Check system dependencies (`r2`, `frida`) and host capabilities. |

---

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE).
