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
own pre-built `rvs` binary from its GitHub release (SHA256-verified). Pre-built binaries
are published for Linux (x86_64, aarch64), macOS (arm64, x86_64) and Windows (x86_64,
arm64) with every release.

### Binary provenance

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
directory to your user `PATH` so `rvs` works from anywhere. On Windows, open a new
terminal after the installer so the updated `PATH` is picked up.

The attached `SKILL.md` is a live link, not a copy, so it always reflects the current
repository content after a `git pull`. On Windows the installer first tries a file
symlink and falls back to an NTFS junction (no elevation required).

### Optional: Apktool

`rvs apk unpack` falls back to the pure-Rust engine without Apktool, but the Apktool
path yields richer smali and resource output. Install it manually from
[iBotPeaches/Apktool releases](https://github.com/iBotPeaches/Apktool/releases), then
point the engine at it:

```powershell
setx APKTOOL_JAR "<tools>\apktool\apktool.jar"
```

Alternatively drop the JAR next to the engine: `<repo>\apktool.jar`.

### Platform notes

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

### Reconnaissance & Static Analysis
| Tool | Purpose |
|:---|:---|
| `rvs_info` | Binary format, architecture, bitness, security mitigations (PIE, Canary, NX, RELRO). |
| `rvs_strings` | Printable strings with byte offsets. |
| `rvs_symbols` | Imported, exported, and internal symbols. |
| `rvs_functions` | Function offsets, sizes, and cyclomatic complexity. |
| `rvs_disasm` | Disassemble function blocks or address ranges. |
| `rvs_decompile` | Decompile a target function into annotated pseudo-C. |
| `rvs_flow` | Decision gates, branch conditions, and jump targets. |
| `rvs_xrefs` | Cross-references to/from symbols, addresses, or strings. |

### Dynamic Analysis & ESIL Emulation
| Tool | Purpose |
|:---|:---|
| `rvs_dynamic_emulate` | User-space ESIL VM emulation: registers, stop reasons, memory buffers. |
| `rvs_dynamic_trace` | Instruction execution trace emitting modified register diffs. |
| `rvs_dynamic_step` | Single-step N instructions, advancing the program counter. |

### Agent Workflows & Patching
| Tool | Purpose |
|:---|:---|
| `rvs_agent_triage` | Profile a binary and rank functions by complexity. |
| `rvs_agent_patch_plan` | Execute a multi-step patch plan with dry-run verification. |
| `rvs_triage_crash` | Autonomous crash triage: fault address and registers. |
| `rvs_bypass_decision_gate` | Analyze a gate and synthesize a bypass patch. |
| `rvs_dump_decrypted_buffer` | Dump a decrypted memory buffer at a runtime breakpoint. |
| `rvs_detect_anti_debug` | Detect ptrace anti-debugging and anti-analysis gates. |
| `rvs_patch_instruction` | Patch an assembly instruction or write a NOP sled, with backup. |
| `rvs_patch_string` | Overwrite a string literal with overflow protection. |
| `rvs_patch_bytes` | Write raw hex bytes at a specified binary offset. |

### Native Debugging (ptrace, Linux-only)
| Tool | Purpose |
|:---|:---|
| `rvs_debug_spawn` | Spawn an executable under a managed debugger session. |
| `rvs_debug_attach` | Attach the debugger to a running process by PID. |
| `rvs_debug_continue` | Continue execution until breakpoint or termination. |
| `rvs_debug_step` | Single-step N native instructions under the debugger. |
| `rvs_debug_breakpoint` | Set, list, or clear software/hardware breakpoints. |
| `rvs_debug_registers` | Read or mutate architectural CPU registers. |
| `rvs_debug_memory` | Read or write raw memory bytes in the live process space. |
| `rvs_debug_kill` | Terminate the debuggee process and release resources. |
| `rvs_debug_sessions` | List active debugger sessions. |

### Live Runtime Instrumentation (r2frida)
| Tool | Purpose |
|:---|:---|
| `rvs_frida_env_check` | Verify r2frida installation and host capabilities. |
| `rvs_frida_attach` | Attach Frida to a process by PID, name, or URI. |
| `rvs_frida_spawn` | Spawn an executable under dynamic Frida instrumentation. |
| `rvs_frida_modules` | Enumerate loaded shared libraries and memory bases. |
| `rvs_frida_symbols` | Enumerate exported symbols in the target process/module. |
| `rvs_frida_classes` | Enumerate Objective-C, Swift, or Java classes in memory. |
| `rvs_frida_hook` | Hook function entry/exit to log parameters and return. |
| `rvs_frida_trace_regs` | Trace CPU register values at function entry/exit. |
| `rvs_frida_hook_return` | Intercept and force function return values. |
| `rvs_frida_hooks_list` | List all active dynamic hooks. |
| `rvs_frida_hook_remove` | Remove a dynamic hook by ID. |
| `rvs_frida_script` | Inject and evaluate a custom JavaScript snippet or file. |
| `rvs_frida_rpc` | Invoke an exported Frida RPC method (`rpc.exports`). |
| `rvs_frida_mem_read` | Read raw bytes from live process memory. |
| `rvs_frida_mem_write` | Live patch memory bytes in a running process. |

### Android APK Analysis
| Tool | Purpose |
|:---|:---|
| `rvs_apk_info` | Package metadata, manifest summary, DEX/SO inventory, language detection. |
| `rvs_apk_manifest` | Permissions, components, SDK bounds, debuggable flag. |
| `rvs_apk_dex` | DEX analysis: method disassembly, Smali formatting, pseudo-Java decompilation. |
| `rvs_apk_native` | Native `.so` libraries, JNI exports, dynamic `RegisterNatives`, xrefs. |
| `rvs_apk_resources` | Inspect and dump resources, ARSC string tables, layouts, assets. |
| `rvs_apk_signature` | Extract and verify v1 JAR signatures, v2/v3 blocks, X.509 certs. |

Parameter schemas and per-tool CLI equivalents are served over MCP. Run
`rvs --help` for the CLI surface and `rvs <command> --help` for details.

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
