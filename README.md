# rvs — Binary Analysis, Dynamic RE, Debugging & Instrumentation Engine

[![Version](https://img.shields.io/badge/version-v0.5.2-blue.svg)](Cargo.toml)
[![Rust](https://img.shields.io/badge/rust-2021_edition-orange.svg)](https://www.rust-lang.org)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org)
[![MCP](https://img.shields.io/badge/protocol-MCP_Compliant-purple.svg)](https://modelcontextprotocol.io/)
[![License](https://img.shields.io/badge/license-GPL--3.0-green.svg)](LICENSE)

Systems-level binary analysis, ESIL dynamic emulation, native debugging,
live runtime instrumentation (`r2frida`), Android APK reverse engineering,
and deterministic binary patching — built as machine-readable infrastructure
for AI coding agents (Antigravity, Claude Code, Cursor, OpenCode) and
security researchers.

## Quick Installation

No clone, no build — the installer fetches the pre-built binary for your
platform (Linux/macOS/Windows, with SHA256 verification), the MCP harness
and `SKILL.md`, and registers the server with your agents:

```bash
curl -fsSL https://raw.githubusercontent.com/Anhdeface/rvs/main/install.sh | bash
```

```powershell
irm https://raw.githubusercontent.com/Anhdeface/rvs/main/install.ps1 | iex
```

On Windows the installer adds `%USERPROFILE%\.local\bin` to your user `PATH` —
open a new terminal afterwards. Add `--diagnostics` (`-Diagnostics` on
Windows) for a non-interactive environment report.

From a source checkout: `git clone https://github.com/Anhdeface/rvs.git`, then
`./install.sh` (Linux/macOS) or `.\install.ps1` (Windows).

**Requirements:** Python 3.9+, Git, jq. Optional: Java/Apktool, radare2, Cargo.

The installer never downloads third-party tools. The binary records its
build commit (`rvs build-info`); from a checkout, a downloaded release binary
is only used when it provably matches `git rev-parse HEAD`, otherwise a
confirmed local build is required. `rvs apk unpack` works in pure Rust
without Apktool; set `APKTOOL_JAR` for the richer Java path. The ptrace
debugger is Linux-only — use Frida tools on Windows.

## MCP Configuration

The installer registers the server with every detected agent:

| Agent | Config path | Server key |
|:---|:---|:---|
| Antigravity | `~/.gemini/config/mcp_config.json` | `mcpServers` |
| Claude Desktop | `~/.config/Claude/claude_desktop_config.json` | `mcpServers` |
| Claude Code | via `claude mcp add` | `mcpServers` |
| Cursor | `~/.cursor/mcp.json` | `mcpServers` |
| OpenCode | `~/.config/opencode/opencode.json` | `mcp.servers` |

Manual entry (`python3` on Linux/macOS, `python` on Windows):

```json
{ "mcpServers": { "rvs": {
  "command": "python3",
  "args": ["/absolute/path/to/rvs_agent_harness.py", "--mcp"]
} } }
```

## Tooling Catalog (51 tools)

All tools are reachable over MCP JSON-RPC 2.0 stdio and through the `rvs` CLI.
Parameter schemas are served over MCP; run `rvs --help` for the CLI surface.

- **Static:** `rvs_info` (format/arch/mitigations), `rvs_strings`, `rvs_symbols`,
  `rvs_functions`, `rvs_disasm`, `rvs_decompile`, `rvs_flow`, `rvs_xrefs`.
- **Dynamic/ESIL:** `rvs_dynamic_emulate`, `rvs_dynamic_trace`, `rvs_dynamic_step`.
- **Agent/patching:** `rvs_agent_triage`, `rvs_agent_patch_plan`, `rvs_triage_crash`,
  `rvs_bypass_decision_gate`, `rvs_dump_decrypted_buffer`, `rvs_detect_anti_debug`,
  `rvs_patch_instruction`, `rvs_patch_string`, `rvs_patch_bytes`.
- **Native debugging (ptrace, Linux-only):** `rvs_debug_spawn`, `rvs_debug_attach`,
  `rvs_debug_continue`, `rvs_debug_step`, `rvs_debug_breakpoint`, `rvs_debug_registers`,
  `rvs_debug_memory`, `rvs_debug_kill`, `rvs_debug_sessions`.
- **Frida:** `rvs_frida_env_check`, `rvs_frida_attach`, `rvs_frida_spawn`,
  `rvs_frida_modules`, `rvs_frida_symbols`, `rvs_frida_classes`, `rvs_frida_hook`,
  `rvs_frida_trace_regs`, `rvs_frida_hook_return`, `rvs_frida_hooks_list`,
  `rvs_frida_hook_remove`, `rvs_frida_script`, `rvs_frida_rpc`, `rvs_frida_mem_read`,
  `rvs_frida_mem_write`.
- **Android APK:** `rvs_apk_info` (metadata + DEX/SO inventory + frameworks),
  `rvs_apk_manifest` (permissions/components/SDK/debuggable),
  `rvs_apk_dex` (disasm, Smali, pseudo-Java), `rvs_apk_native` (JNI exports,
  `RegisterNatives`, xrefs), `rvs_apk_resources` (resources/ARSC/assets),
  `rvs_apk_signature` (v1/v2/v3 verification, X.509), `rvs_apk_analyze`
  (unified report: manifest posture, signature, DEX/native/JNI, frameworks,
  security findings, risk level).

Every APK command also works directly on unpacked directories and standalone
DEX/`.so` files, in pure Rust — no `apktool`/`apksigner` required.

## CLI Examples

```bash
rvs -f ./crackme -c agent triage
rvs -f ./crackme -c agent decompile sym.validate_key
rvs -f ./crackme -c agent flow sym.validate_key
rvs -f ./crackme -c dynamic emulate sym.validate_key --steps 50 --reg rdi=0x1337
rvs -f ./crackme patch instruction --addr 0x1180 --assembly "jmp 0x1195" --backup

rvs apk inspect app.apk -c
rvs apk analyze app.apk -c
rvs apk unpack app.apk --output ./unpacked_app --force --no-java
rvs apk manifest app.apk -c
rvs apk dex app.apk --class "MainActivity" --disasm --smali -c
rvs apk so app.apk --abi arm64-v8a --xrefs -c
rvs apk signature app.apk --verify -c

rvs dynamic debug spawn ./crackme            # Linux only
rvs frida hook -t 1234 -A 0x1140 --format "iz"
```

Global flags: `-f/--file`, `-c/--compact` (agent JSON, ~60–75% smaller),
`--format` (`json`, `agent`, `jsonl`, `markdown`, `ascii`, `tree`, `dot`,
`mermaid`), `--arch`, `--bits`, `--timeout`, `--pretty`, `--quiet`.

## Exit Codes

| Code | Identifier | Meaning |
|:---:|:---|:---|
| `0` | `SUCCESS` | Operation finished successfully. |
| `1` | `INVALID_ARGUMENT` | Malformed arguments, invalid hex syntax, or missing flags. |
| `2` | `FILE_ERROR` | File not found, permission denied, or zero-byte target. |
| `3` | `ANALYSIS_ERROR` | Symbol not found, disassembly failure, or emulation fault. |
| `4` | `PATCH_ERROR` | Assembly error, string overflow, or patch verification failure. |
| `5` | `TIMEOUT_ERROR` | Execution exceeded the timeout deadline. |
| `6` | `INTERNAL_ERROR` | Subprocess pipe error, crash, or driver fault. |

Every response carries the identifier in its `error.code` field.

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE).
