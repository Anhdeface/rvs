//! Compact output representations for agent-optimized consumption.
//! Reduces JSON output by 60-75% by eliminating redundant fields:
//! - Decimal addresses removed (keep only hex)
//! - Duplicate `disasm`/`opcode` merged into single `asm`
//! - Raw `bytes`, `family`, `type` fields stripped from instructions
//! - Shortened field names (`cyclomatic_complexity` → `cc`, `size` → `sz`, `num_basic_blocks` → `bb`, etc.)
//! - Redundant `paddr`, `string_type` stripped from strings
//! - Key-value map representation for strings ("0xaddr" -> "string")
//! - Full register dumps omitted in dynamic stepping and compact emulation
//! - Redundant instruction pointer register diffs suppressed in dynamic trace

use std::collections::BTreeMap;
use std::path::PathBuf;
use serde::{Deserialize, Serialize};

use crate::agent::dynamic::AgentEmulateData;
use crate::agent::flow::AgentFlowData;
use crate::agent::triage::AgentTriageData;
use crate::agent::xrefs::AgentXrefsData;
use crate::analysis::blocks::{BasicBlockInfo, BasicBlocksResponse, InstructionInfo};
use crate::analysis::dynamic::{
    DynamicEmulateResponse, DynamicStepResponse, DynamicTraceResponse, RegisterDiff, ReturnValueInfo,
};
use crate::analysis::frame::{FrameBoundary, FunctionFrameInfo, PrologueEpilogueResponse};
use crate::analysis::functions::{FunctionInfo, FunctionsResponse};
use crate::analysis::graph::GraphResponse;
use crate::analysis::info::BinaryInfo;
use crate::analysis::strings::{StringEntry, StringsResponse};
use crate::analysis::symbols::{SymbolEntry, SymbolsResponse};
use crate::analysis::xrefs::{XrefEntry, XrefsResponse};
use crate::apk::{DexAnalysisResult, ManifestInfo, NativeLibraryAnalysis};

// ── Compact Instructions & Blocks ──────────────────

/// Compact instruction: essential fields only.
/// Before: addr, addr_hex, size, disasm, opcode, bytes, family, type (8 fields)
/// After:  addr, asm, size (3 fields)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactInstruction {
    /// Hex address (e.g. "0x11e0")
    pub addr: String,
    /// Assembly text
    pub asm: String,
    /// Instruction size in bytes
    pub size: u64,
}

/// Compact basic block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactBlock {
    pub addr: String,
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jump: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fail: Option<String>,
    pub instructions: Vec<CompactInstruction>,
}

/// Compact blocks response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactBlocksResponse {
    pub function: String,
    pub addr: String,
    pub total_blocks: usize,
    pub blocks: Vec<CompactBlock>,
}

// ── Compact Functions ──────────────────────────────

/// Compact function info.
/// Before: name, offset, offset_hex, size, signature, calltype, cyclomatic_complexity,
///         num_basic_blocks, num_instructions, is_pure, num_args, num_locals, stack_frame_size (13 fields)
/// After:  name, addr, sz, signature, cc, bb, ins (5-7 fields)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactFunction {
    pub name: String,
    pub addr: String,
    #[serde(rename = "sz")]
    pub size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Cyclomatic complexity
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cc: Option<u64>,
    /// Number of basic blocks
    #[serde(rename = "bb", skip_serializing_if = "Option::is_none")]
    pub blocks: Option<u64>,
    /// Number of instructions
    #[serde(rename = "ins", skip_serializing_if = "Option::is_none")]
    pub instrs: Option<u64>,
}

/// Compact functions response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactFunctionsResponse {
    pub count: usize,
    pub functions: Vec<CompactFunction>,
}

impl CompactFunction {
    pub fn from_info(src: &FunctionInfo, detail: bool) -> Self {
        Self {
            name: src.name.clone(),
            addr: src.offset_hex.clone(),
            size: src.size,
            signature: if detail { src.signature.clone() } else { None },
            cc: src.cyclomatic_complexity,
            blocks: src.num_basic_blocks,
            instrs: if detail { src.num_instructions } else { None },
        }
    }

    pub fn from_info_owned(src: FunctionInfo, detail: bool) -> Self {
        Self {
            name: src.name,
            addr: src.offset_hex,
            size: src.size,
            signature: if detail { src.signature } else { None },
            cc: src.cyclomatic_complexity,
            blocks: src.num_basic_blocks,
            instrs: if detail { src.num_instructions } else { None },
        }
    }
}

impl From<&FunctionInfo> for CompactFunction {
    fn from(src: &FunctionInfo) -> Self {
        Self::from_info(src, false)
    }
}

impl From<FunctionInfo> for CompactFunction {
    fn from(src: FunctionInfo) -> Self {
        Self::from_info_owned(src, false)
    }
}

impl CompactFunctionsResponse {
    pub fn from_response(src: &FunctionsResponse, detail: bool) -> Self {
        Self {
            count: src.count,
            functions: src.functions.iter().map(|f| CompactFunction::from_info(f, detail)).collect(),
        }
    }

    pub fn from_response_owned(src: FunctionsResponse, detail: bool) -> Self {
        Self {
            count: src.count,
            functions: src.functions.into_iter().map(|f| CompactFunction::from_info_owned(f, detail)).collect(),
        }
    }
}

impl From<&FunctionsResponse> for CompactFunctionsResponse {
    fn from(src: &FunctionsResponse) -> Self {
        Self::from_response(src, false)
    }
}

impl From<FunctionsResponse> for CompactFunctionsResponse {
    fn from(src: FunctionsResponse) -> Self {
        Self::from_response_owned(src, false)
    }
}

// ── Compact Strings ────────────────────────────────

/// Compact string entry (legacy/helper).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactStringEntry {
    pub addr: String,
    pub string: String,
}

/// Compact strings response: key-value map "0xaddr" -> "string" for token reduction.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactStringsResponse {
    pub count: usize,
    pub strings: BTreeMap<String, String>,
}

impl From<&StringsResponse> for CompactStringsResponse {
    fn from(src: &StringsResponse) -> Self {
        let mut map = BTreeMap::new();
        for s in &src.strings {
            map.insert(s.vaddr_hex.clone(), s.string.clone());
        }
        Self {
            count: src.count,
            strings: map,
        }
    }
}

impl From<StringsResponse> for CompactStringsResponse {
    fn from(src: StringsResponse) -> Self {
        let mut map = BTreeMap::new();
        for s in src.strings {
            map.insert(s.vaddr_hex, s.string);
        }
        Self {
            count: src.count,
            strings: map,
        }
    }
}

impl From<&StringEntry> for CompactStringEntry {
    fn from(src: &StringEntry) -> Self {
        Self {
            addr: src.vaddr_hex.clone(),
            string: src.string.clone(),
        }
    }
}

impl From<StringEntry> for CompactStringEntry {
    fn from(src: StringEntry) -> Self {
        Self {
            addr: src.vaddr_hex,
            string: src.string,
        }
    }
}

// ── Compact Symbols ────────────────────────────────

/// Compact symbol entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactSymbolEntry {
    pub name: String,
    pub addr: String,
    #[serde(rename = "t", alias = "type")]
    pub sym_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
}

/// Compact symbols response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactSymbolsResponse {
    pub count: usize,
    pub symbols: Vec<CompactSymbolEntry>,
}

impl From<&SymbolEntry> for CompactSymbolEntry {
    fn from(src: &SymbolEntry) -> Self {
        let bind = if src.bind.eq_ignore_ascii_case("LOCAL") || src.bind.is_empty() {
            None
        } else {
            Some(src.bind.clone())
        };
        Self {
            name: src.name.clone(),
            addr: src.vaddr_hex.clone(),
            sym_type: src.sym_type.clone(),
            bind,
        }
    }
}

impl From<SymbolEntry> for CompactSymbolEntry {
    fn from(src: SymbolEntry) -> Self {
        let bind = if src.bind.eq_ignore_ascii_case("LOCAL") || src.bind.is_empty() {
            None
        } else {
            Some(src.bind)
        };
        Self {
            name: src.name,
            addr: src.vaddr_hex,
            sym_type: src.sym_type,
            bind,
        }
    }
}

impl From<&SymbolsResponse> for CompactSymbolsResponse {
    fn from(src: &SymbolsResponse) -> Self {
        Self {
            count: src.count,
            symbols: src.symbols.iter().map(CompactSymbolEntry::from).collect(),
        }
    }
}

impl From<SymbolsResponse> for CompactSymbolsResponse {
    fn from(src: SymbolsResponse) -> Self {
        Self {
            count: src.count,
            symbols: src.symbols.into_iter().map(CompactSymbolEntry::from).collect(),
        }
    }
}

// ── Compact Binary Info ────────────────────────────

/// Compact binary info representation preserving essential decision signals.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactBinaryInfo {
    pub format: String,
    pub arch: String,
    pub bits: u32,
    pub entry_point_hex: String,
    pub security: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endian: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
}

impl From<&BinaryInfo> for CompactBinaryInfo {
    fn from(src: &BinaryInfo) -> Self {
        let mut sec = Vec::new();
        if src.security.canary { sec.push("canary".to_string()); }
        if src.security.nx { sec.push("nx".to_string()); }
        if src.security.pic { sec.push("pic".to_string()); }
        if src.security.relro != "none" && !src.security.relro.is_empty() {
            sec.push(format!("relro:{}", src.security.relro));
        }
        if src.security.stripped { sec.push("stripped".to_string()); }

        let endian = if src.endian != "little" && !src.endian.is_empty() {
            Some(src.endian.clone())
        } else {
            None
        };
        let os = if src.os != "linux" && !src.os.is_empty() {
            Some(src.os.clone())
        } else {
            None
        };

        Self {
            format: src.format.clone(),
            arch: src.arch.clone(),
            bits: src.bits,
            entry_point_hex: src.entry_point_hex.clone(),
            security: sec,
            endian,
            os,
        }
    }
}

impl From<BinaryInfo> for CompactBinaryInfo {
    fn from(src: BinaryInfo) -> Self {
        let mut sec = Vec::new();
        if src.security.canary { sec.push("canary".to_string()); }
        if src.security.nx { sec.push("nx".to_string()); }
        if src.security.pic { sec.push("pic".to_string()); }
        if src.security.relro != "none" && !src.security.relro.is_empty() {
            sec.push(format!("relro:{}", src.security.relro));
        }
        if src.security.stripped { sec.push("stripped".to_string()); }

        let endian = if src.endian != "little" && !src.endian.is_empty() {
            Some(src.endian)
        } else {
            None
        };
        let os = if src.os != "linux" && !src.os.is_empty() {
            Some(src.os)
        } else {
            None
        };

        Self {
            format: src.format,
            arch: src.arch,
            bits: src.bits,
            entry_point_hex: src.entry_point_hex,
            security: sec,
            endian,
            os,
        }
    }
}

// ── Compact Graph ──────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactGraphEdge {
    pub from: String,
    pub to: String,
    #[serde(rename = "type")]
    pub edge_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactGraphResponse {
    #[serde(rename = "type")]
    pub graph_type: String,
    pub target: String,
    pub nodes: usize,
    pub edges: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calls: Option<BTreeMap<String, Vec<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow: Option<Vec<CompactGraphEdge>>,
}

impl From<&GraphResponse> for CompactGraphResponse {
    fn from(src: &GraphResponse) -> Self {
        if src.graph_type == "callgraph" {
            Self {
                graph_type: src.graph_type.clone(),
                target: src.target.clone(),
                nodes: src.nodes.len(),
                edges: src.edges.len(),
                calls: src.adjacency.clone(),
                flow: None,
            }
        } else {
            let flow_edges = src.edges.iter().map(|e| CompactGraphEdge {
                from: e.from.clone(),
                to: e.to.clone(),
                edge_type: e.edge_type.clone(),
            }).collect();
            Self {
                graph_type: src.graph_type.clone(),
                target: src.target.clone(),
                nodes: src.nodes.len(),
                edges: src.edges.len(),
                calls: None,
                flow: Some(flow_edges),
            }
        }
    }
}

impl From<GraphResponse> for CompactGraphResponse {
    fn from(src: GraphResponse) -> Self {
        if src.graph_type == "callgraph" {
            Self {
                graph_type: src.graph_type,
                target: src.target,
                nodes: src.nodes.len(),
                edges: src.edges.len(),
                calls: src.adjacency,
                flow: None,
            }
        } else {
            let flow_edges: Vec<CompactGraphEdge> = src.edges.into_iter().map(|e| CompactGraphEdge {
                from: e.from,
                to: e.to,
                edge_type: e.edge_type,
            }).collect();
            Self {
                graph_type: src.graph_type,
                target: src.target,
                nodes: src.nodes.len(),
                edges: flow_edges.len(),
                calls: None,
                flow: Some(flow_edges),
            }
        }
    }
}

// ── Compact Prologue/Epilogue ──────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactFrameBoundary {
    pub pattern: String,
    pub start: String,
    pub end: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactFunctionFrame {
    pub name: String,
    pub addr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prologue: Option<CompactFrameBoundary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epilogue: Option<CompactFrameBoundary>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactPrologueEpilogueResponse {
    pub count: usize,
    pub functions: Vec<CompactFunctionFrame>,
}

impl From<&FrameBoundary> for CompactFrameBoundary {
    fn from(src: &FrameBoundary) -> Self {
        Self {
            pattern: src.pattern.clone(),
            start: src.start_addr_hex.clone(),
            end: src.end_addr_hex.clone(),
            size: src.size,
            instrs: src.instructions.iter().map(|i| i.opcode.clone()).collect(),
        }
    }
}

impl From<FrameBoundary> for CompactFrameBoundary {
    fn from(src: FrameBoundary) -> Self {
        Self {
            pattern: src.pattern,
            start: src.start_addr_hex,
            end: src.end_addr_hex,
            size: src.size,
            instrs: src.instructions.into_iter().map(|i| i.opcode).collect(),
        }
    }
}

impl From<&FunctionFrameInfo> for CompactFunctionFrame {
    fn from(src: &FunctionFrameInfo) -> Self {
        Self {
            name: src.name.clone(),
            addr: src.addr_hex.clone(),
            prologue: src.prologue.as_ref().map(CompactFrameBoundary::from),
            epilogue: src.epilogue.as_ref().map(CompactFrameBoundary::from),
        }
    }
}

impl From<FunctionFrameInfo> for CompactFunctionFrame {
    fn from(src: FunctionFrameInfo) -> Self {
        Self {
            name: src.name,
            addr: src.addr_hex,
            prologue: src.prologue.map(CompactFrameBoundary::from),
            epilogue: src.epilogue.map(CompactFrameBoundary::from),
        }
    }
}

impl From<&PrologueEpilogueResponse> for CompactPrologueEpilogueResponse {
    fn from(src: &PrologueEpilogueResponse) -> Self {
        Self {
            count: src.count,
            functions: src.functions.iter().map(CompactFunctionFrame::from).collect(),
        }
    }
}

impl From<PrologueEpilogueResponse> for CompactPrologueEpilogueResponse {
    fn from(src: PrologueEpilogueResponse) -> Self {
        Self {
            count: src.count,
            functions: src.functions.into_iter().map(CompactFunctionFrame::from).collect(),
        }
    }
}

// ── Compact Agent Schemas ──────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactTriageFunction {
    pub name: String,
    pub addr: String,
    pub sz: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cc: Option<u64>,
    #[serde(rename = "bb", skip_serializing_if = "Option::is_none")]
    pub blocks: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactAgentTriageData {
    pub format: String,
    pub arch: String,
    pub bits: u32,
    pub entry: String,
    pub security: Vec<String>,
    pub total_functions: usize,
    pub total_strings: usize,
    pub top_functions: Vec<CompactTriageFunction>,
    pub interesting_strings: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub recommendations: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub langs: Option<Vec<String>>,
}

impl From<&AgentTriageData> for CompactAgentTriageData {
    fn from(src: &AgentTriageData) -> Self {
        let mut sec = Vec::new();
        if let Some(ref s) = src.security {
            if s.canary == Some(true) { sec.push("canary".to_string()); }
            if s.nx == Some(true) { sec.push("nx".to_string()); }
            if s.pic == Some(true) { sec.push("pic".to_string()); }
            if let Some(ref r) = s.relro {
                if r != "none" && !r.is_empty() { sec.push(format!("relro:{}", r)); }
            }
            if s.stripped == Some(true) { sec.push("stripped".to_string()); }
        }

        let top_functions = src.top_functions.iter().take(5).map(|f| CompactTriageFunction {
            name: f.name.clone(),
            addr: f.addr_hex.clone(),
            sz: f.size,
            cc: f.complexity,
            blocks: f.num_blocks,
        }).collect();

        let interesting_strings = src.interesting_strings.iter().take(10).cloned().collect();
        let recommendations = if src.format == "APK" {
            let mut recs: Vec<String> = src
                .recommendations
                .iter()
                .filter(|r| {
                    r.contains("rvs apk")
                        || r.contains("rvs_apk")
                        || r.contains("DEX")
                        || r.contains("Native C/C++")
                        || r.contains("React Native")
                        || r.contains("Flutter")
                })
                .cloned()
                .collect();
            recs.sort_by_key(|r| {
                if r.contains("React Native") || r.contains("Flutter") {
                    0
                } else {
                    1
                }
            });
            if recs.len() < 2 {
                for r in &src.recommendations {
                    if !recs.contains(r) {
                        recs.push(r.clone());
                    }
                }
            }
            recs.into_iter().take(2).collect()
        } else {
            src.recommendations.iter().take(2).cloned().collect()
        };
        let langs = src.detected_languages.as_ref().map(|list| {
            list.iter().map(|l| l.language.clone()).collect()
        });

        Self {
            format: src.format.clone(),
            arch: src.arch.clone(),
            bits: src.bits,
            entry: src.entry_point_hex.clone().unwrap_or_else(|| "0x0".to_string()),
            security: sec,
            total_functions: src.total_functions,
            total_strings: src.total_strings,
            top_functions,
            interesting_strings,
            recommendations,
            langs,
        }
    }
}

impl From<AgentTriageData> for CompactAgentTriageData {
    fn from(src: AgentTriageData) -> Self {
        let mut sec = Vec::new();
        if let Some(s) = src.security {
            if s.canary == Some(true) { sec.push("canary".to_string()); }
            if s.nx == Some(true) { sec.push("nx".to_string()); }
            if s.pic == Some(true) { sec.push("pic".to_string()); }
            if let Some(r) = s.relro {
                if r != "none" && !r.is_empty() { sec.push(format!("relro:{}", r)); }
            }
            if s.stripped == Some(true) { sec.push("stripped".to_string()); }
        }

        let top_functions = src.top_functions.into_iter().take(5).map(|f| CompactTriageFunction {
            name: f.name,
            addr: f.addr_hex,
            sz: f.size,
            cc: f.complexity,
            blocks: f.num_blocks,
        }).collect();

        let interesting_strings = src.interesting_strings.into_iter().take(10).collect();
        let recommendations = if src.format == "APK" {
            let mut recs: Vec<String> = src
                .recommendations
                .iter()
                .filter(|r| {
                    r.contains("rvs apk")
                        || r.contains("rvs_apk")
                        || r.contains("DEX")
                        || r.contains("Native C/C++")
                        || r.contains("React Native")
                        || r.contains("Flutter")
                })
                .cloned()
                .collect();
            recs.sort_by_key(|r| {
                if r.contains("React Native") || r.contains("Flutter") {
                    0
                } else {
                    1
                }
            });
            if recs.len() < 2 {
                for r in &src.recommendations {
                    if !recs.contains(r) {
                        recs.push(r.clone());
                    }
                }
            }
            recs.into_iter().take(2).collect()
        } else {
            src.recommendations.into_iter().take(2).collect()
        };
        let langs = src.detected_languages.as_ref().map(|list| {
            list.iter().map(|l| l.language.clone()).collect()
        });

        Self {
            format: src.format,
            arch: src.arch,
            bits: src.bits,
            entry: src.entry_point_hex.unwrap_or_else(|| "0x0".to_string()),
            security: sec,
            total_functions: src.total_functions,
            total_strings: src.total_strings,
            top_functions,
            interesting_strings,
            recommendations,
            langs,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactBranchGate {
    pub addr: String,
    pub cond: String,
    pub branch: String,
    pub jump: String,
    pub fail: String,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub gate_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactAgentFlowData {
    pub function: String,
    pub addr: String,
    pub total_blocks: usize,
    pub loops: usize,
    pub decision_nodes: Vec<CompactBranchGate>,
    pub exits: Vec<String>,
}

impl From<&AgentFlowData> for CompactAgentFlowData {
    fn from(src: &AgentFlowData) -> Self {
        let decision_nodes = src.decision_nodes.iter().map(|n| CompactBranchGate {
            addr: n.addr_hex.clone(),
            cond: n.condition_instruction.clone(),
            branch: n.branch_instruction.clone(),
            jump: n.jump_target_hex.clone(),
            fail: n.fail_target_hex.clone(),
            gate_type: n.gate_type.clone(),
        }).collect();

        let exits = src.exit_nodes.iter().map(|e| format!("{:#x}", e)).collect();

        Self {
            function: src.function_name.clone(),
            addr: src.function_addr_hex.clone(),
            total_blocks: src.total_blocks,
            loops: src.loop_count,
            decision_nodes,
            exits,
        }
    }
}

impl From<AgentFlowData> for CompactAgentFlowData {
    fn from(src: AgentFlowData) -> Self {
        let decision_nodes = src.decision_nodes.into_iter().map(|n| CompactBranchGate {
            addr: n.addr_hex,
            cond: n.condition_instruction,
            branch: n.branch_instruction,
            jump: n.jump_target_hex,
            fail: n.fail_target_hex,
            gate_type: n.gate_type,
        }).collect();

        let exits = src.exit_nodes.into_iter().map(|e| format!("{:#x}", e)).collect();

        Self {
            function: src.function_name,
            addr: src.function_addr_hex,
            total_blocks: src.total_blocks,
            loops: src.loop_count,
            decision_nodes,
            exits,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactCaller {
    pub function: String,
    pub at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactCallee {
    pub function: String,
    pub at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactDataRef {
    pub addr: String,
    #[serde(rename = "type")]
    pub ref_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactAgentXrefsData {
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    pub callers: Vec<CompactCaller>,
    pub callees: Vec<CompactCallee>,
    pub data_refs: Vec<CompactDataRef>,
}

impl From<&AgentXrefsData> for CompactAgentXrefsData {
    fn from(src: &AgentXrefsData) -> Self {
        let callers = src.callers.iter().map(|c| CompactCaller {
            function: c.function.clone(),
            at: c.call_site_hex.clone(),
        }).collect();

        let callees = src.callees.iter().map(|c| CompactCallee {
            function: c.function.clone(),
            at: c.call_site_hex.clone(),
        }).collect();

        let data_refs = src.data_refs.iter().map(|d| CompactDataRef {
            addr: d.addr_hex.clone(),
            ref_type: d.ref_type.clone(),
            preview: d.value_preview.clone(),
        }).collect();

        Self {
            target: src.target.clone(),
            addr: src.target_addr_hex.clone(),
            callers,
            callees,
            data_refs,
        }
    }
}

impl From<AgentXrefsData> for CompactAgentXrefsData {
    fn from(src: AgentXrefsData) -> Self {
        let callers = src.callers.into_iter().map(|c| CompactCaller {
            function: c.function,
            at: c.call_site_hex,
        }).collect();

        let callees = src.callees.into_iter().map(|c| CompactCallee {
            function: c.function,
            at: c.call_site_hex,
        }).collect();

        let data_refs = src.data_refs.into_iter().map(|d| CompactDataRef {
            addr: d.addr_hex,
            ref_type: d.ref_type,
            preview: d.value_preview,
        }).collect();

        Self {
            target: src.target,
            addr: src.target_addr_hex,
            callers,
            callees,
            data_refs,
        }
    }
}

// ── Compact Xrefs ──────────────────────────────────

/// Compact xref entry.
/// Before: from_addr, from_addr_hex, from_function, to_addr, to_addr_hex, to_function, type, opcode, perm, fcn_addr (10 fields)
/// After:  from, from_name, to, to_name, type, opcode (4-6 fields)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactXrefEntry {
    pub from: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_name: Option<String>,
    pub to: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_name: Option<String>,
    #[serde(rename = "type")]
    pub xref_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opcode: Option<String>,
}

/// Compact xrefs response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactXrefsResponse {
    pub target: String,
    pub addr: String,
    pub direction: String,
    pub count: usize,
    pub xrefs: Vec<CompactXrefEntry>,
}

impl From<&XrefsResponse> for CompactXrefsResponse {
    fn from(src: &XrefsResponse) -> Self {
        Self {
            target: src.target.clone(),
            addr: src.target_addr_hex.clone(),
            direction: src.direction.clone(),
            count: src.count,
            xrefs: src.xrefs.iter().map(CompactXrefEntry::from).collect(),
        }
    }
}

impl From<XrefsResponse> for CompactXrefsResponse {
    fn from(src: XrefsResponse) -> Self {
        Self {
            target: src.target,
            addr: src.target_addr_hex,
            direction: src.direction,
            count: src.count,
            xrefs: src.xrefs.into_iter().map(CompactXrefEntry::from).collect(),
        }
    }
}

impl From<&XrefEntry> for CompactXrefEntry {
    fn from(src: &XrefEntry) -> Self {
        Self {
            from: src.from_addr_hex.clone(),
            from_name: src.from_function.clone().or_else(|| src.from_name.clone()),
            to: src.to_addr_hex.clone(),
            to_name: src.to_function.clone().or_else(|| src.to_name.clone()),
            xref_type: src.xref_type.clone(),
            opcode: src.opcode.clone(),
        }
    }
}

impl From<XrefEntry> for CompactXrefEntry {
    fn from(src: XrefEntry) -> Self {
        Self {
            from: src.from_addr_hex,
            from_name: src.from_function.or(src.from_name),
            to: src.to_addr_hex,
            to_name: src.to_function.or(src.to_name),
            xref_type: src.xref_type,
            opcode: src.opcode,
        }
    }
}

// ── Compact Dynamic Emulation & Trace ──────────────

/// Compact register modification representation for agent token budgets.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactRegisterDiff {
    pub reg: String,
    #[serde(alias = "before_hex", alias = "before")]
    pub from: String,
    #[serde(alias = "after_hex", alias = "after")]
    pub to: String,
}

impl From<&RegisterDiff> for CompactRegisterDiff {
    fn from(src: &RegisterDiff) -> Self {
        Self {
            reg: src.reg.clone(),
            from: src.before_hex.clone(),
            to: src.after_hex.clone(),
        }
    }
}

impl From<RegisterDiff> for CompactRegisterDiff {
    fn from(src: RegisterDiff) -> Self {
        Self {
            reg: src.reg,
            from: src.before_hex,
            to: src.after_hex,
        }
    }
}

/// Compact function return value representation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactReturnValue {
    pub reg: String,
    #[serde(alias = "value_hex", alias = "value")]
    pub val: String,
}

impl From<&ReturnValueInfo> for CompactReturnValue {
    fn from(src: &ReturnValueInfo) -> Self {
        Self {
            reg: src.reg.clone(),
            val: src.value_hex.clone(),
        }
    }
}

impl From<ReturnValueInfo> for CompactReturnValue {
    fn from(src: ReturnValueInfo) -> Self {
        Self {
            reg: src.reg,
            val: src.value_hex,
        }
    }
}

/// Compact dynamic emulation response for agents.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactDynamicEmulateResponse {
    pub target: String,
    pub start: String,
    pub r#final: String,
    pub steps: usize,
    pub stop: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ret: Option<CompactReturnValue>,
    pub diff: Vec<CompactRegisterDiff>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem_after: Option<String>,
}

impl From<&DynamicEmulateResponse> for CompactDynamicEmulateResponse {
    fn from(src: &DynamicEmulateResponse) -> Self {
        Self {
            target: src.target.clone(),
            start: src.start_addr_hex.clone(),
            r#final: src.final_addr_hex.clone(),
            steps: src.steps_executed,
            stop: src.stop_reason.clone(),
            ret: src.return_value.as_ref().map(CompactReturnValue::from),
            diff: src.register_diff.iter().map(CompactRegisterDiff::from).collect(),
            mem_before: src.memory_before.clone(),
            mem_after: src.memory_after.clone(),
        }
    }
}

impl From<DynamicEmulateResponse> for CompactDynamicEmulateResponse {
    fn from(src: DynamicEmulateResponse) -> Self {
        Self {
            target: src.target,
            start: src.start_addr_hex,
            r#final: src.final_addr_hex,
            steps: src.steps_executed,
            stop: src.stop_reason,
            ret: src.return_value.map(CompactReturnValue::from),
            diff: src.register_diff.into_iter().map(CompactRegisterDiff::from).collect(),
            mem_before: src.memory_before,
            mem_after: src.memory_after,
        }
    }
}

/// Compact branch outcome representation for compact agent emulation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactAgentBranchOutcome {
    pub gate_addr_hex: String,
    pub condition_instruction: String,
    pub branch_instruction: String,
    pub taken: bool,
    pub target_addr_hex: String,
}

/// Compact agent emulation summary data.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactAgentEmulateData {
    pub function_name: String,
    pub start_addr_hex: String,
    pub final_addr_hex: String,
    pub steps_executed: usize,
    pub stop_reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_value: Option<CompactReturnValue>,
    pub key_registers_changed: Vec<CompactRegisterDiff>,
    pub branches_encountered: Vec<CompactAgentBranchOutcome>,
}

impl From<&AgentEmulateData> for CompactAgentEmulateData {
    fn from(src: &AgentEmulateData) -> Self {
        Self {
            function_name: src.function_name.clone(),
            start_addr_hex: src.start_addr_hex.clone(),
            final_addr_hex: src.final_addr_hex.clone(),
            steps_executed: src.steps_executed,
            stop_reason: src.stop_reason.clone(),
            return_value: src.return_value.as_ref().map(CompactReturnValue::from),
            key_registers_changed: src.key_registers_changed.iter().map(CompactRegisterDiff::from).collect(),
            branches_encountered: src.branches_encountered.iter().map(|b| CompactAgentBranchOutcome {
                gate_addr_hex: b.gate_addr_hex.clone(),
                condition_instruction: b.condition_instruction.clone(),
                branch_instruction: b.branch_instruction.clone(),
                taken: b.taken,
                target_addr_hex: b.target_addr_hex.clone(),
            }).collect(),
        }
    }
}

impl From<AgentEmulateData> for CompactAgentEmulateData {
    fn from(src: AgentEmulateData) -> Self {
        Self {
            function_name: src.function_name,
            start_addr_hex: src.start_addr_hex,
            final_addr_hex: src.final_addr_hex,
            steps_executed: src.steps_executed,
            stop_reason: src.stop_reason,
            return_value: src.return_value.map(CompactReturnValue::from),
            key_registers_changed: src.key_registers_changed.into_iter().map(CompactRegisterDiff::from).collect(),
            branches_encountered: src.branches_encountered.into_iter().map(|b| CompactAgentBranchOutcome {
                gate_addr_hex: b.gate_addr_hex,
                condition_instruction: b.condition_instruction,
                branch_instruction: b.branch_instruction,
                taken: b.taken,
                target_addr_hex: b.target_addr_hex,
            }).collect(),
        }
    }
}

/// Compact single step (or N steps) response for agents.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactDynamicStepResponse {
    pub curr: String,
    pub next: String,
    #[serde(alias = "instruction")]
    pub asm: String,
    pub diff: Vec<CompactRegisterDiff>,
}

impl From<&DynamicStepResponse> for CompactDynamicStepResponse {
    fn from(src: &DynamicStepResponse) -> Self {
        Self {
            curr: src.current_addr_hex.clone(),
            next: src.next_addr_hex.clone(),
            asm: src.instruction.clone(),
            diff: src.reg_changes.iter().map(CompactRegisterDiff::from).collect(),
        }
    }
}

impl From<DynamicStepResponse> for CompactDynamicStepResponse {
    fn from(src: DynamicStepResponse) -> Self {
        Self {
            curr: src.current_addr_hex,
            next: src.next_addr_hex,
            asm: src.instruction,
            diff: src.reg_changes.into_iter().map(CompactRegisterDiff::from).collect(),
        }
    }
}

/// A compact trace step.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactTraceStep {
    pub step: usize,
    pub addr: String,
    pub asm: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diff: Vec<CompactRegisterDiff>,
}

/// Compact dynamic execution trace response for agents.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactDynamicTraceResponse {
    pub target: String,
    pub start: String,
    pub steps: usize,
    pub trace: Vec<CompactTraceStep>,
}

impl From<&DynamicTraceResponse> for CompactDynamicTraceResponse {
    fn from(src: &DynamicTraceResponse) -> Self {
        Self {
            target: src.target.clone(),
            start: src.start_addr_hex.clone(),
            steps: src.total_steps,
            trace: src
                .trace
                .iter()
                .map(|s| {
                    let diff = s
                        .reg_changes
                        .iter()
                        .filter(|d| {
                            let is_redundant_ip = (d.reg == "rip" || d.reg == "eip" || d.reg == "pc")
                                && (d.after == s.addr || d.after_hex == s.addr_hex);
                            !is_redundant_ip
                        })
                        .map(CompactRegisterDiff::from)
                        .collect();

                    CompactTraceStep {
                        step: s.step,
                        addr: s.addr_hex.clone(),
                        asm: s.disasm.clone(),
                        diff,
                    }
                })
                .collect(),
        }
    }
}

impl From<DynamicTraceResponse> for CompactDynamicTraceResponse {
    fn from(src: DynamicTraceResponse) -> Self {
        Self {
            target: src.target,
            start: src.start_addr_hex,
            steps: src.total_steps,
            trace: src
                .trace
                .into_iter()
                .map(|s| {
                    let diff = s
                        .reg_changes
                        .into_iter()
                        .filter(|d| {
                            let is_redundant_ip = (d.reg == "rip" || d.reg == "eip" || d.reg == "pc")
                                && (d.after == s.addr || d.after_hex == s.addr_hex);
                            !is_redundant_ip
                        })
                        .map(CompactRegisterDiff::from)
                        .collect();

                    CompactTraceStep {
                        step: s.step,
                        addr: s.addr_hex,
                        asm: s.disasm,
                        diff,
                    }
                })
                .collect(),
        }
    }
}

// ── Basic Block Conversions ────────────────────────

impl From<&BasicBlocksResponse> for CompactBlocksResponse {
    fn from(src: &BasicBlocksResponse) -> Self {
        Self {
            function: src.function_name.clone(),
            addr: src.function_addr_hex.clone(),
            total_blocks: src.total_blocks,
            blocks: src.blocks.iter().map(CompactBlock::from).collect(),
        }
    }
}

impl From<BasicBlocksResponse> for CompactBlocksResponse {
    fn from(src: BasicBlocksResponse) -> Self {
        Self {
            function: src.function_name,
            addr: src.function_addr_hex,
            total_blocks: src.total_blocks,
            blocks: src.blocks.into_iter().map(CompactBlock::from).collect(),
        }
    }
}

impl From<&BasicBlockInfo> for CompactBlock {
    fn from(src: &BasicBlockInfo) -> Self {
        Self {
            addr: src.addr_hex.clone(),
            size: src.size,
            jump: src.jump_hex.clone(),
            fail: src.fail_hex.clone(),
            instructions: src.instructions.iter().map(CompactInstruction::from).collect(),
        }
    }
}

impl From<BasicBlockInfo> for CompactBlock {
    fn from(src: BasicBlockInfo) -> Self {
        Self {
            addr: src.addr_hex,
            size: src.size,
            jump: src.jump_hex,
            fail: src.fail_hex,
            instructions: src.instructions.into_iter().map(CompactInstruction::from).collect(),
        }
    }
}

impl From<&InstructionInfo> for CompactInstruction {
    fn from(src: &InstructionInfo) -> Self {
        Self {
            addr: src.addr_hex.clone(),
            asm: src.disasm.clone(),
            size: src.size,
        }
    }
}

impl From<InstructionInfo> for CompactInstruction {
    fn from(src: InstructionInfo) -> Self {
        Self {
            addr: src.addr_hex,
            asm: src.disasm,
            size: src.size,
        }
    }
}

// ── Compact Frida Responses ────────────────────────

/// Compact module representation for agent consumption.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactFridaModule {
    pub name: String,
    pub base: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactFridaModulesResponse {
    pub count: usize,
    pub modules: Vec<CompactFridaModule>,
}

/// Compact symbol representation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactFridaSymbol {
    pub name: String,
    pub addr: String,
    #[serde(rename = "sz", skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub sym_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactFridaSymbolsResponse {
    pub count: usize,
    pub symbols: Vec<CompactFridaSymbol>,
}

/// Compact class enumeration response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactFridaClassesResponse {
    pub total: usize,
    pub classes: Vec<String>,
}

/// Compact dynamic hook response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactFridaHookResponse {
    pub id: String,
    pub addr: String,
    pub active: bool,
}

/// Compact live memory read response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactFridaMemReadResponse {
    pub addr: String,
    pub hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ascii: Option<String>,
}

/// Compact live memory write response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactFridaMemWriteResponse {
    pub addr: String,
    pub bytes: usize,
    pub verified: bool,
}

/// Compact script execution response.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactFridaScriptResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub res: Option<serde_json::Value>,
}

// ── Compact APK & Android Artifacts ──────────────────

/// Full representation of APK Container inspection payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApkInspectData {
    pub source_type: String, // "archive", "directory", "standalone"
    #[serde(default)]
    pub package_name: Option<String>,
    #[serde(default)]
    pub version_name: Option<String>,
    #[serde(default)]
    pub version_code: Option<u32>,
    #[serde(default)]
    pub has_manifest: bool,
    #[serde(default)]
    pub is_manifest_binary: bool,
    #[serde(default)]
    pub dex_files: Vec<String>,
    #[serde(default)]
    pub native_libraries: std::collections::HashMap<String, Vec<String>>,
    #[serde(default)]
    pub languages: Vec<crate::apk::container::LanguageDetection>,
    /// Additive Phase-1 diagnostics (e.g. archive with no Android artifacts).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub total_resources: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub total_assets: usize,
}

fn is_zero_usize(v: &usize) -> bool { *v == 0 }

/// Compact representation of APK inspection data.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactApkInspectData {
    pub src: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ver: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<u32>,
    pub manifest: bool,
    pub binary_manifest: bool,
    pub dex: Vec<String>,
    pub so: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub langs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub res_cnt: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub asset_cnt: usize,
}

impl From<&ApkInspectData> for CompactApkInspectData {
    fn from(src: &ApkInspectData) -> Self {
        let mut so = BTreeMap::new();
        for (k, v) in &src.native_libraries {
            so.insert(k.clone(), v.clone());
        }
        let langs = src.languages.iter().map(|l| l.language.clone()).collect();
        Self {
            src: src.source_type.clone(),
            pkg: src.package_name.clone(),
            ver: src.version_name.clone(),
            code: src.version_code,
            manifest: src.has_manifest,
            binary_manifest: src.is_manifest_binary,
            dex: src.dex_files.clone(),
            so,
            langs,
            warnings: src.warnings.clone(),
            res_cnt: src.total_resources,
            asset_cnt: src.total_assets,
        }
    }
}

impl From<ApkInspectData> for CompactApkInspectData {
    fn from(src: ApkInspectData) -> Self {
        Self::from(&src)
    }
}

impl From<&crate::apk::container::ApkPackage> for ApkInspectData {
    fn from(pkg: &crate::apk::container::ApkPackage) -> Self {
        let source_type = match &pkg.source {
            crate::apk::container::ApkSource::Archive(_) => "archive".to_string(),
            crate::apk::container::ApkSource::Directory(_) => "directory".to_string(),
            crate::apk::container::ApkSource::Standalone(_) => "standalone".to_string(),
        };

        let manifest = pkg.manifest_info().ok().flatten();
        let package_name = manifest.as_ref().map(|m| m.package_name.clone());
        let version_name = manifest.as_ref().and_then(|m| m.version_name.clone());
        let version_code = manifest.as_ref().and_then(|m| m.version_code);
        let has_manifest = manifest.is_some() || pkg.manifest_data.is_some();
        let is_manifest_binary = pkg.is_manifest_binary;

        let dex_files = pkg.dex_names();
        let mut native_libraries = std::collections::HashMap::new();
        for (abi, entries) in &pkg.native_libraries {
            let names: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
            native_libraries.insert(abi.clone(), names);
        }

        let languages = pkg.detect_languages();

        let warnings = if manifest.is_none()
            && pkg.manifest_data.is_none()
            && pkg.dex_entries.is_empty()
            && pkg.native_libraries.is_empty()
        {
            vec!["Archive contains no Android artifacts (AndroidManifest.xml, DEX, or native libraries)".to_string()]
        } else {
            Vec::new()
        };
        Self {
            source_type,
            package_name,
            version_name,
            version_code,
            has_manifest,
            is_manifest_binary,
            dex_files,
            native_libraries,
            languages,
            warnings,
            total_resources: pkg.resource_entries.len(),
            total_assets: pkg.asset_entries.len(),
        }
    }
}

impl From<&crate::apk::container::ApkPackage> for CompactApkInspectData {
    fn from(pkg: &crate::apk::container::ApkPackage) -> Self {
        let full = ApkInspectData::from(pkg);
        CompactApkInspectData::from(&full)
    }
}

/// Compact representation of AndroidManifest details.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactManifestInfo {
    pub pkg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ver: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_sdk: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_sdk: Option<u32>,
    pub debug: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub perms: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub activities: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub receivers: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_xml: Option<String>,
    /// Additive Phase-1: dangerous permissions (subset of `perms`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dangerous_perms: Vec<String>,
    /// Additive Phase-1: components exported=true as "type:name" strings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exported_components: Vec<String>,
    // Phase-3 additive security summary (omitted when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compile_sdk: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_backup: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleartext: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_sec_config: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deep_links: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queries_packages: Option<Vec<String>>,
}

impl From<&ManifestInfo> for CompactManifestInfo {
    fn from(m: &ManifestInfo) -> Self {
        Self {
            pkg: m.package_name.clone(),
            ver: m.version_name.clone(),
            code: m.version_code,
            min_sdk: m.min_sdk_version,
            target_sdk: m.target_sdk_version,
            debug: m.debuggable,
            perms: m.permissions.clone(),
            activities: m.activities.clone(),
            services: m.services.clone(),
            receivers: m.receivers.clone(),
            providers: m.providers.clone(),
            raw_xml: m.raw_xml.clone(),
            dangerous_perms: m.dangerous_permissions.clone(),
            exported_components: m
                .components
                .iter()
                .filter(|c| c.exported)
                .map(|c| format!("{}:{}", c.component_type, c.name))
                .collect(),
            compile_sdk: m.compile_sdk_version,
            allow_backup: m.allow_backup,
            cleartext: m.uses_cleartext_traffic,
            net_sec_config: m.network_security_config.clone(),
            deep_links: m.deep_link_schemes.clone(),
            features: m.features.clone(),
            queries_packages: m.queries.as_ref().map(|q| q.packages.clone()),
        }
    }
}

impl From<ManifestInfo> for CompactManifestInfo {
    fn from(m: ManifestInfo) -> Self {
        Self::from(&m)
    }
}

/// Compact representation of DEX field summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactDexField {
    pub name: String,
    #[serde(rename = "type")]
    pub field_type: String,
    pub access: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub init: Option<String>,
}

/// Compact representation of DEX annotation summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactDexAnnotation {
    pub vis: String,
    #[serde(rename = "type")]
    pub annot_type: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub elem: Vec<(String, String)>,
}

/// Compact representation of DEX method CFG.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactDexMethodCfg {
    pub bb: usize,
    pub loops: usize,
    pub gates: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub decision_gates: Vec<crate::agent::flow::BranchGateNode>,
    /// Phase-5: dominator back-edges (source, target) block ids.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub back_edges: Vec<(usize, usize)>,
    /// Phase-5: unreachable block ids.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreachable: Vec<usize>,
}

/// Compact representation of DEX method summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactDexMethod {
    pub name: String,
    pub sig: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub off: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disassembly: Option<Vec<crate::apk::dex::DalvikInstruction>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smali: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decompiled: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cfg: Option<CompactDexMethodCfg>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xrefs: Option<crate::apk::dex::DexXrefSummary>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub annotations: Vec<CompactDexAnnotation>,
}

/// Compact representation of DEX class summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactDexClass {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub super_cls: Option<String>,
    pub methods: Vec<CompactDexMethod>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub detailed_fields: Vec<CompactDexField>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub annotations: Vec<CompactDexAnnotation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smali: Option<String>,
}

/// Compact representation of DEX analysis results.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactDexAnalysisResult {
    pub file: String,
    pub classes: usize,
    pub methods: usize,
    pub strings: usize,
    pub class_list: Vec<CompactDexClass>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub string_pool: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disassembly: Option<Vec<crate::apk::dex::DalvikInstruction>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smali: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decompiled: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<crate::apk::dex::DexSummary>,
    /// Additive Phase-1 totals before filtering/pagination/summary-clearing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_classes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_methods: Option<usize>,
    #[serde(default, skip_serializing_if = "crate::apk::dex::is_false")]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disassembled_methods: Option<usize>,
}

impl From<&DexAnalysisResult> for CompactDexAnalysisResult {
    fn from(d: &DexAnalysisResult) -> Self {
        let class_list = d
            .classes
            .iter()
            .map(|c| {
                let methods = c
                    .methods
                    .iter()
                    .map(|m| {
                        let compact_cfg = m.cfg.as_ref().map(|cfg| CompactDexMethodCfg {
                            bb: cfg.total_blocks,
                            loops: cfg.loop_count,
                            gates: cfg.decision_gates.len(),
                            decision_gates: cfg.decision_gates.clone(),
                            back_edges: cfg.back_edges.clone(),
                            unreachable: cfg.unreachable_blocks.clone(),
                        });
                        let compact_annots = m
                            .annotations
                            .iter()
                            .map(|a| CompactDexAnnotation {
                                vis: a.visibility.clone(),
                                annot_type: a.type_descriptor.clone(),
                                elem: a.elements.clone(),
                            })
                            .collect();
                        CompactDexMethod {
                            name: m.name.clone(),
                            sig: m.signature.clone(),
                            off: m.code_offset.map(|o| format!("0x{:x}", o)),
                            disassembly: m.disassembly.clone(),
                            smali: m.smali.clone(),
                            decompiled: m.decompiled.clone(),
                            cfg: compact_cfg,
                            xrefs: m.xrefs.clone(),
                            annotations: compact_annots,
                        }
                    })
                    .collect();

                let detailed_fields = c
                    .detailed_fields
                    .iter()
                    .map(|f| CompactDexField {
                        name: f.name.clone(),
                        field_type: f.type_descriptor.clone(),
                        access: f.access_flags,
                        init: f.initial_value.clone(),
                    })
                    .collect();

                let annotations = c
                    .annotations
                    .iter()
                    .map(|a| CompactDexAnnotation {
                        vis: a.visibility.clone(),
                        annot_type: a.type_descriptor.clone(),
                        elem: a.elements.clone(),
                    })
                    .collect();

                CompactDexClass {
                    name: c.name.clone(),
                    super_cls: c.super_class.clone(),
                    methods,
                    fields: c.fields.clone(),
                    detailed_fields,
                    interfaces: c.interfaces.clone(),
                    source_file: c.source_file.clone(),
                    annotations,
                    smali: c.smali.clone(),
                }
            })
            .collect();

        Self {
            file: d.file_name.clone(),
            classes: d.classes_count,
            methods: d.methods_count,
            strings: d.strings_count,
            class_list,
            string_pool: d.strings.clone(),
            disassembly: d.disassembly.clone(),
            smali: d.smali.clone(),
            decompiled: d.decompiled.clone(),
            summary: d.summary.clone(),
            total_classes: d.total_classes,
            total_methods: d.total_methods,
            truncated: d.truncated,
            disassembled_methods: d.disassembled_methods,
        }
    }
}

impl From<DexAnalysisResult> for CompactDexAnalysisResult {
    fn from(d: DexAnalysisResult) -> Self {
        Self::from(&d)
    }
}

/// Compact representation of JNI function.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactJniFunction {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cls: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    pub addr: String,
    pub sz: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xrefs: Option<crate::analysis::xrefs::XrefsResponse>,
}

/// Compact representation of Native Library analysis.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactNativeLibraryAnalysis {
    pub file: String,
    pub arch: String,
    pub abi: String,
    pub is_64: bool,
    pub elf_type: String,
    pub endian: String,
    pub entry: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub soname: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub deps: Vec<String>,
    pub jni: Vec<CompactJniFunction>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exports: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub imports: Vec<String>,
    pub reg_natives: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jni_native_methods: Vec<CompactJniNativeMethod>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reg_call_sites: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xrefs: Option<std::collections::BTreeMap<String, crate::analysis::xrefs::XrefsResponse>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactJniNativeMethod {
    pub name: String,
    pub sig: String,
    pub fn_addr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fn_sym: Option<String>,
    pub conf: String,
}

impl From<&NativeLibraryAnalysis> for CompactNativeLibraryAnalysis {
    fn from(n: &NativeLibraryAnalysis) -> Self {
        let jni = n
            .jni_functions
            .iter()
            .map(|j| CompactJniFunction {
                name: j.name.clone(),
                cls: j.demangled_class.clone(),
                method: j.demangled_method.clone(),
                addr: format!("0x{:x}", j.address),
                sz: j.size,
                xrefs: j.xrefs.clone(),
            })
            .collect();

        Self {
            file: n.file_name.clone(),
            arch: n.architecture.clone(),
            abi: n.abi.clone(),
            is_64: n.is_64_bit,
            elf_type: n.elf_type.clone(),
            endian: n.endianness.clone(),
            entry: format!("0x{:x}", n.entry_point),
            soname: n.soname.clone(),
            deps: n.needed_libraries.clone(),
            jni,
            exports: n.exported_symbols.clone(),
            imports: n.imported_symbols.clone(),
            reg_natives: n.register_natives_detected,
            jni_native_methods: n.jni_native_methods.iter().map(|r| CompactJniNativeMethod {
                name: r.method_name.clone(),
                sig: r.jni_signature.clone(),
                fn_addr: format!("0x{:x}", r.function_address),
                fn_sym: r.function_symbol.clone(),
                conf: r.confidence.clone(),
            }).collect(),
            reg_call_sites: n.register_natives_call_sites.iter().map(|c| {
                match &c.caller_symbol {
                    Some(s) if c.in_jni_onload => format!("{}@0x{:x} (JNI_OnLoad)", s, c.call_address),
                    Some(s) => format!("{}@0x{:x}", s, c.call_address),
                    None => format!("0x{:x}", c.call_address),
                }
            }).collect(),
            xrefs: n.xrefs.clone(),
        }
    }
}

impl From<NativeLibraryAnalysis> for CompactNativeLibraryAnalysis {
    fn from(n: NativeLibraryAnalysis) -> Self {
        Self::from(&n)
    }
}

/// Compact representation of APK resources and assets analysis.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactApkResourcesData {
    #[serde(rename = "res_cnt")]
    pub total_resources: usize,
    #[serde(rename = "asset_cnt")]
    pub total_assets: usize,
    pub arsc: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entries: Option<Vec<CompactResourceEntry>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extracted: Option<CompactExtractedResource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dump_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dumped_cnt: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arsc_strings: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arsc_strings_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arsc_strings_truncated: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactResourceEntry {
    pub name: String,
    #[serde(rename = "sz")]
    pub size: u64,
    #[serde(rename = "type")]
    pub entry_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactExtractedResource {
    pub name: String,
    #[serde(rename = "sz")]
    pub size: usize,
    pub is_xml: bool,
    pub content: String,
}

impl From<&crate::apk::resources::ApkResourcesData> for CompactApkResourcesData {
    fn from(r: &crate::apk::resources::ApkResourcesData) -> Self {
        let packages = r.arsc_packages.iter().map(|p| p.name.clone()).collect();
        let entries = r.entries.as_ref().map(|list| {
            list.iter()
                .map(|e| CompactResourceEntry {
                    name: e.name.clone(),
                    size: e.size,
                    entry_type: e.entry_type.clone(),
                })
                .collect()
        });
        let extracted = r.extracted.as_ref().map(|ex| CompactExtractedResource {
            name: ex.name.clone(),
            size: ex.size,
            is_xml: ex.is_xml,
            content: ex.content.clone(),
        });

        Self {
            total_resources: r.total_resources,
            total_assets: r.total_assets,
            arsc: r.has_arsc,
            packages,
            entries,
            extracted,
            dump_dir: r.dump_dir.clone(),
            dumped_cnt: r.dumped_files_count,
            arsc_strings: r.arsc_strings.clone(),
            arsc_strings_count: r.arsc_strings_count,
            arsc_strings_truncated: r.arsc_strings_truncated,
        }
    }
}

impl From<crate::apk::resources::ApkResourcesData> for CompactApkResourcesData {
    fn from(r: crate::apk::resources::ApkResourcesData) -> Self {
        Self::from(&r)
    }
}

/// Compact representation of APK signature information.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactApkSignatureData {
    pub signed: bool,
    pub schemes: Vec<String>,
    pub sig_block: bool,
    pub signers: Vec<CompactSignerInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub verification_level: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub digest_verified: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactSignerInfo {
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub sha256: String,
    pub algo: String,
    pub valid_to: String,
}

impl From<&crate::apk::signature::ApkSignatureInfo> for CompactApkSignatureData {
    fn from(s: &crate::apk::signature::ApkSignatureInfo) -> Self {
        let signers = s
            .signers
            .iter()
            .map(|sig| CompactSignerInfo {
                subject: sig.subject.clone(),
                issuer: sig.issuer.clone(),
                serial: sig.serial_number.clone(),
                sha256: sig.sha256_fingerprint.clone(),
                algo: sig.signature_algorithm.clone(),
                valid_to: sig.valid_to.clone(),
            })
            .collect();

        Self {
            signed: s.is_signed,
            schemes: s.schemes.clone(),
            sig_block: s.signing_block_present,
            signers,
            verified: s.verified,
            errors: s.verification_errors.clone(),
            warnings: s.warnings.clone(),
            verification_level: s.verification_level.clone(),
            digest_verified: s.digest_verified_schemes.clone(),
        }
    }
}

impl From<crate::apk::signature::ApkSignatureInfo> for CompactApkSignatureData {
    fn from(s: crate::apk::signature::ApkSignatureInfo) -> Self {
        Self::from(&s)
    }
}

/// Compact representation of APK unpack summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompactApkUnpackData {
    pub destination: PathBuf,
    pub engine: String,
    pub file_count: usize,
    pub manifest_extracted: bool,
    pub resources_extracted: bool,
    pub smali_generated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_summary: Option<crate::apk::container::AgentSummary>,
}

impl From<&crate::apk::container::ApkUnpackSummary> for CompactApkUnpackData {
    fn from(s: &crate::apk::container::ApkUnpackSummary) -> Self {
        Self {
            destination: s.destination.clone(),
            engine: s.engine.clone(),
            file_count: s.file_count,
            manifest_extracted: s.manifest_extracted,
            resources_extracted: s.resources_extracted,
            smali_generated: s.smali_generated,
            agent_summary: s.agent_summary.clone(),
        }
    }
}

impl From<crate::apk::container::ApkUnpackSummary> for CompactApkUnpackData {
    fn from(s: crate::apk::container::ApkUnpackSummary) -> Self {
        Self::from(&s)
    }
}

/// Compact Phase-5 unified APK analysis report (drops full manifest/signers,
/// keeps counts, findings, languages and cross-reference tallies).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CompactApkAnalyzeReport {
    pub src: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ver: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<u32>,
    pub risk: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub langs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<crate::apk::analyze::ApkSecurityFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dex: Vec<crate::apk::analyze::DexFileSummary>,
    pub so_count: usize,
    pub jni_fns: usize,
    pub jni_native_methods: usize,
    pub reg_sites: usize,
    pub jni_xrefs: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub xref_summary: Vec<crate::apk::native_so::JniMethodCrossReference>,
    pub res_cnt: usize,
    pub asset_cnt: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Box<CompactApkSignatureData>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl From<&crate::apk::analyze::ApkAnalyzeReport> for CompactApkAnalyzeReport {
    fn from(r: &crate::apk::analyze::ApkAnalyzeReport) -> Self {
        // Keep at most 50 cross-references in compact mode.
        let xref_summary: Vec<_> = r.jni_cross_references.iter().take(50).cloned().collect();
        Self {
            src: r.source_type.clone(),
            pkg: r.package_name.clone(),
            ver: r.version_name.clone(),
            code: r.version_code,
            risk: r.risk_level.clone(),
            langs: r.languages.iter().map(|l| l.language.clone()).collect(),
            findings: r.security_findings.clone(),
            dex: r.dex_files.clone(),
            so_count: r.native_library_count,
            jni_fns: r.jni_function_count,
            jni_native_methods: r.jni_native_method_count,
            reg_sites: r.register_natives_call_site_count,
            jni_xrefs: r.jni_cross_references.len(),
            xref_summary,
            res_cnt: r.total_resources,
            asset_cnt: r.total_assets,
            signature: r.signature.as_ref().map(|s| Box::new(CompactApkSignatureData::from(s))),
            warnings: r.warnings.clone(),
        }
    }
}

impl From<crate::apk::analyze::ApkAnalyzeReport> for CompactApkAnalyzeReport {
    fn from(r: crate::apk::analyze::ApkAnalyzeReport) -> Self {
        Self::from(&r)
    }
}

// ── Tests ──────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::blocks::{BasicBlockInfo, BasicBlocksResponse, InstructionInfo};
    use crate::analysis::functions::FunctionInfo;
    use crate::analysis::strings::StringEntry;

    #[test]
    fn test_compact_instruction_from_full() {
        let full = InstructionInfo {
            addr: 4576,
            addr_hex: "0x11e0".to_string(),
            size: 4,
            disasm: "endbr64".to_string(),
            opcode: "endbr64".to_string(),
            bytes: "f30f1efa".to_string(),
            family: Some("cpu".to_string()),
            op_type: Some("null".to_string()),
        };
        let compact = CompactInstruction::from(&full);
        assert_eq!(compact.addr, "0x11e0");
        assert_eq!(compact.asm, "endbr64");
        assert_eq!(compact.size, 4);
    }

    #[test]
    fn test_compact_block_drops_decimal_fields() {
        let full = BasicBlockInfo {
            addr: 4576,
            addr_hex: "0x11e0".to_string(),
            size: 44,
            jump: Some(4663),
            jump_hex: Some("0x1237".to_string()),
            fail: Some(4620),
            fail_hex: Some("0x120c".to_string()),
            num_instructions: 1,
            instructions: vec![InstructionInfo {
                addr: 4576,
                addr_hex: "0x11e0".to_string(),
                size: 4,
                disasm: "endbr64".to_string(),
                opcode: "endbr64".to_string(),
                bytes: "f30f1efa".to_string(),
                family: Some("cpu".to_string()),
                op_type: Some("null".to_string()),
            }],
        };
        let compact = CompactBlock::from(&full);
        assert_eq!(compact.addr, "0x11e0");
        assert_eq!(compact.jump, Some("0x1237".to_string()));
        assert_eq!(compact.fail, Some("0x120c".to_string()));
        assert_eq!(compact.instructions.len(), 1);

        // Verify JSON doesn't contain decimal addr
        let json = serde_json::to_string(&compact).unwrap();
        assert!(!json.contains("\"addr\":4576"));
        assert!(json.contains("\"addr\":\"0x11e0\""));
    }

    #[test]
    fn test_compact_function_shortened_field_names() {
        let full = FunctionInfo {
            name: "main".to_string(),
            offset: 4576,
            offset_hex: "0x11e0".to_string(),
            size: 708,
            signature: Some("int main()".to_string()),
            calltype: Some("amd64".to_string()),
            cyclomatic_complexity: Some(20),
            num_basic_blocks: Some(25),
            num_instructions: Some(155),
            is_pure: Some(false),
            num_args: Some(0),
            num_locals: Some(19),
            stack_frame_size: None,
        };
        let compact = CompactFunction::from_info(&full, true);
        assert_eq!(compact.name, "main");
        assert_eq!(compact.addr, "0x11e0");
        assert_eq!(compact.size, 708);
        assert_eq!(compact.signature, Some("int main()".to_string()));
        assert_eq!(compact.cc, Some(20));
        assert_eq!(compact.blocks, Some(25));
        assert_eq!(compact.instrs, Some(155));

        let default_compact = CompactFunction::from(&full);
        assert_eq!(default_compact.signature, None);
        assert_eq!(default_compact.instrs, None);

        // Verify no calltype, is_pure, num_args, num_locals in JSON
        let json = serde_json::to_string(&compact).unwrap();
        assert!(!json.contains("calltype"));
        assert!(!json.contains("is_pure"));
        assert!(!json.contains("num_args"));
        assert!(!json.contains("num_locals"));
        assert!(json.contains("\"cc\":20"));
        assert!(json.contains("\"sz\":708"));
        assert!(json.contains("\"bb\":25"));
        assert!(json.contains("\"ins\":155"));
    }

    #[test]
    fn test_compact_string_drops_paddr_size_type() {
        let full = StringEntry {
            vaddr: 8196,
            vaddr_hex: "0x2004".to_string(),
            paddr: 8196,
            size: 15,
            string_type: "ascii".to_string(),
            string: "Enter serial:".to_string(),
        };
        let compact = CompactStringEntry::from(&full);
        assert_eq!(compact.addr, "0x2004");
        assert_eq!(compact.string, "Enter serial:");

        let strings_resp = StringsResponse {
            count: 1,
            strings: vec![full],
        };
        let compact_resp = CompactStringsResponse::from(&strings_resp);
        assert_eq!(compact_resp.count, 1);
        assert_eq!(compact_resp.strings.len(), 1);
        assert_eq!(compact_resp.strings.get("0x2004"), Some(&"Enter serial:".to_string()));

        let json = serde_json::to_string(&compact_resp).unwrap();
        assert!(!json.contains("paddr"));
        assert!(!json.contains("vaddr"));
        assert!(!json.contains("ascii"));
        assert!(json.contains("\"0x2004\":\"Enter serial:\""));
    }

    #[test]
    fn test_compact_blocks_response_size_reduction() {
        let instructions: Vec<InstructionInfo> = (0..5).map(|i| InstructionInfo {
            addr: 4576 + i * 4,
            addr_hex: format!("{:#x}", 4576 + i * 4),
            size: 4,
            disasm: format!("mov eax, {}", i),
            opcode: format!("mov eax, {}", i),
            bytes: "b800000000".to_string(),
            family: Some("cpu".to_string()),
            op_type: Some("mov".to_string()),
        }).collect();

        let full = BasicBlocksResponse {
            function_name: "test".to_string(),
            function_addr: 4576,
            function_addr_hex: "0x11e0".to_string(),
            total_blocks: 1,
            blocks: vec![BasicBlockInfo {
                addr: 4576,
                addr_hex: "0x11e0".to_string(),
                size: 20,
                jump: None,
                jump_hex: None,
                fail: None,
                fail_hex: None,
                num_instructions: 5,
                instructions,
            }],
        };

        let full_json = serde_json::to_string(&full).unwrap();
        let compact = CompactBlocksResponse::from(&full);
        let compact_json = serde_json::to_string(&compact).unwrap();

        let ratio = compact_json.len() as f64 / full_json.len() as f64;
        assert!(ratio < 0.55, "Compact should be <55% of full size, got {:.1}%", ratio * 100.0);
    }

    #[test]
    fn test_compact_xrefs_response() {
        let full = XrefsResponse {
            target: "sym.imp.puts".to_string(),
            target_addr: 4384,
            target_addr_hex: "0x1120".to_string(),
            direction: "to".to_string(),
            count: 1,
            xrefs: vec![XrefEntry {
                from_addr: 5087,
                from_addr_hex: "0x13df".to_string(),
                from_function: Some("main".to_string()),
                from_name: Some("main".to_string()),
                to_addr: 4384,
                to_addr_hex: "0x1120".to_string(),
                to_function: Some("sym.imp.puts".to_string()),
                to_name: Some("sym.imp.puts".to_string()),
                xref_type: "call".to_string(),
                opcode: Some("call sym.imp.puts".to_string()),
                perm: Some("--x".to_string()),
                fcn_addr: Some(4576),
            }],
            xrefs_to: vec![],
            xrefs_from: vec![],
        };

        let compact = CompactXrefsResponse::from(&full);
        assert_eq!(compact.target, "sym.imp.puts");
        assert_eq!(compact.addr, "0x1120");
        assert_eq!(compact.count, 1);
        assert_eq!(compact.xrefs.len(), 1);
        assert_eq!(compact.xrefs[0].from, "0x13df");
        assert_eq!(compact.xrefs[0].from_name.as_deref(), Some("main"));
        assert_eq!(compact.xrefs[0].to, "0x1120");
        assert_eq!(compact.xrefs[0].xref_type, "call");
    }

    #[test]
    fn test_compact_symbol_entry_omits_local_bind() {
        let local_sym = SymbolEntry {
            name: "test_local".to_string(),
            flagname: "test_local".to_string(),
            vaddr: 4096,
            vaddr_hex: "0x1000".to_string(),
            paddr: 4096,
            size: 32,
            bind: "LOCAL".to_string(),
            sym_type: "FUNC".to_string(),
            is_imported: false,
        };
        let compact = CompactSymbolEntry::from(&local_sym);
        assert_eq!(compact.bind, None);
        assert_eq!(compact.sym_type, "FUNC");
        let json = serde_json::to_string(&compact).unwrap();
        assert!(!json.contains("\"bind\""));
        assert!(json.contains("\"t\":\"FUNC\""));

        let global_sym = SymbolEntry {
            name: "test_global".to_string(),
            flagname: "test_global".to_string(),
            vaddr: 4096,
            vaddr_hex: "0x1000".to_string(),
            paddr: 4096,
            size: 32,
            bind: "GLOBAL".to_string(),
            sym_type: "FUNC".to_string(),
            is_imported: false,
        };
        let compact_global = CompactSymbolEntry::from(global_sym);
        assert_eq!(compact_global.bind, Some("GLOBAL".to_string()));
        let json_global = serde_json::to_string(&compact_global).unwrap();
        assert!(json_global.contains("\"bind\":\"GLOBAL\""));
    }

    #[test]
    fn test_compact_dynamic_step_response() {
        let full = DynamicStepResponse {
            current_addr: 4576,
            current_addr_hex: "0x11e0".to_string(),
            next_addr: 4580,
            next_addr_hex: "0x11e4".to_string(),
            instruction: "push rbx".to_string(),
            steps: 1,
            reg_changes: vec![RegisterDiff {
                reg: "rip".to_string(),
                before: 4576,
                before_hex: "0x11e0".to_string(),
                after: 4580,
                after_hex: "0x11e4".to_string(),
            }],
            final_registers: BTreeMap::new(),
        };
        let compact = CompactDynamicStepResponse::from(&full);
        assert_eq!(compact.curr, "0x11e0");
        assert_eq!(compact.next, "0x11e4");
        assert_eq!(compact.asm, "push rbx");
        assert_eq!(compact.diff.len(), 1);
        assert_eq!(compact.diff[0].from, "0x11e0");
        assert_eq!(compact.diff[0].to, "0x11e4");

        let json = serde_json::to_string(&compact).unwrap();
        assert!(!json.contains("final_registers"));
        assert!(json.contains("\"curr\":\"0x11e0\""));
        assert!(json.contains("\"next\":\"0x11e4\""));
    }

    #[test]
    fn test_compact_dynamic_trace_suppresses_redundant_ip() {
        use crate::analysis::dynamic::TraceStepInfo;

        let full = DynamicTraceResponse {
            target: "main".to_string(),
            start_addr: 4576,
            start_addr_hex: "0x11e0".to_string(),
            total_steps: 1,
            trace: vec![TraceStepInfo {
                step: 1,
                addr: 4580,
                addr_hex: "0x11e4".to_string(),
                disasm: "push rbx".to_string(),
                opcode: "push rbx".to_string(),
                reg_changes: vec![
                    RegisterDiff {
                        reg: "rip".to_string(),
                        before: 4576,
                        before_hex: "0x11e0".to_string(),
                        after: 4580,
                        after_hex: "0x11e4".to_string(),
                    },
                    RegisterDiff {
                        reg: "rsp".to_string(),
                        before: 1000,
                        before_hex: "0x3e8".to_string(),
                        after: 992,
                        after_hex: "0x3e0".to_string(),
                    },
                ],
            }],
        };

        let compact = CompactDynamicTraceResponse::from(&full);
        assert_eq!(compact.trace.len(), 1);
        // "rip" was redundant because after == 4580 (matching addr 4580)
        assert_eq!(compact.trace[0].diff.len(), 1);
        assert_eq!(compact.trace[0].diff[0].reg, "rsp");
    }

    #[test]
    fn test_compact_apk_inspect_data_reduction() {
        let mut native_libs = std::collections::HashMap::new();
        native_libs.insert("arm64-v8a".to_string(), vec!["libnative.so".to_string()]);
        let full = ApkInspectData {
            source_type: "archive".to_string(),
            package_name: Some("com.example.app".to_string()),
            version_name: Some("1.0.0".to_string()),
            version_code: Some(10),
            has_manifest: true,
            is_manifest_binary: true,
            dex_files: vec!["classes.dex".to_string()],
            native_libraries: native_libs,
            languages: vec![
                crate::apk::container::LanguageDetection {
                    language: "Java".to_string(),
                    confidence: "High".to_string(),
                    evidence: vec!["Dalvik DEX bytecode present".to_string()],
                },
                crate::apk::container::LanguageDetection {
                    language: "C/C++".to_string(),
                    confidence: "High".to_string(),
                    evidence: vec!["Native shared libraries present".to_string()],
                },
            ],
            warnings: Vec::new(),
            total_resources: 0,
            total_assets: 0,
        };
        let compact = CompactApkInspectData::from(&full);
        assert_eq!(compact.src, "archive");
        assert_eq!(compact.pkg.as_deref(), Some("com.example.app"));
        assert!(compact.manifest);
        assert!(compact.binary_manifest);
        assert_eq!(compact.langs, vec!["Java", "C/C++"]);
        let json_full = serde_json::to_string(&full).unwrap();
        let json_compact = serde_json::to_string(&compact).unwrap();
        assert!(json_compact.len() < json_full.len());
    }

    #[test]
    fn test_compact_manifest_info_reduction() {
        let full = ManifestInfo {
            package_name: "com.example.app".to_string(),
            version_code: Some(1),
            version_name: Some("1.0".to_string()),
            min_sdk_version: Some(21),
            target_sdk_version: Some(33),
            debuggable: false,
            permissions: vec!["android.permission.INTERNET".to_string()],
            activities: vec!["MainActivity".to_string()],
            services: Vec::new(),
            receivers: Vec::new(),
            providers: Vec::new(),
            raw_xml: None,
            ..Default::default()
        };
        let compact = CompactManifestInfo::from(&full);
        assert_eq!(compact.pkg, "com.example.app");
        assert_eq!(compact.perms.len(), 1);
        let json_full = serde_json::to_string(&full).unwrap();
        let json_compact = serde_json::to_string(&compact).unwrap();
        assert!(json_compact.len() < json_full.len());
        assert!(!json_compact.contains("services"));
    }

    #[test]
    fn test_compact_native_library_analysis_fields_and_reduction() {
        let full = crate::apk::NativeLibraryAnalysis {
            file_name: "lib/arm64-v8a/libnative.so".to_string(),
            architecture: "arm64".to_string(),
            abi: "arm64-v8a".to_string(),
            is_64_bit: true,
            bits: 64,
            elf_type: "DYN".to_string(),
            endianness: "little".to_string(),
            entry_point: 0x1000,
            soname: Some("libnative.so".to_string()),
            needed_libraries: vec!["libc.so".to_string(), "libm.so".to_string()],
            jni_functions: vec![crate::apk::JniFunction {
                name: "Java_com_example_app_MainActivity_stringFromJNI".to_string(),
                demangled_class: Some("com.example.app.MainActivity".to_string()),
                demangled_method: Some("stringFromJNI".to_string()),
                address: 0x109f4,
                size: 12,
                is_exported: true,
                xrefs: None,
            }],
            exported_symbols: vec!["JNI_OnLoad".to_string()],
            imported_symbols: vec!["malloc".to_string()],
            symbols: vec![crate::apk::native_so::NativeSymbol {
                name: "JNI_OnLoad".to_string(),
                demangled_name: None,
                address: 0x10900,
                size: 40,
                sym_type: "FUNC".to_string(),
                binding: "GLOBAL".to_string(),
                is_import: false,
            }],
            register_natives_detected: false,
            jni_native_methods: Vec::new(),
            register_natives_call_sites: Vec::new(),
            xrefs: None,
        };
        let compact = CompactNativeLibraryAnalysis::from(&full);
        assert_eq!(compact.file, "lib/arm64-v8a/libnative.so");
        assert_eq!(compact.arch, "arm64");
        assert_eq!(compact.abi, "arm64-v8a");
        assert_eq!(compact.entry, "0x1000");
        assert_eq!(compact.elf_type, "DYN");
        assert_eq!(compact.endian, "little");
        assert_eq!(compact.soname.as_deref(), Some("libnative.so"));
        assert_eq!(compact.deps, vec!["libc.so", "libm.so"]);
        assert_eq!(compact.jni.len(), 1);
        let json_full = serde_json::to_string(&full).unwrap();
        let json_compact = serde_json::to_string(&compact).unwrap();
        assert!(json_compact.len() < json_full.len());
    }
}
