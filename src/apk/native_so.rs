//! Native ELF `.so` shared library and JNI analysis subsystem.
//!
//! Provides in-memory parsing of ELF binaries using `goblin = "0.10.7"`, extracting
//! architecture, bitness, dynamic exports, imports, static JNI function mappings
//! (`Java_*` unmangling), dynamic RegisterNatives detection, and cross-reference queries.

use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::apk::container::ApkPackage;

/// Detected JNI function entry point within a native shared object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JniFunction {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub demangled_class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub demangled_method: Option<String>,
    pub address: u64,
    pub size: u64,
    pub is_exported: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xrefs: Option<crate::analysis::xrefs::XrefsResponse>,
}

/// Detailed symbol entry from ELF symbol table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeSymbol {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub demangled_name: Option<String>,
    pub address: u64,
    pub size: u64,
    pub sym_type: String, // "FUNC", "OBJECT", "NOTYPE", "TLS", etc.
    pub binding: String,  // "GLOBAL", "WEAK", "LOCAL"
    pub is_import: bool,
}

/// Cross-reference linking a Dalvik native method (`ACC_NATIVE = 0x0100`) to an ELF `.so` export or registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JniMethodCrossReference {
    pub dalvik_class: String,
    pub dalvik_method: String,
    pub dalvik_signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abi: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<u64>,
    pub registration_type: String, // "static_export", "dynamic_registernatives", "unresolved"
    /// Additive Phase-4 match confidence: "high" | "medium" | "low" | "none".
    #[serde(default)]
    pub match_confidence: String,
    /// Additive Phase-4 explanation of the evidence behind the match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_evidence: Option<String>,
}

/// One `JNINativeMethod` table entry recovered from a non-executable LOAD
/// segment: `{name_ptr, signature_ptr, fn_ptr}` validated against strings in
/// the image and a function pointer landing in an executable segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JniNativeMethodRegistration {
    pub method_name: String,
    pub jni_signature: String,
    pub function_address: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function_symbol: Option<String>,
    /// Virtual address of the table entry itself.
    pub registration_address: u64,
    /// "high" when fn_ptr resolves to a known symbol, otherwise "medium".
    pub confidence: String,
}

/// A direct branch from code to the `RegisterNatives` PLT stub, when the
/// target architecture encoding could be decoded statically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterNativesCallSite {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caller_symbol: Option<String>,
    pub call_address: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plt_address: Option<u64>,
    pub in_jni_onload: bool,
}

/// Analysis result for an Android native `.so` shared library.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NativeLibraryAnalysis {
    pub file_name: String,
    pub architecture: String,
    pub abi: String,
    pub is_64_bit: bool,
    pub bits: u32,
    pub elf_type: String,
    pub endianness: String,
    pub entry_point: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub soname: Option<String>,
    pub needed_libraries: Vec<String>,
    pub jni_functions: Vec<JniFunction>,
    pub exported_symbols: Vec<String>,
    pub imported_symbols: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub symbols: Vec<NativeSymbol>,
    pub register_natives_detected: bool,
    /// Additive Phase-4: validated `JNINativeMethod` table entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jni_native_methods: Vec<JniNativeMethodRegistration>,
    /// Additive Phase-4: static call sites targeting the RegisterNatives PLT.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub register_natives_call_sites: Vec<RegisterNativesCallSite>,
    /// Cross-reference index keyed by symbol name.
    ///
    /// A `BTreeMap` is used so the serialized JSON has a stable, deterministic
    /// key order. A `HashMap` would emit the keys in an arbitrary order that
    /// changes between runs, which makes the output impossible to diff and
    /// forces consumers to sort before comparing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xrefs: Option<std::collections::BTreeMap<String, crate::analysis::xrefs::XrefsResponse>>,
}

/// Unmangle a static JNI symbol name conforming to the JNI naming specification.
///
/// Converts e.g.:
/// - `Java_com_example_app_MainActivity_stringFromJNI` -> class `com.example.app.MainActivity`, method `stringFromJNI`
/// - `Java_com_example_app_MainActivity_validateLicense` -> class `com.example.app.MainActivity`, method `validateLicense`
/// - Handles `_1` escaping to `_`
/// - Handles `_2` escaping to `;`
/// - Handles `_3` escaping to `[`
/// - Handles `_0xxxx` Unicode codepoint escapes
/// - Handles `__` overloaded method signature suffix
pub fn unmangle_jni_symbol(symbol: &str) -> (Option<String>, Option<String>) {
    let stripped = if let Some(s) = symbol.strip_prefix("Java_") {
        s
    } else if let Some(s) = symbol.strip_prefix("_Java_") {
        s
    } else {
        return (None, None);
    };

    // If there is an overload signature separator "__", isolate the identifier part
    let (ident_part, _sig_part) = if let Some(idx) = stripped.find("__") {
        (&stripped[..idx], Some(&stripped[idx + 2..]))
    } else {
        (stripped, None)
    };

    // Helper to decode JNI escape sequences inside a token.
    //
    // Iterates over `char_indices` instead of collecting the token into a
    // `Vec<char>` first, which avoids an extra heap allocation per segment.
    fn decode_jni_component(comp: &str) -> String {
        let mut result = String::with_capacity(comp.len());
        let bytes = comp.as_bytes();
        let mut i = 0;
        while i < comp.len() {
            let ch = comp[i..].chars().next().unwrap();
            let ch_len = ch.len_utf8();
            if ch == '_' && i + 1 < comp.len() {
                match bytes[i + 1] {
                    b'1' => {
                        result.push('_');
                        i += 2;
                        continue;
                    }
                    b'2' => {
                        result.push(';');
                        i += 2;
                        continue;
                    }
                    b'3' => {
                        result.push('[');
                        i += 2;
                        continue;
                    }
                    b'0' if i + 5 < comp.len() => {
                        let hex_str = &comp[i + 2..i + 6];
                        if let Ok(code) = u32::from_str_radix(hex_str, 16) {
                            if let Some(decoded) = char::from_u32(code) {
                                result.push(decoded);
                                i += 6;
                                continue;
                            }
                        }
                    }
                    _ => {}
                }
            }
            result.push(ch);
            i += ch_len;
        }
        result
    }

    // Split into class packages and method name by unescaped '_'.
    //
    // Works directly over the source string with `char_indices` to avoid
    // materializing a `Vec<char>` of the whole symbol.
    let mut segments = Vec::new();
    let mut current_seg = String::new();
    let bytes = ident_part.as_bytes();
    let mut i = 0;

    while i < ident_part.len() {
        let ch = ident_part[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();

        if ch == '_' {
            // Check if this is an escaped sequence: _1, _2, _3, or _0xxxx
            if i + 1 < ident_part.len()
                && (bytes[i + 1] == b'1'
                    || bytes[i + 1] == b'2'
                    || bytes[i + 1] == b'3'
                    || (bytes[i + 1] == b'0' && i + 5 < ident_part.len()))
            {
                // Copy the escape sequence verbatim into the current segment;
                // `decode_jni_component` resolves it later.
                let seq_len = if bytes[i + 1] == b'0' { 6 } else { 2 };
                current_seg.push_str(&ident_part[i..i + seq_len]);
                i += seq_len;
            } else {
                // Unescaped '_' serves as package/class/method delimiter
                segments.push(decode_jni_component(&current_seg));
                current_seg.clear();
                i += 1;
            }
        } else {
            current_seg.push(ch);
            i += ch_len;
        }
    }

    if !current_seg.is_empty() {
        segments.push(decode_jni_component(&current_seg));
    }

    if segments.is_empty() {
        return (None, None);
    }

    if segments.len() == 1 {
        return (None, Some(segments.remove(0)));
    }

    let method = segments.pop();
    let class = segments.join(".");
    (Some(class), method)
}

/// Check if a symbol is an ARM mapping symbol or compiler internal that causes token bloat.
fn is_internal_symbol(name: &str) -> bool {
    // ARM mapping symbols: $a, $d, $t, $x (and suffixes like $d.0, $x.1)
    if name == "$a" || name.starts_with("$a.")
        || name == "$d" || name.starts_with("$d.")
        || name == "$t" || name.starts_with("$t.")
        || name == "$x" || name.starts_with("$x.")
    {
        return true;
    }
    // Compiler internals / exception handling / local labels
    if name.starts_with("DW.ref.")
        || name.starts_with("GCC_except_table")
        || name.starts_with("compiler_builtins")
        || name.starts_with(".L")
    {
        return true;
    }
    false
}

fn va_to_offset(elf: &goblin::elf::Elf, va: u64) -> Option<usize> {
    for ph in &elf.program_headers {
        if ph.p_type == goblin::elf::program_header::PT_LOAD
            && va >= ph.p_vaddr && va < ph.p_vaddr.saturating_add(ph.p_filesz)
        {
            return Some((ph.p_offset + (va - ph.p_vaddr)) as usize);
        }
    }
    None
}

fn in_exec_segment(elf: &goblin::elf::Elf, va: u64) -> bool {
    elf.program_headers.iter().any(|ph| {
        ph.p_type == goblin::elf::program_header::PT_LOAD && (ph.p_flags & 1) == 1
            && va >= ph.p_vaddr && va < ph.p_vaddr.saturating_add(ph.p_memsz.max(ph.p_filesz))
    })
}

fn read_cstr_at(bytes: &[u8], elf: &goblin::elf::Elf, va: u64) -> Option<String> {
    let off = va_to_offset(elf, va)?;
    let slice = bytes.get(off..)?;
    let end = slice.iter().position(|&b| b == 0)?;
    if end == 0 || end > 512 { return None; }
    std::str::from_utf8(&slice[..end]).ok().map(|s| s.to_string())
}

fn is_valid_jni_method_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 255 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
        && s.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$')
}

fn is_valid_jni_signature(s: &str) -> bool {
    if !s.starts_with('(') || s.len() < 3 { return false; }
    let close = match s.find(')') { Some(i) => i, None => return false };
    let valid_type = |t: &str, allow_void: bool| -> bool {
        if t.is_empty() { return false; }
        let b = t.as_bytes(); let mut i = 0;
        type Rec = fn(&[u8], &mut usize, bool) -> bool;
        fn one(b: &[u8], i: &mut usize, allow_void: bool) -> bool {
            if *i >= b.len() { return false; }
            match b[*i] {
                b'V' => { if allow_void { *i += 1; true } else { false } }
                b'Z' | b'B' | b'C' | b'S' | b'I' | b'J' | b'F' | b'D' => { *i += 1; true }
                b'[' => { *i += 1; one(b, i, false) }
                b'L' => {
                    *i += 1;
                    let start = *i;
                    while *i < b.len() && b[*i] != b';' { *i += 1; }
                    *i > start && *i < b.len() && { *i += 1; true }
                }
                _ => false,
            }
        }
        let _: Rec = one;
        while i < b.len() { if !one(b, &mut i, allow_void) { return false; } }
        i == b.len()
    };
    (valid_type(&s[1..close], false) || s[1..close].is_empty())
        && valid_type(&s[close + 1..], true)
}

fn read_ptr(bytes: &[u8], off: usize, is_64: bool, little: bool) -> Option<u64> {
    if is_64 {
        let s = bytes.get(off..off + 8)?;
        Some(if little { u64::from_le_bytes(s.try_into().ok()?) } else { u64::from_be_bytes(s.try_into().ok()?) })
    } else {
        let s = bytes.get(off..off + 4)?;
        Some(if little { u32::from_le_bytes(s.try_into().ok()?) as u64 } else { u32::from_be_bytes(s.try_into().ok()?) as u64 })
    }
}

fn extract_jni_native_methods(bytes: &[u8], elf: &goblin::elf::Elf, symbols: &[NativeSymbol]) -> Vec<JniNativeMethodRegistration> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let ptr_sz = if elf.is_64 { 8 } else { 4 };
    for ph in &elf.program_headers {
        if ph.p_type != goblin::elf::program_header::PT_LOAD || (ph.p_flags & 1) == 1 || ph.p_filesz < (ptr_sz * 3) as u64 { continue; }
        let seg_start = ph.p_offset as usize;
        let seg_end = (ph.p_offset + ph.p_filesz) as usize;
        let mut off = seg_start;
        while off + ptr_sz * 3 <= seg_end.min(bytes.len()) {
            if let (Some(p0), Some(p1), Some(p2)) = (read_ptr(bytes, off, elf.is_64, elf.little_endian), read_ptr(bytes, off + ptr_sz, elf.is_64, elf.little_endian), read_ptr(bytes, off + ptr_sz * 2, elf.is_64, elf.little_endian)) {
                if p0 != 0 && p1 != 0 && p2 != 0 && in_exec_segment(elf, p2) {
                    if let (Some(name), Some(sig)) = (read_cstr_at(bytes, elf, p0), read_cstr_at(bytes, elf, p1)) {
                        if is_valid_jni_method_name(&name) && is_valid_jni_signature(&sig) {
                            let key = (name.clone(), sig.clone(), p2);
                            if seen.insert(key) {
                                let sym = symbols.iter().find(|s| s.address == p2 && !s.is_import);
                                out.push(JniNativeMethodRegistration {
                                    method_name: name, jni_signature: sig, function_address: p2,
                                    function_symbol: sym.map(|s| s.name.clone()),
                                    registration_address: ph.p_vaddr + (off - seg_start) as u64,
                                    confidence: if sym.is_some() { "high".into() } else { "medium".into() },
                                });
                                if out.len() >= 256 { return out; }
                            }
                            off += ptr_sz * 3;
                            continue;
                        }
                    }
                }
            }
            off += ptr_sz;
        }
    }
    out
}

fn symbol_containing<'a>(symbols: &'a [NativeSymbol], addr: u64) -> Option<&'a NativeSymbol> {
    symbols.iter().filter(|s| s.address <= addr && s.size > 0 && addr < s.address + s.size && s.sym_type == "FUNC")
        .max_by_key(|s| s.address)
}

fn extract_registernatives_call_sites(bytes: &[u8], elf: &goblin::elf::Elf, symbols: &[NativeSymbol]) -> Vec<RegisterNativesCallSite> {
    let is_aarch64 = elf.header.e_machine == goblin::elf::header::EM_AARCH64;
    let is_x86_64 = elf.header.e_machine == goblin::elf::header::EM_X86_64;
    if !is_aarch64 && !is_x86_64 { return Vec::new(); }
    let plt = elf.section_headers.iter().find(|sh| elf.shdr_strtab.get_at(sh.sh_name).map(|n| n == ".plt").unwrap_or(false));
    let Some(plt) = plt else { return Vec::new() };
    let reg_idx = elf.pltrelocs.iter().position(|r| {
        let si = r.r_sym as usize;
        elf.dynsyms.get(si).and_then(|s| elf.dynstrtab.get_at(s.st_name)).map(|n| n == "RegisterNatives").unwrap_or(false)
    });
    let Some(idx) = reg_idx else { return Vec::new() };
    let stub = plt.sh_addr + 16 * (idx as u64 + 1);
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for ph in &elf.program_headers {
        if ph.p_type != goblin::elf::program_header::PT_LOAD || (ph.p_flags & 1) == 0 { continue; }
        let start = ph.p_offset as usize; let end = ((ph.p_offset + ph.p_filesz) as usize).min(bytes.len());
        if is_aarch64 {
            let mut off = start;
            while off + 4 <= end {
                let va = ph.p_vaddr + (off - start) as u64;
                let insn = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
                if insn >> 26 == 0b100101 {
                    let imm = ((insn & 0x3ff_ffff) << 6) as i32 >> 6;
                    if va.wrapping_add((imm as i64 * 4) as u64) == stub && seen.insert(va) {
                        let caller = symbol_containing(symbols, va);
                        out.push(RegisterNativesCallSite { caller_symbol: caller.map(|s| s.name.clone()), call_address: va, plt_address: Some(stub), in_jni_onload: caller.is_some_and(|s| s.name == "JNI_OnLoad") });
                        if out.len() >= 32 { return out; }
                    }
                }
                off += 4;
            }
        } else {
            let mut off = start;
            while off + 5 <= end {
                if bytes[off] == 0xE8 {
                    let va = ph.p_vaddr + (off - start) as u64;
                    let rel = i32::from_le_bytes(bytes[off + 1..off + 5].try_into().unwrap());
                    if va.wrapping_add(5).wrapping_add(rel as u64) == stub && seen.insert(va) {
                        let caller = symbol_containing(symbols, va);
                        out.push(RegisterNativesCallSite { caller_symbol: caller.map(|s| s.name.clone()), call_address: va, plt_address: Some(stub), in_jni_onload: caller.is_some_and(|s| s.name == "JNI_OnLoad") });
                        if out.len() >= 32 { return out; }
                    }
                }
                off += 1;
            }
        }
    }
    out
}

/// Parse raw ELF shared library bytes and extract JNI entry points and metadata.
pub fn parse_native_so_bytes(bytes: &[u8], file_name: &str) -> Result<NativeLibraryAnalysis, AppError> {
    if bytes.is_empty() {
        return Err(AppError::ZeroByteFile(file_name.to_string()));
    }
    if bytes.len() < 4 || !bytes.starts_with(b"\x7fELF") {
        return Err(AppError::InvalidBinary(format!(
            "File '{}' is not a valid ELF binary",
            file_name
        )));
    }

    let elf = goblin::elf::Elf::parse(bytes).map_err(|e| {
        AppError::InvalidBinary(format!("Failed to parse ELF '{}': {}", file_name, e))
    })?;

    let architecture = match elf.header.e_machine {
        goblin::elf::header::EM_AARCH64 => "arm64".to_string(),
        goblin::elf::header::EM_ARM => "arm".to_string(),
        goblin::elf::header::EM_X86_64 => "x86_64".to_string(),
        goblin::elf::header::EM_386 => "x86".to_string(),
        goblin::elf::header::EM_MIPS => "mips".to_string(),
        goblin::elf::header::EM_RISCV => "riscv".to_string(),
        other => format!("unknown({})", other),
    };

    let abi = match elf.header.e_machine {
        goblin::elf::header::EM_AARCH64 => "arm64-v8a".to_string(),
        goblin::elf::header::EM_ARM => "armeabi-v7a".to_string(),
        goblin::elf::header::EM_X86_64 => "x86_64".to_string(),
        goblin::elf::header::EM_386 => "x86".to_string(),
        goblin::elf::header::EM_RISCV => "riscv64".to_string(),
        goblin::elf::header::EM_MIPS => {
            if elf.is_64 {
                "mips64".to_string()
            } else {
                "mips".to_string()
            }
        }
        _ => "unknown".to_string(),
    };

    let is_64_bit = elf.is_64;
    let bits = if elf.is_64 { 64 } else { 32 };

    let elf_type = match elf.header.e_type {
        goblin::elf::header::ET_DYN => "DYN".to_string(),
        goblin::elf::header::ET_EXEC => "EXEC".to_string(),
        goblin::elf::header::ET_REL => "REL".to_string(),
        goblin::elf::header::ET_CORE => "CORE".to_string(),
        other => format!("ET_{}", other),
    };

    let endianness = if elf.little_endian {
        "little".to_string()
    } else {
        "big".to_string()
    };

    let entry_point = elf.entry;
    let soname = elf.soname.map(|s| s.to_string());
    let needed_libraries: Vec<String> = elf.libraries.iter().map(|s| s.to_string()).collect();

    let mut exported_set = BTreeSet::new();
    let mut imported_set = BTreeSet::new();
    let mut jni_functions = Vec::new();
    let mut seen_jni = HashSet::new();
    let mut symbols = Vec::new();
    let mut seen_symbols = HashSet::new();

    let mut process_sym = |sym: &goblin::elf::sym::Sym, name: &str| {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return;
        }

        let is_import = sym.st_shndx == goblin::elf::section_header::SHN_UNDEF as usize;
        let is_internal = is_internal_symbol(trimmed);

        if is_import {
            imported_set.insert(trimmed.to_string());
        } else if !is_internal {
            exported_set.insert(trimmed.to_string());
        }

        // Unmangle at most once per symbol and reuse the result for both the
        // JNI export list and the demangled symbol table. Unmangling allocates
        // several `String`s and `Vec<char>`s, so doing it twice per symbol was
        // a significant cost on large shared objects.
        let looks_like_jni = trimmed.starts_with("Java_") || trimmed.starts_with("_Java_");
        let is_new_jni = looks_like_jni && seen_jni.insert(trimmed.to_string());

        let unmangled = if is_new_jni || !is_internal {
            Some(unmangle_jni_symbol(trimmed))
        } else {
            None
        };

        if is_new_jni {
            if let Some((demangled_class, demangled_method)) = unmangled.clone() {
                jni_functions.push(JniFunction {
                    name: trimmed.to_string(),
                    demangled_class,
                    demangled_method,
                    address: sym.st_value,
                    size: sym.st_size,
                    is_exported: !is_import,
                    xrefs: None,
                });
            }
        }

        if !is_internal {
            let key = (trimmed.to_string(), is_import);
            if seen_symbols.insert(key) {
                let sym_type = match goblin::elf::sym::st_type(sym.st_info) {
                    goblin::elf::sym::STT_NOTYPE => "NOTYPE",
                    goblin::elf::sym::STT_OBJECT => "OBJECT",
                    goblin::elf::sym::STT_FUNC => "FUNC",
                    goblin::elf::sym::STT_SECTION => "SECTION",
                    goblin::elf::sym::STT_FILE => "FILE",
                    goblin::elf::sym::STT_COMMON => "COMMON",
                    goblin::elf::sym::STT_TLS => "TLS",
                    _ => "OTHER",
                }
                .to_string();

                let binding = match goblin::elf::sym::st_bind(sym.st_info) {
                    goblin::elf::sym::STB_LOCAL => "LOCAL",
                    goblin::elf::sym::STB_GLOBAL => "GLOBAL",
                    goblin::elf::sym::STB_WEAK => "WEAK",
                    _ => "OTHER",
                }
                .to_string();

                let demangled_name = unmangled.and_then(|(cls, meth)| match (cls, meth) {
                    (Some(c), Some(m)) => Some(format!("{c}.{m}")),
                    (None, Some(m)) => Some(m),
                    (Some(c), None) => Some(c),
                    (None, None) => None,
                });

                symbols.push(NativeSymbol {
                    name: trimmed.to_string(),
                    demangled_name,
                    address: sym.st_value,
                    size: sym.st_size,
                    sym_type,
                    binding,
                    is_import,
                });
            }
        }
    };

    // 1. Process dynamic symbol table (.dynsym) - available even in stripped binaries
    for sym in &elf.dynsyms {
        if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
            process_sym(&sym, name);
        }
    }

    // 2. Process static symbol table (.symtab) if present
    for sym in &elf.syms {
        if let Some(name) = elf.strtab.get_at(sym.st_name) {
            process_sym(&sym, name);
        }
    }

    symbols.sort_by(|a, b| (a.address, &a.name).cmp(&(b.address, &b.name)));

    // 3. Dynamic RegisterNatives detection (Phase-4 deepened below).
    let mut register_natives_detected = exported_set.contains("RegisterNatives")
        || imported_set.contains("RegisterNatives")
        || bytes.windows(15).any(|w| w == b"RegisterNatives");

    // Phase-4: recover validated JNINativeMethod tables and direct
    // RegisterNatives PLT call sites. Bounded work: capped result counts,
    // single pass over non-exec LOAD data / exec code per library.
    let jni_native_methods = extract_jni_native_methods(bytes, &elf, &symbols);
    let register_natives_call_sites =
        extract_registernatives_call_sites(bytes, &elf, &symbols);
    if !jni_native_methods.is_empty() {
        register_natives_detected = true;
    }

    let exported_symbols: Vec<String> = exported_set.into_iter().collect();
    let imported_symbols: Vec<String> = imported_set.into_iter().collect();

    Ok(NativeLibraryAnalysis {
        file_name: file_name.to_string(),
        architecture,
        abi,
        is_64_bit,
        bits,
        elf_type,
        endianness,
        entry_point,
        soname,
        needed_libraries,
        jni_functions,
        exported_symbols,
        imported_symbols,
        symbols,
        register_natives_detected,
        jni_native_methods,
        register_natives_call_sites,
        xrefs: None,
    })
}

/// Analyze cross references to a JNI function using radare2 (`axtj` / `axffj`).
pub fn analyze_jni_xrefs(
    so_path: &Path,
    jni_symbol: &str,
) -> Result<crate::analysis::xrefs::XrefsResponse, AppError> {
    if !so_path.exists() {
        return Err(AppError::FileNotFound(so_path.display().to_string()));
    }
    let driver = crate::r2::R2Driver::new(so_path, None, None, true)?;
    crate::analysis::xrefs::analyze_xrefs(
        &driver,
        jni_symbol,
        crate::analysis::xrefs::XrefDirection::All,
        None,
    )
}

/// Analyze cross-references for several JNI symbols within a single shared
/// radare2 session.
///
/// Creating an [`crate::r2::R2Driver`] per symbol spawns a separate radare2
/// process for every entry, which is extremely slow for packages exposing many
/// JNI exports. This helper opens the target once and reuses the session for
/// every requested symbol.
///
/// Symbols that fail to analyze are simply omitted from the result map, which
/// mirrors the per-symbol error handling of [`analyze_jni_xrefs`].
pub fn analyze_jni_xrefs_batch(
    so_path: &Path,
    jni_symbols: &[String],
) -> Result<std::collections::BTreeMap<String, crate::analysis::xrefs::XrefsResponse>, AppError> {
    if !so_path.exists() {
        return Err(AppError::FileNotFound(so_path.display().to_string()));
    }
    if jni_symbols.is_empty() {
        return Ok(std::collections::BTreeMap::new());
    }

    let driver = crate::r2::R2Driver::new(so_path, None, None, true)?;
    crate::analysis::xrefs::analyze_xrefs_batch(
        &driver,
        jni_symbols,
        crate::analysis::xrefs::XrefDirection::All,
        None,
    )
}

/// Correlate Dalvik methods with ELF `.so` native libraries.
///
/// Filters methods for native declarations (`access_flags & 0x0100 != 0`) and resolves
/// static JNI exports (`Java_<class>_<method>`) or dynamic `RegisterNatives` registrations.
pub fn correlate_jni_methods(
    dalvik_methods: &[crate::apk::dex::DexMethodSummary],
    native_libs: &[NativeLibraryAnalysis],
) -> Vec<JniMethodCrossReference> {
    let mut results = Vec::new();

    for m in dalvik_methods {
        if (m.access_flags & 0x0100) == 0 {
            continue;
        }

        let mut matched = false;
        // Search in native libraries
        for lib in native_libs {
            for jni in &lib.jni_functions {
                let method_match = jni
                    .demangled_method
                    .as_deref()
                    .map(|dm| dm == m.name)
                    .unwrap_or(false)
                    || jni.name.ends_with(&format!("_{}", m.name))
                    || jni.name.contains(&m.name);

                if method_match {
                    let dalvik_class = jni
                        .demangled_class
                        .clone()
                        .unwrap_or_default();

                    results.push(JniMethodCrossReference {
                        dalvik_class,
                        dalvik_method: m.name.clone(),
                        dalvik_signature: m.signature.clone(),
                        native_symbol: Some(jni.name.clone()),
                        library_path: Some(lib.file_name.clone()),
                        abi: Some(lib.abi.clone()),
                        address: Some(jni.address),
                        registration_type: "static_export".to_string(),
                        match_confidence: if jni.demangled_class.is_some() { "high".to_string() } else { "medium".to_string() },
                        match_evidence: Some(if jni.demangled_class.is_some() { "Static JNI export demangles to matching class and method".to_string() } else { "Static JNI export method-name match only".to_string() }),
                    });
                    matched = true;
                    break;
                }
            }
            if matched {
                break;
            }
        }

        if !matched {
            // Phase-4: validated JNINativeMethod table (name+signature) is high confidence.
            for lib in native_libs {
                if let Some(reg) = lib.jni_native_methods.iter().find(|r| r.method_name == m.name && (r.jni_signature == m.signature || m.signature.is_empty())) {
                    results.push(JniMethodCrossReference {
                        dalvik_class: String::new(),
                        dalvik_method: m.name.clone(),
                        dalvik_signature: m.signature.clone(),
                        native_symbol: reg.function_symbol.clone(),
                        library_path: Some(lib.file_name.clone()),
                        abi: Some(lib.abi.clone()),
                        address: Some(reg.function_address),
                        registration_type: "dynamic_registernatives".to_string(),
                        match_confidence: "high".to_string(),
                        match_evidence: Some(format!("JNINativeMethod table entry signature {} at 0x{:x}", reg.jni_signature, reg.registration_address)),
                    });
                    matched = true;
                    break;
                }
            }
            if matched { continue; }
            let any_dynamic = native_libs.iter().any(|l| l.register_natives_detected);
            let (registration_type, match_confidence, match_evidence) = if any_dynamic {
                ("dynamic_registernatives".to_string(), "low".to_string(), Some("RegisterNatives/JNINativeMethod table detected in library, but no entry matched this method".to_string()))
            } else {
                ("unresolved".to_string(), "none".to_string(), Some("No static JNI export or RegisterNatives evidence found".to_string()))
            };

            results.push(JniMethodCrossReference {
                dalvik_class: String::new(),
                dalvik_method: m.name.clone(),
                dalvik_signature: m.signature.clone(),
                native_symbol: None,
                library_path: None,
                abi: None,
                address: None,
                registration_type,
                match_confidence,
                match_evidence,
            });
        }
    }

    // Also include any static JNI functions from native_libs not already present
    for lib in native_libs {
        for jni in &lib.jni_functions {
            let already_present = results.iter().any(|r| {
                r.native_symbol.as_deref() == Some(&jni.name)
                    || (jni.demangled_method.is_some() && r.dalvik_method == *jni.demangled_method.as_ref().unwrap())
            });
            if !already_present {
                results.push(JniMethodCrossReference {
                    dalvik_class: jni.demangled_class.clone().unwrap_or_default(),
                    dalvik_method: jni.demangled_method.clone().unwrap_or_else(|| jni.name.clone()),
                    dalvik_signature: String::new(),
                    native_symbol: Some(jni.name.clone()),
                    library_path: Some(lib.file_name.clone()),
                    abi: Some(lib.abi.clone()),
                    address: Some(jni.address),
                    registration_type: "static_export".to_string(),
                    match_confidence: if jni.demangled_class.is_some() { "high".to_string() } else { "medium".to_string() },
                    match_evidence: Some("Unmatched static JNI export enumerated from native library".to_string()),
                });
            }
        }
    }

    results
}

/// Cross-reference Dalvik class summaries with native `.so` libraries.
pub fn cross_reference_classes(
    classes: &[crate::apk::dex::DexClassSummary],
    native_libs: &[NativeLibraryAnalysis],
) -> Vec<JniMethodCrossReference> {
    let mut results = Vec::new();

    for class in classes {
        let clean_class_name = class
            .name
            .trim_matches(|c| c == 'L' || c == ';')
            .replace('/', ".");

        for m in &class.methods {
            if (m.access_flags & 0x0100) == 0 {
                continue;
            }

            let mut matched = false;
            for lib in native_libs {
                for jni in &lib.jni_functions {
                    let class_match = jni
                        .demangled_class
                        .as_deref()
                        .map(|dc| dc == clean_class_name || clean_class_name.ends_with(dc) || dc.ends_with(&clean_class_name))
                        .unwrap_or(false);

                    let method_match = jni
                        .demangled_method
                        .as_deref()
                        .map(|dm| dm == m.name)
                        .unwrap_or(false);

                    if (class_match && method_match)
                        || jni.name.contains(&format!("{}_{}", clean_class_name.replace('.', "_"), m.name))
                    {
                        results.push(JniMethodCrossReference {
                            dalvik_class: clean_class_name.clone(),
                            dalvik_method: m.name.clone(),
                            dalvik_signature: m.signature.clone(),
                            native_symbol: Some(jni.name.clone()),
                            library_path: Some(lib.file_name.clone()),
                            abi: Some(lib.abi.clone()),
                            address: Some(jni.address),
                            registration_type: "static_export".to_string(),
                            match_confidence: "high".to_string(),
                            match_evidence: Some("Static JNI export demangles to matching class and method".to_string()),
                        });
                        matched = true;
                        break;
                    }
                }
                if matched {
                    break;
                }
            }

            if !matched {
                // Secondary check: match on method name if static JNI symbol contains it
                for lib in native_libs {
                    for jni in &lib.jni_functions {
                        if jni
                            .demangled_method
                            .as_deref()
                            .map(|dm| dm == m.name)
                            .unwrap_or(false)
                        {
                            results.push(JniMethodCrossReference {
                                dalvik_class: clean_class_name.clone(),
                                dalvik_method: m.name.clone(),
                                dalvik_signature: m.signature.clone(),
                                native_symbol: Some(jni.name.clone()),
                                library_path: Some(lib.file_name.clone()),
                                abi: Some(lib.abi.clone()),
                                address: Some(jni.address),
                                registration_type: "static_export".to_string(),
                                match_confidence: "medium".to_string(),
                                match_evidence: Some("Static JNI export method-name match only (class mismatch)".to_string()),
                            });
                            matched = true;
                            break;
                        }
                    }
                    if matched {
                        break;
                    }
                }
            }

            if !matched {
                // Phase-4: validated JNINativeMethod table (name+signature) is high confidence.
                for lib in native_libs {
                    if let Some(reg) = lib.jni_native_methods.iter().find(|r| r.method_name == m.name && (r.jni_signature == m.signature || m.signature.is_empty())) {
                        results.push(JniMethodCrossReference {
                            dalvik_class: clean_class_name.clone(),
                            dalvik_method: m.name.clone(),
                            dalvik_signature: m.signature.clone(),
                            native_symbol: reg.function_symbol.clone(),
                            library_path: Some(lib.file_name.clone()),
                            abi: Some(lib.abi.clone()),
                            address: Some(reg.function_address),
                            registration_type: "dynamic_registernatives".to_string(),
                            match_confidence: "high".to_string(),
                            match_evidence: Some(format!("JNINativeMethod table entry signature {} at 0x{:x}", reg.jni_signature, reg.registration_address)),
                        });
                        matched = true;
                        break;
                    }
                }
            }
            if !matched {
                let any_dynamic = native_libs.iter().any(|l| l.register_natives_detected);
                let (registration_type, match_confidence, match_evidence) = if any_dynamic {
                    ("dynamic_registernatives".to_string(), "low".to_string(), Some("RegisterNatives/JNINativeMethod table detected in library, but no entry matched this method".to_string()))
                } else {
                    ("unresolved".to_string(), "none".to_string(), Some("No static JNI export or RegisterNatives evidence found".to_string()))
                };

                results.push(JniMethodCrossReference {
                    dalvik_class: clean_class_name.clone(),
                    dalvik_method: m.name.clone(),
                    dalvik_signature: m.signature.clone(),
                    native_symbol: None,
                    library_path: None,
                    abi: None,
                    address: None,
                    registration_type,
                    match_confidence,
                    match_evidence,
                });
            }
        }
    }

    // Also include any static JNI exports from native_libs not already matched from Dalvik classes
    for lib in native_libs {
        for jni in &lib.jni_functions {
            let already_present = results.iter().any(|r| {
                r.native_symbol.as_deref() == Some(&jni.name)
                    || (jni.demangled_method.is_some() && r.dalvik_method == *jni.demangled_method.as_ref().unwrap() && !r.dalvik_class.is_empty())
            });
            if !already_present {
                let dalvik_class = jni.demangled_class.clone().unwrap_or_default();
                let dalvik_method = jni.demangled_method.clone().unwrap_or_else(|| jni.name.clone());
                let dalvik_signature = classes
                    .iter()
                    .find(|c| {
                        let clean = c.name.trim_matches(|ch| ch == 'L' || ch == ';').replace('/', ".");
                        clean == dalvik_class || dalvik_class.ends_with(&clean)
                    })
                    .and_then(|c| c.methods.iter().find(|m| m.name == dalvik_method))
                    .map(|m| m.signature.clone())
                    .unwrap_or_default();

                results.push(JniMethodCrossReference {
                    dalvik_class,
                    dalvik_method,
                    dalvik_signature,
                    native_symbol: Some(jni.name.clone()),
                    library_path: Some(lib.file_name.clone()),
                    abi: Some(lib.abi.clone()),
                    address: Some(jni.address),
                    registration_type: "static_export".to_string(),
                    match_confidence: if jni.demangled_class.is_some() { "high".to_string() } else { "medium".to_string() },
                    match_evidence: Some("Unmatched static JNI export enumerated from native library".to_string()),
                });
            }
        }
    }

    results
}

/// Cross-reference parsed DEX analysis results with native `.so` libraries.
pub fn cross_reference_jni_methods(
    dex_results: &[crate::apk::dex::DexAnalysisResult],
    native_libs: &[NativeLibraryAnalysis],
) -> Vec<JniMethodCrossReference> {
    let mut all_classes = Vec::new();
    for d in dex_results {
        all_classes.extend(d.classes.clone());
    }
    cross_reference_classes(&all_classes, native_libs)
}

// -----------------------------------------------------------------------------
// ApkPackage Extension Methods for Native Libraries
// -----------------------------------------------------------------------------

impl ApkPackage {
    /// Analyze native `.so` shared libraries contained in this package across all ABIs.
    pub fn analyze_native_libraries(&self) -> Result<Vec<NativeLibraryAnalysis>, AppError> {
        let mut results = Vec::new();
        for entries in self.native_libraries.values() {
            for entry in entries {
                // Reuse the memoized ELF parse when available. The memoized
                // value is shared behind an `Arc`; the public API still hands
                // back an owned result, so the clone happens once here rather
                // than on every internal cache lookup.
                let analysis = match self.cached_native_analysis(entry) {
                    Some(analysis) => (*analysis).clone(),
                    None => {
                        let bytes = self.read_entry(&entry.name)?;
                        parse_native_so_bytes(&bytes, &entry.name)?
                    }
                };
                results.push(analysis);
            }
        }
        Ok(results)
    }

    /// Analyze a specific native library by entry name or ABI.
    pub fn analyze_native_library(&self, name_or_abi: &str) -> Result<NativeLibraryAnalysis, AppError> {
        // 1. Exact match on entry name (e.g. "lib/arm64-v8a/libnative.so")
        for entries in self.native_libraries.values() {
            for entry in entries {
                if entry.name == name_or_abi {
                    let bytes = self.read_entry(&entry.name)?;
                    return parse_native_so_bytes(&bytes, &entry.name);
                }
            }
        }

        // 2. Suffix match on entry name (e.g. "libnative.so" matching "lib/arm64-v8a/libnative.so")
        let target_suffix = format!("/{}", name_or_abi.trim_start_matches('/'));
        for entries in self.native_libraries.values() {
            for entry in entries {
                if entry.name.ends_with(&target_suffix) || entry.name.ends_with(name_or_abi) {
                    let bytes = self.read_entry(&entry.name)?;
                    return parse_native_so_bytes(&bytes, &entry.name);
                }
            }
        }

        // 3. Match by ABI name (e.g. "arm64-v8a")
        if let Some(entries) = self.native_libraries.get(name_or_abi) {
            if let Some(first) = entries.first() {
                let bytes = self.read_entry(&first.name)?;
                return parse_native_so_bytes(&bytes, &first.name);
            }
        }

        Err(AppError::FileNotFound(format!(
            "Native library '{}' not found in package",
            name_or_abi
        )))
    }
}

// -----------------------------------------------------------------------------
// Unit Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fixture_aarch64_lib() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("sample_aarch64_lib.so")
    }

    fn fixture_aarch64_stripped() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("sample_aarch64_stripped.so")
    }

    #[test]
    fn test_unmangle_jni_standard() {
        let (cls, meth) = unmangle_jni_symbol("Java_com_example_app_MainActivity_stringFromJNI");
        assert_eq!(cls.as_deref(), Some("com.example.app.MainActivity"));
        assert_eq!(meth.as_deref(), Some("stringFromJNI"));
    }

    #[test]
    fn test_unmangle_jni_underscores() {
        let (cls, meth) = unmangle_jni_symbol("Java_com_example_my_1package_My_1Class_do_1something");
        assert_eq!(cls.as_deref(), Some("com.example.my_package.My_Class"));
        assert_eq!(meth.as_deref(), Some("do_something"));
    }

    #[test]
    fn test_unmangle_jni_overloaded() {
        let (cls, meth) = unmangle_jni_symbol("Java_com_example_Foo_calculate__I");
        assert_eq!(cls.as_deref(), Some("com.example.Foo"));
        assert_eq!(meth.as_deref(), Some("calculate"));
    }

    #[test]
    fn test_unmangle_jni_inner_class_dollar() {
        let (cls, meth) = unmangle_jni_symbol("Java_com_example_Main_00024Inner_work");
        assert_eq!(cls.as_deref(), Some("com.example.Main$Inner"));
        assert_eq!(meth.as_deref(), Some("work"));
    }

    #[test]
    fn test_unmangle_non_jni() {
        let (cls, meth) = unmangle_jni_symbol("helper_add");
        assert!(cls.is_none());
        assert!(meth.is_none());
    }

    #[test]
    fn test_unmangle_jni_escape_sequences() {
        // `_1` -> `_`, `_2` -> `;`, `_3` -> `[`
        let (cls, meth) = unmangle_jni_symbol("Java_com_example_1pkg_2cls_3arr_method");
        assert_eq!(cls.as_deref(), Some("com.example_pkg;cls[arr"));
        assert_eq!(meth.as_deref(), Some("method"));

        // `_0xxxx` unicode escape -> '$' (0x24)
        let (cls, meth) = unmangle_jni_symbol("Java_com_example_Main_00024Inner_work");
        assert_eq!(cls.as_deref(), Some("com.example.Main$Inner"));
        assert_eq!(meth.as_deref(), Some("work"));

        // A trailing `_0` with insufficient hex digits is not a valid escape, so
        // the `_` acts as a plain delimiter and `0` becomes the method name.
        let (cls, meth) = unmangle_jni_symbol("Java_com_example_0");
        assert_eq!(cls.as_deref(), Some("com.example"));
        assert_eq!(meth.as_deref(), Some("0"));
    }

    #[test]
    fn test_unmangle_jni_multibyte_class_names() {
        // Non-ASCII class names must survive the byte-indexed scan without
        // panicking on a char boundary.
        let (cls, meth) = unmangle_jni_symbol("Java_com_éxample_App_do_1thing");
        assert_eq!(cls.as_deref(), Some("com.éxample.App"));
        assert_eq!(meth.as_deref(), Some("do_thing"));
    }

    #[test]
    fn test_unmangle_jni_edge_cases() {
        // Empty remainder
        assert_eq!(unmangle_jni_symbol("Java_"), (None, None));
        // Leading underscore variant
        let (cls, meth) = unmangle_jni_symbol("_Java_com_example_Method");
        assert_eq!(cls.as_deref(), Some("com.example"));
        assert_eq!(meth.as_deref(), Some("Method"));
        // Single segment: treated as a method with no class
        let (cls, meth) = unmangle_jni_symbol("Java_standalone");
        assert_eq!(cls.as_deref(), None);
        assert_eq!(meth.as_deref(), Some("standalone"));
    }

    #[test]
    fn test_parse_aarch64_so() {
        let so_path = fixture_aarch64_lib();
        assert!(so_path.exists(), "sample_aarch64_lib.so must exist");
        let bytes = std::fs::read(&so_path).unwrap();

        let analysis = parse_native_so_bytes(&bytes, "sample_aarch64_lib.so").unwrap();
        assert!(analysis.is_64_bit, "Must be 64-bit ELF");
        assert_eq!(analysis.architecture, "arm64");
        assert_eq!(analysis.abi, "arm64-v8a");
        assert_eq!(analysis.bits, 64);
        assert_eq!(analysis.elf_type, "DYN");
        assert_eq!(analysis.endianness, "little");
        assert!(!analysis.symbols.is_empty(), "Symbols list should be populated");

        // Verify ARM mapping symbols ($d, $x) and compiler internals are filtered
        assert!(!analysis.exported_symbols.contains(&"$d".to_string()));
        assert!(!analysis.exported_symbols.contains(&"$x".to_string()));
        assert!(!analysis.exported_symbols.iter().any(|s| s.starts_with("DW.ref.")));
        assert!(!analysis.exported_symbols.iter().any(|s| s.starts_with("GCC_except_table")));

        // Verify JNI functions
        assert!(!analysis.jni_functions.is_empty());
        let string_jni = analysis.jni_functions.iter().find(|j| j.name.contains("stringFromJNI"));
        assert!(string_jni.is_some(), "stringFromJNI must be present");
        let sj = string_jni.unwrap();
        assert_eq!(sj.demangled_class.as_deref(), Some("com.example.app.MainActivity"));
        assert_eq!(sj.demangled_method.as_deref(), Some("stringFromJNI"));
        assert!(sj.is_exported);

        // Verify other exported methods
        assert!(analysis.jni_functions.iter().any(|j| j.name.contains("validateLicense")));
        assert!(analysis.jni_functions.iter().any(|j| j.name.contains("getAppName")));

        // Verify exported symbols
        assert!(analysis.exported_symbols.iter().any(|s| s.contains("JNI_OnLoad")));
        assert!(analysis.exported_symbols.iter().any(|s| s.contains("auth_gate_check")));
    }

    #[test]
    fn test_parse_aarch64_stripped_so() {
        let so_path = fixture_aarch64_stripped();
        assert!(so_path.exists(), "sample_aarch64_stripped.so must exist");
        let bytes = std::fs::read(&so_path).unwrap();

        let analysis = parse_native_so_bytes(&bytes, "sample_aarch64_stripped.so").unwrap();
        assert!(analysis.is_64_bit);
        assert_eq!(analysis.architecture, "arm64");
        // Stripped ELF still has dynamic symbols in .dynsym
        assert!(analysis.jni_functions.iter().any(|j| j.name.contains("stringFromJNI")));
    }

    #[test]
    fn test_parse_invalid_elf() {
        let bad_bytes = b"not an elf binary at all";
        let res = parse_native_so_bytes(bad_bytes, "invalid.so");
        assert!(res.is_err());
    }

    #[test]
    fn test_parse_empty_so() {
        let res = parse_native_so_bytes(&[], "empty.so");
        assert!(res.is_err());
    }

    #[test]
    fn test_apk_package_analyze_native_libraries() {
        let raw_apk = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("sample_raw.apk");
        if raw_apk.exists() {
            let pkg = ApkPackage::open(&raw_apk).expect("open raw apk");
            let libs = pkg.analyze_native_libraries().expect("analyze native libraries");
            assert!(!libs.is_empty(), "Native libraries should be present in raw APK");
            assert_eq!(libs[0].architecture, "arm64");
            assert!(libs[0].jni_functions.iter().any(|j| j.name.contains("stringFromJNI")));

            // Specific ABI
            let arm64 = pkg.analyze_native_library("arm64-v8a").expect("find arm64-v8a lib");
            assert_eq!(arm64.architecture, "arm64");

            // Specific file name
            let libnat = pkg.analyze_native_library("libnative.so").expect("find libnative.so");
            assert_eq!(libnat.architecture, "arm64");

            // Missing
            let missing = pkg.analyze_native_library("nonexistent_abi");
            assert!(missing.is_err());
        }
    }

    #[test]
    fn test_apk_package_no_so() {
        let no_so_apk = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("sample_no_so.apk");
        if no_so_apk.exists() {
            let pkg = ApkPackage::open(&no_so_apk).expect("open no-so apk");
            let libs = pkg.analyze_native_libraries().expect("analyze no-so libs");
            assert!(libs.is_empty(), "Expected empty native libraries list");
        }
    }

    /// Minimal synthetic AArch64 ELF64 exercising Phase-4 dynamic JNI recovery:
    /// a validated `JNINativeMethod` table in a non-exec LOAD segment whose
    /// fn_ptr lands in the exec segment, and a direct `BL` from `JNI_OnLoad`
    /// to the `RegisterNatives` PLT stub (via a DT_JMPREL relocation).
    fn synthetic_dynamic_jni_elf() -> Vec<u8> {
        const EXEC_OFF: usize = 0x1000;
        const EXEC_VA: u64 = 0x1_0000;
        const DATA_OFF: usize = 0x2000;
        const DATA_VA: u64 = 0x2_0000;
        const PLT_VA: u64 = 0x1_0200;
        const STUB_VA: u64 = PLT_VA + 16; // first PLT reloc (dynsym idx 1)
        let mut b = vec![0u8; 0x4000];
        // ELF header (64 bytes) + 3 program headers at 64.
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // ELFCLASS64
        b[5] = 1; // ELFDATA2LSB
        b[6] = 1; // EV_CURRENT
        let put16 = |b: &mut [u8], off: usize, v: u16| b[off..off + 2].copy_from_slice(&v.to_le_bytes());
        let put32 = |b: &mut [u8], off: usize, v: u32| b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        let put64 = |b: &mut [u8], off: usize, v: u64| b[off..off + 8].copy_from_slice(&v.to_le_bytes());
        put16(&mut b, 16, 3); // ET_DYN
        put16(&mut b, 18, 183); // EM_AARCH64
        put32(&mut b, 20, 1);
        put64(&mut b, 32, 64); // e_phoff
        put64(&mut b, 40, 0x3000); // e_shoff
        put16(&mut b, 52, 64); // e_ehsize
        put16(&mut b, 54, 56); // e_phentsize
        put16(&mut b, 56, 3); // e_phnum
        put16(&mut b, 58, 64); // e_shentsize
        put16(&mut b, 60, 8); // e_shnum
        put16(&mut b, 62, 7); // e_shstrndx
        // Program headers: exec LOAD, data LOAD, DYNAMIC.
        let phdr = |b: &mut [u8], idx: usize, ty: u32, flags: u32, off: u64, va: u64, sz: u64| {
            let o = 64 + idx * 56;
            b[o..o + 4].copy_from_slice(&ty.to_le_bytes());
            b[o + 4..o + 8].copy_from_slice(&flags.to_le_bytes());
            b[o + 8..o + 16].copy_from_slice(&off.to_le_bytes());
            b[o + 16..o + 24].copy_from_slice(&va.to_le_bytes());
            b[o + 24..o + 32].copy_from_slice(&va.to_le_bytes());
            b[o + 32..o + 40].copy_from_slice(&sz.to_le_bytes());
            b[o + 40..o + 48].copy_from_slice(&sz.to_le_bytes());
            b[o + 48..o + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        };
        phdr(&mut b, 0, 1, 5, EXEC_OFF as u64, EXEC_VA, 0x100);
        phdr(&mut b, 1, 1, 4, DATA_OFF as u64, DATA_VA, 0x700);
        phdr(&mut b, 2, 2, 4, (DATA_OFF + 0x100) as u64, DATA_VA + 0x100, 10 * 16);
        // Exec segment: BL JNI_OnLoad(EXEC_VA) -> RegisterNatives PLT stub; RET at fn.
        let imm = ((STUB_VA - EXEC_VA) / 4) as u32;
        let bl = 0x9400_0000u32 | (imm & 0x03ff_ffff);
        b[EXEC_OFF..EXEC_OFF + 4].copy_from_slice(&bl.to_le_bytes());
        b[EXEC_OFF + 0x40..EXEC_OFF + 0x44].copy_from_slice(&0xd65f03c0u32.to_le_bytes()); // RET
        // Data segment: strings, JNINativeMethod table, DT_* entries, rela.plt.
        let name_va = DATA_VA + 0x50;
        let sig_va = DATA_VA + 0x70;
        b[DATA_OFF + 0x50..DATA_OFF + 0x50 + 11].copy_from_slice(b"nativeTest\0");
        let sig = b"(Ljava/lang/String;)Z\0";
        b[DATA_OFF + 0x70..DATA_OFF + 0x70 + sig.len()].copy_from_slice(sig);
        let fn_va = EXEC_VA + 0x40;
        put64(&mut b, DATA_OFF, name_va);
        put64(&mut b, DATA_OFF + 8, sig_va);
        put64(&mut b, DATA_OFF + 16, fn_va);
        let dynstr = b"\0RegisterNatives\0";
        let dyn_entries: [(i64, u64); 10] = [
            (23, DATA_VA + 0x180), // DT_JMPREL
            (2, 24),               // DT_PLTRELSZ
            (20, 7),               // DT_PLTREL = DT_RELA
            (9, 24),               // DT_RELAENT
            (19, 24),              // DT_RELENT (ignored)
            (6, DATA_VA + 0x200),  // DT_SYMTAB
            (5, DATA_VA + 0x300),  // DT_STRTAB
            (10, dynstr.len() as u64), // DT_STRSZ
            (4, DATA_VA + 0x350),  // DT_HASH: nbucket=0, nchain=2
            (0, 0),                // DT_NULL
        ];
        for (i, (tag, val)) in dyn_entries.iter().enumerate() {
            let o = DATA_OFF + 0x100 + i * 16;
            b[o..o + 8].copy_from_slice(&tag.to_le_bytes());
            b[o + 8..o + 16].copy_from_slice(&val.to_le_bytes());
        }
        // .rel.plt: one Rela, r_sym=1 (RegisterNatives), type 1027 (R_AARCH64_JUMP_SLOT).
        put64(&mut b, DATA_OFF + 0x180, 0);
        put64(&mut b, DATA_OFF + 0x188, (1u64 << 32) | 1027);
        put64(&mut b, DATA_OFF + 0x190, 0);
        // DT_HASH at DATA+0x350: nbucket=1, nchain=2 (goblin reads nchain).
        put32(&mut b, DATA_OFF + 0x350, 1);
        put32(&mut b, DATA_OFF + 0x354, 2);
        // String tables.
        let dynstr = b"\0RegisterNatives\0";
        b[DATA_OFF + 0x300..DATA_OFF + 0x300 + dynstr.len()].copy_from_slice(dynstr);
        let strtab = b"\0JNI_OnLoad\0nativeTestImpl\0";
        b[DATA_OFF + 0x500..DATA_OFF + 0x500 + strtab.len()].copy_from_slice(strtab);
        let shstr = b"\0.plt\0.dynsym\0.dynstrtab\0.rel.plt\0.symtab\0.strtab\0.shstrtab\0";
        b[DATA_OFF + 0x600..DATA_OFF + 0x600 + shstr.len()].copy_from_slice(shstr);
        let sh_name = |name: &str| -> u32 {
            shstr.windows(name.len()).position(|w| w == name.as_bytes()).unwrap() as u32
        };
        // .dynsym (sec 2): [null, RegisterNatives(UNDEF)] at DATA+0x200.
        let dynsym = DATA_OFF + 0x200;
        put32(&mut b, dynsym + 24, 1); // st_name -> "RegisterNatives"
        b[dynsym + 24 + 4] = 0x10; // STB_GLOBAL<<4 | STT_NOTYPE
        // .symtab (sec 5): [null, JNI_OnLoad, nativeTestImpl] at DATA+0x400.
        let symtab = DATA_OFF + 0x400;
        put32(&mut b, symtab + 24, 1); // st_name -> "JNI_OnLoad"
        b[symtab + 24 + 4] = 0x12; // GLOBAL FUNC
        put16(&mut b, symtab + 24 + 6, 1); // shndx
        put64(&mut b, symtab + 24 + 8, EXEC_VA);
        put64(&mut b, symtab + 24 + 16, 16);
        put32(&mut b, symtab + 48, 12); // st_name -> "nativeTestImpl"
        b[symtab + 48 + 4] = 0x12;
        put16(&mut b, symtab + 48 + 6, 1);
        put64(&mut b, symtab + 48 + 8, fn_va);
        put64(&mut b, symtab + 48 + 16, 8);
        // Section headers at 0x3000 (8 * 64).
        let shdr = |b: &mut [u8], idx: usize, name: u32, ty: u32, flags: u64, addr: u64,
                    off: u64, size: u64, link: u32, entsize: u64| {
            let o = 0x3000 + idx * 64;
            b[o..o + 4].copy_from_slice(&name.to_le_bytes());
            b[o + 4..o + 8].copy_from_slice(&ty.to_le_bytes());
            b[o + 8..o + 16].copy_from_slice(&flags.to_le_bytes());
            b[o + 16..o + 24].copy_from_slice(&addr.to_le_bytes());
            b[o + 24..o + 32].copy_from_slice(&off.to_le_bytes());
            b[o + 32..o + 40].copy_from_slice(&size.to_le_bytes());
            b[o + 40..o + 44].copy_from_slice(&link.to_le_bytes());
            b[o + 56..o + 64].copy_from_slice(&entsize.to_le_bytes());
        };
        shdr(&mut b, 1, sh_name(".plt"), 1, 0x6, PLT_VA, 0x1200, 0x20, 0, 16);
        shdr(&mut b, 2, sh_name(".dynsym"), 11, 0x2, DATA_VA + 0x200, (DATA_OFF + 0x200) as u64, 48, 3, 24);
        shdr(&mut b, 3, sh_name(".dynstrtab"), 3, 0x2, DATA_VA + 0x300, (DATA_OFF + 0x300) as u64, dynstr.len() as u64, 0, 0);
        shdr(&mut b, 4, sh_name(".rel.plt"), 4, 0x2, DATA_VA + 0x180, (DATA_OFF + 0x180) as u64, 24, 2, 24);
        shdr(&mut b, 5, sh_name(".symtab"), 2, 0, 0, (DATA_OFF + 0x400) as u64, 72, 6, 24);
        shdr(&mut b, 6, sh_name(".strtab"), 3, 0, 0, (DATA_OFF + 0x500) as u64, strtab.len() as u64, 0, 0);
        shdr(&mut b, 7, sh_name(".shstrtab"), 3, 0, 0, (DATA_OFF + 0x600) as u64, shstr.len() as u64, 0, 0);
        b
    }

    #[test]
    fn test_synthetic_jni_native_methods_and_registernatives_callsite() {
        let bytes = synthetic_dynamic_jni_elf();
        let analysis = parse_native_so_bytes(&bytes, "libsynthetic.so").unwrap();
        assert_eq!(analysis.jni_native_methods.len(), 1, "expected one JNINativeMethod entry: {:?}", analysis.jni_native_methods);
        let reg = &analysis.jni_native_methods[0];
        assert_eq!(reg.method_name, "nativeTest");
        assert_eq!(reg.jni_signature, "(Ljava/lang/String;)Z");
        assert_eq!(reg.function_address, 0x1_0040);
        assert_eq!(reg.function_symbol.as_deref(), Some("nativeTestImpl"));
        assert_eq!(reg.confidence, "high");
        assert_eq!(analysis.register_natives_call_sites.len(), 1, "expected one RegisterNatives PLT call site: {:?}", analysis.register_natives_call_sites);
        let site = &analysis.register_natives_call_sites[0];
        assert_eq!(site.call_address, 0x1_0000);
        assert_eq!(site.plt_address, Some(0x1_0210));
        assert!(site.in_jni_onload);
        assert_eq!(site.caller_symbol.as_deref(), Some("JNI_OnLoad"));
        assert!(analysis.register_natives_detected);
    }

    #[test]
    fn test_analyze_jni_xrefs() {
        let so_path = fixture_aarch64_lib();
        if so_path.exists() {
            let xrefs = analyze_jni_xrefs(&so_path, "Java_com_example_app_MainActivity_validateLicense");
            assert!(xrefs.is_ok(), "Xrefs query for validateLicense should succeed");
        }
    }
}
