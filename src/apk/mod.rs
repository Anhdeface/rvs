//! APK and Android binary artifact analysis subsystem.
//!
//! Provides dual-mode ingestion for raw `.apk` archives and pre-extracted directory trees,
//! along with AXML binary / plain text AndroidManifest decoding, DEX discovery, and native `.so` library mapping.

pub mod analyze;
pub mod container;
pub mod manifest;
pub mod dex;
pub mod dalvik;
pub mod native_so;
pub mod resources;
pub mod signature;
pub mod sanitize;
pub mod java;

pub use java::{run_apktool_decode, run_apktool_decode_options, ApktoolRunner, JavaEnvironment};
pub use sanitize::{
    decode_mutf8_lossy, decode_utf16le_lossy, sanitize_archive_entry_path, sanitize_identifier,
};

pub use container::{
    detect_elf_abi, parse_smali_directory, parse_smali_file, AgentAugmentationSummary,
    AgentSummary, ApkEntry, ApkPackage, ApkSource, ApkUnpackSummary,
};
pub use manifest::{
    decode_raw_manifest, is_binary_axml, is_dangerous_permission, IntentFilterInfo,
    ManifestComponent, ManifestInfo,
};
pub use dex::{
    decompile_dalvik_method, disassemble_dalvik_at, disassemble_dalvik_bounded,
    disassemble_dalvik_method, format_access_flags_class, format_access_flags_method,
    format_class_smali, format_method_smali, parse_dex_bytes, populate_multidex_xrefs,
    DalvikInstruction, DexAnalysisResult, DexAnnotationSummary, DexBasicBlock,
    DexClassSummary, DexFieldSummary, DexMethodCfg, DexMethodSummary, DexSummary,
    DexXrefSummary,
};
pub use dalvik::{
    build_dalvik_cfg, decompile_dalvik_method_pure_rust, disassemble_dalvik_instructions,
    DexResolver,
};
pub use native_so::{
    analyze_jni_xrefs, analyze_jni_xrefs_batch,     correlate_jni_methods, cross_reference_classes,
    cross_reference_jni_methods, parse_native_so_bytes, unmangle_jni_symbol,
    JniFunction, JniMethodCrossReference, JniNativeMethodRegistration, NativeLibraryAnalysis,
    RegisterNativesCallSite,
};
pub use resources::{
    analyze_apk_resources, analyze_apk_resources_opts, dump_resources_and_assets, extract_arsc_strings,
    extract_resource_or_asset, generate_strings_xml, list_resources_and_assets,
    parse_arsc_table, ApkResourcesData, ArscPackageInfo, ArscTypeSpecInfo,
    ExtractedResource, ResourceEntryInfo,
};
pub use signature::{
    check_apk_signing_block, verify_apk_signature, ApkSignatureInfo, ApkSignerInfo,
    APK_SIG_BLOCK_MAGIC,
};
pub use analyze::{
    analyze_apk_package, analyze_apk_path, ApkAnalyzeReport, ApkSecurityFinding, DexFileSummary,
};
