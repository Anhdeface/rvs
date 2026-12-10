//! Phase-5: unified one-shot APK analysis report.
//!
//! `apk analyze` merges the individual inspections (manifest, signature,
//! DEX summaries, native libraries, JNI cross-references, framework
//! detection) into a single report plus a derived security-findings list.
//! Every sub-result is best-effort: an unparseable DEX entry or a dummy
//! `.so` degrades to a warning/count instead of failing the whole report,
//! mirroring the tolerant behaviour of `detect_languages()`.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::AppError;
use super::container::{ApkPackage, ApkSource, LanguageDetection};
use super::manifest::ManifestInfo;
use super::native_so::JniMethodCrossReference;
use super::signature::ApkSignatureInfo;

/// One derived security observation. `severity` is one of
/// "critical" | "high" | "medium" | "low" | "info".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApkSecurityFinding {
    pub id: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component: Option<String>,
}

/// Per-DEX-entry counts for the unified report (no class listing bloat).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DexFileSummary {
    pub file_name: String,
    pub classes_count: usize,
    pub methods_count: usize,
    pub strings_count: usize,
}

/// Unified APK analysis report produced by `rvs apk analyze`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApkAnalyzeReport {
    pub source_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_code: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<ManifestInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<ApkSignatureInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<LanguageDetection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dex_files: Vec<DexFileSummary>,
    pub native_library_count: usize,
    pub jni_function_count: usize,
    pub jni_native_method_count: usize,
    pub register_natives_call_site_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jni_cross_references: Vec<JniMethodCrossReference>,
    pub total_resources: usize,
    pub total_assets: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security_findings: Vec<ApkSecurityFinding>,
    /// Highest severity among findings: critical|high|medium|low|info|none.
    pub risk_level: String,
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" => 1,
        _ => 0,
    }
}

fn finding(id: &str, severity: &str, title: &str, detail: &str, component: Option<String>) -> ApkSecurityFinding {
    ApkSecurityFinding {
        id: id.to_string(),
        severity: severity.to_string(),
        title: title.to_string(),
        detail: detail.to_string(),
        component,
    }
}

fn security_findings(manifest: Option<&ManifestInfo>, signature: Option<&ApkSignatureInfo>) -> Vec<ApkSecurityFinding> {
    let mut out = Vec::new();
    if let Some(m) = manifest {
        if m.debuggable {
            out.push(finding("debuggable_true", "high", "Application is debuggable", "android:debuggable=\"true\" allows run-as / JDWP debugging of the release build", None));
        }
        if m.allow_backup == Some(true) {
            out.push(finding("allow_backup_true", "medium", "Backup allowed", "android:allowBackup=\"true\" exposes app data to adb backup extraction", None));
        }
        if m.uses_cleartext_traffic == Some(true) {
            out.push(finding("cleartext_traffic_allowed", "medium", "Cleartext HTTP traffic allowed", "android:usesCleartextTraffic=\"true\" permits unencrypted network traffic", None));
        }
        for perm in &m.dangerous_permissions {
            out.push(finding("dangerous_permission", "medium", "Dangerous permission requested", perm, None));
        }
        for c in &m.components {
            if c.exported && c.permission.is_none() {
                out.push(finding(
                    "exported_component_unprotected",
                    "high",
                    "Exported component without permission guard",
                    &format!("{} '{}' is exported with no android:permission guard", c.component_type, c.name),
                    Some(c.name.clone()),
                ));
            }
            if c.grant_uri_permissions == Some(true) && c.component_type == "provider" {
                out.push(finding(
                    "provider_grant_uri_permissions",
                    "low",
                    "Provider grants URI permissions",
                    &format!("Provider '{}' sets grantUriPermissions=\"true\"", c.name),
                    Some(c.name.clone()),
                ));
            }
        }
        if !m.deep_link_schemes.is_empty() {
            out.push(finding(
                "deep_link_schemes_present",
                "info",
                "Deep-link schemes exposed",
                &format!("Intent-filter data schemes: {}", m.deep_link_schemes.join(", ")),
                None,
            ));
        }
    }
    if let Some(s) = signature {
        if !s.is_signed {
            out.push(finding("unsigned_apk", "high", "APK is not signed", "No v1/v2/v3 signature found in the package", None));
        } else if s.verified == Some(false) {
            let detail = if s.verification_errors.is_empty() {
                "Signature verification failed".to_string()
            } else {
                s.verification_errors.join("; ")
            };
            out.push(finding("signature_invalid", "critical", "Signature verification failed", &detail, None));
        }
    }
    out
}

/// Build the unified report for an opened package. `verify_signature`
/// controls cryptographic digest verification when the source is an
/// archive file; directory/standalone sources carry no signature section.
pub fn analyze_apk_package(
    pkg: &ApkPackage,
    verify_signature: bool,
) -> Result<ApkAnalyzeReport, AppError> {
    let source_type = match &pkg.source {
        ApkSource::Archive(_) => "archive".to_string(),
        ApkSource::Directory(_) => "directory".to_string(),
        ApkSource::Standalone(_) => "standalone".to_string(),
    };

    let mut warnings = Vec::new();
    let manifest = match pkg.manifest_info() {
        Ok(m) => m,
        Err(e) => {
            warnings.push(format!("manifest parse failed: {e}"));
            None
        }
    };

    let signature = match &pkg.source {
        ApkSource::Archive(path) => match super::signature::verify_apk_signature(path, verify_signature) {
            Ok(s) => Some(s),
            Err(e) => {
                warnings.push(format!("signature verification failed: {e}"));
                None
            }
        },
        _ => None,
    };

    // DEX summaries via the memoized tolerant cache.
    let mut dex_files: Vec<DexFileSummary> = Vec::new();
    let mut all_classes = Vec::new();
    for entry in &pkg.dex_entries {
        match pkg.cached_dex_analysis(entry) {
            Some(res) => {
                dex_files.push(DexFileSummary {
                    file_name: res.file_name.clone(),
                    classes_count: res.total_classes.unwrap_or(res.classes_count),
                    methods_count: res.total_methods.unwrap_or(res.methods_count),
                    strings_count: res.strings_count,
                });
                all_classes.extend(res.classes.iter().cloned());
            }
            None => warnings.push(format!("DEX entry '{}' could not be parsed", entry.name)),
        }
    }

    // Native libraries via the memoized tolerant cache.
    let mut native_libs = Vec::new();
    for entries in pkg.native_libraries.values() {
        for entry in entries {
            match pkg.cached_native_analysis(entry) {
                Some(a) => native_libs.push((*a).clone()),
                None => warnings.push(format!("native library '{}' could not be parsed", entry.name)),
            }
        }
    }
    let jni_function_count: usize = native_libs.iter().map(|l| l.jni_functions.len()).sum();
    let jni_native_method_count: usize = native_libs.iter().map(|l| l.jni_native_methods.len()).sum();
    let register_natives_call_site_count: usize =
        native_libs.iter().map(|l| l.register_natives_call_sites.len()).sum();

    let jni_cross_references = super::native_so::cross_reference_classes(&all_classes, &native_libs);

    let findings = security_findings(manifest.as_ref(), signature.as_ref());
    let risk_level = findings
        .iter()
        .max_by_key(|f| severity_rank(&f.severity))
        .map(|f| f.severity.clone())
        .unwrap_or_else(|| "none".to_string());

    Ok(ApkAnalyzeReport {
        package_name: manifest.as_ref().map(|m| m.package_name.clone()).filter(|s| !s.is_empty()),
        version_name: manifest.as_ref().and_then(|m| m.version_name.clone()),
        version_code: manifest.as_ref().and_then(|m| m.version_code),
        source_type,
        manifest,
        signature,
        languages: pkg.detect_languages(),
        dex_files,
        native_library_count: native_libs.len(),
        jni_function_count,
        jni_native_method_count,
        register_natives_call_site_count,
        jni_cross_references,
        total_resources: pkg.resource_entries.len(),
        total_assets: pkg.asset_entries.len(),
        warnings,
        security_findings: findings,
        risk_level,
    })
}

/// Convenience wrapper: open a path and analyze it in one call.
pub fn analyze_apk_path(path: &Path, verify_signature: bool) -> Result<ApkAnalyzeReport, AppError> {
    let pkg = ApkPackage::open(path)?;
    analyze_apk_package(&pkg, verify_signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let file = std::fs::File::create(path).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let opt = zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for (name, data) in entries {
            zip.start_file(*name, opt).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap();
    }

    #[test]
    fn test_analyze_report_security_findings() {
        let dir = std::env::temp_dir().join(format!("rvs_analyze_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let apk = dir.join("risky.apk");
        let manifest = br#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.test.risky" android:versionCode="7" android:versionName="1.2">
            <uses-permission android:name="android.permission.READ_SMS" />
            <application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true">
                <activity android:name=".MainActivity" android:exported="true">
                    <intent-filter>
                        <action android:name="android.intent.action.MAIN" />
                        <data android:scheme="riskyapp" />
                    </intent-filter>
                </activity>
            </application>
        </manifest>"#;
        write_zip(&apk, &[
            ("AndroidManifest.xml", manifest.as_slice()),
            ("classes.dex", b"dex\n035\0dummy"),
            ("lib/arm64-v8a/libunity.so", b"\x7fELFdummy_unity"),
            ("assets/bin/Data/globalgamemanagers", b"unitydata"),
        ]);
        let report = analyze_apk_path(&apk, false).unwrap();
        assert_eq!(report.package_name.as_deref(), Some("com.test.risky"));
        assert_eq!(report.version_code, Some(7));
        let ids: Vec<&str> = report.security_findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"debuggable_true"), "findings: {ids:?}");
        assert!(ids.contains(&"cleartext_traffic_allowed"));
        assert!(ids.contains(&"allow_backup_true"));
        assert!(ids.contains(&"dangerous_permission"));
        assert!(ids.contains(&"deep_link_schemes_present"));
        assert!(ids.contains(&"unsigned_apk"));
        assert_eq!(report.risk_level, "high");
        assert!(report.languages.iter().any(|l| l.language == "Unity"), "languages: {:?}", report.languages.iter().map(|l| &l.language).collect::<Vec<_>>());
        assert!(!report.warnings.is_empty(), "unparseable dex/so should warn, not fail");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
