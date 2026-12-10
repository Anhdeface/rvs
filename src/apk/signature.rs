//! APK Signature and X.509 Certificate Verification subsystem.
//!
//! Provides inspection and verification of Android APK signatures:
//! - v1 JAR signing (PKCS#7 signatures in `META-INF/*.RSA`, `*.DSA`, `*.EC`)
//! - v2, v3, v3.1, v3.2 signatures in the APK Signing Block (preceding ZIP Central Directory with magic `"APK Sig Block 42"`)
//! - X.509 signer certificate detail extraction (subject, issuer, serial, validity window, fingerprints, algorithm)
//! - Cryptographic validity and certificate expiration verification.

use std::path::Path;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

use crate::error::AppError;

/// Details of an X.509 certificate used to sign the APK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApkSignerInfo {
    pub subject: String,
    pub issuer: String,
    pub serial_number: String,
    pub valid_from: String,
    pub valid_to: String,
    pub signature_algorithm: String,
    pub sha256_fingerprint: String,
    pub sha1_fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub md5_fingerprint: Option<String>,
}

/// Aggregate response data for `rvs apk signature`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApkSignatureInfo {
    pub is_signed: bool,
    pub schemes: Vec<String>,
    pub signing_block_present: bool,
    pub signers: Vec<ApkSignerInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verification_errors: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Additive Phase-1 field describing how deep verification went:
    /// "not_requested" | "none" (unsigned) | "presence_only" (current
    /// behaviour: scheme/cert presence checked, no cryptographic proof).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub verification_level: String,
    /// Phase-4: schemes ("v2"/"v3"/"v3.1"/"v3.2") whose stored content
    /// digests match a recomputation over the APK (chunked digest scheme).
    /// This proves the bytes match what the signer digested; it does not by
    /// itself verify the RSA/ECDSA signature over signed-data.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub digest_verified_schemes: Vec<String>,
}

/// Magic string identifying an APK Signing Block preceding the ZIP Central Directory.
pub const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";

/// Checks whether an APK byte buffer contains an APK Signing Block preceding the ZIP Central Directory.
pub fn check_apk_signing_block(bytes: &[u8]) -> bool {
    if bytes.len() < 22 {
        return false;
    }
    let max_search = bytes.len().min(65536 + 22);
    let search_start = bytes.len() - max_search;
    let mut eocd_offset = None;

    for i in (search_start..=bytes.len() - 22).rev() {
        if bytes[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd_offset = Some(i);
            break;
        }
    }

    let Some(eocd) = eocd_offset else {
        return false;
    };

    let cd_offset = u32::from_le_bytes([
        bytes[eocd + 16],
        bytes[eocd + 17],
        bytes[eocd + 18],
        bytes[eocd + 19],
    ]) as usize;

    if cd_offset < 24 || cd_offset > bytes.len() {
        return false;
    }

    &bytes[cd_offset - 16..cd_offset] == APK_SIG_BLOCK_MAGIC
}

const V2_BLOCK_ID: u32 = 0x7109871a;
const V3_BLOCK_ID: u32 = 0xf05368c0;
const V31_BLOCK_ID: u32 = 0x1b93ad61;
const V32_BLOCK_ID: u32 = 0x70e1c89f;

fn u32le(b: &[u8], off: usize) -> Option<u32> { b.get(off..off+4).map(|s| u32::from_le_bytes(s.try_into().unwrap())) }
fn u64le(b: &[u8], off: usize) -> Option<u64> { b.get(off..off+8).map(|s| u64::from_le_bytes(s.try_into().unwrap())) }

fn lp<'a>(data: &'a [u8], off: &mut usize) -> Option<&'a [u8]> {
    let len = u32le(data, *off)? as usize; *off += 4;
    let s = data.get(*off..*off+len)?; *off += len; Some(s)
}

fn parse_signer_digests(signer: &[u8], is_v3: bool) -> Vec<(u32, Vec<u8>)> {
    let mut off = 0;
    let Some(signed) = lp(signer, &mut off) else { return Vec::new() };
    let mut soff = 0;
    let Some(digests_blob) = lp(signed, &mut soff) else { return Vec::new() };
    let _ = is_v3;
    let mut out = Vec::new();
    let mut doff = 0;
    while doff + 4 <= digests_blob.len() {
        let Some(entry) = lp(digests_blob, &mut doff) else { break };
        let mut eoff = 0;
        if let Some(algo) = u32le(entry, eoff) {
            eoff += 4;
            if let Some(d) = lp(entry, &mut eoff) { out.push((algo, d.to_vec())); }
        }
    }
    out
}

fn scheme_digests(value: &[u8], is_v3: bool) -> Vec<(u32, Vec<u8>)> {
    let mut off = 0;
    let Some(signers_blob) = lp(value, &mut off) else { return Vec::new() };
    let mut result = Vec::new();
    let mut soff = 0;
    while soff + 4 <= signers_blob.len() {
        let Some(signer) = lp(signers_blob, &mut soff) else { break };
        result.extend(parse_signer_digests(signer, is_v3));
    }
    result
}

fn hash_for_digest_len(len: usize) -> &'static str {
    match len { 20 => "sha1", 32 => "sha256", 64 => "sha512", _ => "" }
}

fn hash_digest(kind: &str, mut parts: Vec<&[u8]>) -> Vec<u8> {
    // Generic via match, hashing concatenated parts.
    match kind {
        "sha1" => { let mut h = Sha1::new(); for p in parts.drain(..) { h.update(p); } h.finalize().to_vec() }
        "sha512" => { let mut h = Sha512::new(); for p in parts.drain(..) { h.update(p); } h.finalize().to_vec() }
        _ => { let mut h = Sha256::new(); for p in parts.drain(..) { h.update(p); } h.finalize().to_vec() }
    }
}

fn push_section_chunk_digests(kind: &str, section: &[u8], out: &mut Vec<Vec<u8>>) {
    const CHUNK: usize = 1024 * 1024;
    for chunk in section.chunks(CHUNK) {
        let mut pre = Vec::with_capacity(5);
        pre.push(0xa5u8);
        pre.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        out.push(hash_digest(kind, vec![&pre, chunk]));
    }
}

fn compute_top_digest(kind: &str, bytes: &[u8], block_start: usize, cd_offset: usize, eocd_offset: usize) -> Result<Vec<u8>, String> {
    // AOSP APK Sig Scheme v2 chunked digest (source.android.com/.../v2):
    // sections 1/3/4 are each split into 1 MiB chunks (chunking resets per
    // section); every chunk digest is H(0xa5 || u32le(len) || chunk), and the
    // top-level digest is H(0x5a || u32le(chunk_count) || concat(chunk_digests))
    // over ALL chunks in APK order. There is NO per-section top digest and NO
    // total-length field. EOCD's CD-offset field is treated as pointing at
    // the signing block start. Verified against an apksigner-signed APK.
    let cd_size_start = eocd_offset.checked_add(12).ok_or("eocd overflow")?;
    let cd_size = u32le(bytes, cd_size_start).ok_or("bad eocd cd_size")? as usize;
    let cd_end = cd_offset.checked_add(cd_size).ok_or("cd overflow")?;
    if cd_end > bytes.len() { return Err("cd beyond eof".into()); }
    let mut eocd = bytes[eocd_offset..].to_vec();
    if eocd.len() < 22 { return Err("short eocd".into()); }
    eocd[16..20].copy_from_slice(&(block_start as u32).to_le_bytes());
    let mut chunk_digests: Vec<Vec<u8>> = Vec::new();
    push_section_chunk_digests(kind, &bytes[..block_start], &mut chunk_digests);
    push_section_chunk_digests(kind, &bytes[cd_offset..cd_end], &mut chunk_digests);
    push_section_chunk_digests(kind, &eocd, &mut chunk_digests);
    let refs: Vec<&[u8]> = chunk_digests.iter().map(|v| v.as_slice()).collect();
    let mut head = Vec::with_capacity(5);
    head.push(0x5au8);
    head.extend_from_slice(&(chunk_digests.len() as u32).to_le_bytes());
    let mut all: Vec<&[u8]> = vec![&head];
    all.extend(refs);
    Ok(hash_digest(kind, all))
}

/// Returns schemes whose stored digests match recomputation, and errors for mismatches.
fn verify_signing_block_digests(bytes: &[u8]) -> (Vec<String>, Vec<String>) {
    let mut verified: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    if bytes.len() < 22 { return (verified, errors); }
    let search_start = bytes.len().saturating_sub(65536 + 22);
    let mut eocd_offset = None;
    for i in (search_start..=bytes.len()-22).rev() {
        if bytes[i..i+4] == [0x50,0x4b,0x05,0x06] { eocd_offset = Some(i); break; }
    }
    let Some(eocd_offset) = eocd_offset else { return (verified, errors) };
    let Some(cd_offset) = u32le(bytes, eocd_offset+16).map(|v| v as usize) else { return (verified, errors) };
    if cd_offset < 24 || cd_offset > bytes.len() { return (verified, errors); }
    if &bytes[cd_offset-16..cd_offset] != APK_SIG_BLOCK_MAGIC { return (verified, errors); }
    let Some(size_of_block) = u64le(bytes, cd_offset-24) else { return (verified, errors) };
    let Some(total) = usize::try_from(size_of_block).ok().and_then(|v| v.checked_add(8)) else { return (verified, errors) };
    if total < 24 || total > cd_offset { return (verified, errors); }
    let block_start = cd_offset - total;
    let mut pairs_off = block_start + 8;
    let pairs_end = cd_offset - 24;
    while pairs_off + 12 <= pairs_end {
        let Some(pair_size) = u64le(bytes, pairs_off) else { break };
        let pair_size = pair_size.max(4) as usize;
        let val_start = pairs_off + 12;
        let val_end = pairs_off + 8 + pair_size;
        if val_end > pairs_end + 8 { break; }
        let val_end = val_end.min(pairs_end);
        let id = u32le(bytes, pairs_off+8).unwrap_or(0);
        let (scheme, is_v3) = match id {
            V2_BLOCK_ID => (Some("v2"), false),
            V3_BLOCK_ID => (Some("v3"), true),
            V31_BLOCK_ID => (Some("v3.1"), true),
            V32_BLOCK_ID => (Some("v3.2"), true),
            _ => (None, false),
        };
        if let Some(scheme) = scheme {
            let value = &bytes[val_start..val_end];
            let digests = scheme_digests(value, is_v3);
            if digests.is_empty() {
                errors.push(format!("{scheme}: no digests parsed from signing block"));
            } else {
                let mut any_match = false;
                let mut attempted = false;
                for (_algo, stored) in &digests {
                    let kind = hash_for_digest_len(stored.len());
                    if kind.is_empty() { continue; }
                    attempted = true;
                    match compute_top_digest(kind, bytes, block_start, cd_offset, eocd_offset) {
                        Ok(computed) => {
                            if computed == *stored { any_match = true; }
                            else { errors.push(format!("{scheme}: stored {kind} digest does not match recomputed content digest")); }
                        }
                        Err(e) => errors.push(format!("{scheme}: digest recomputation failed: {e}")),
                    }
                }
                if any_match && !verified.iter().any(|s| s == scheme) { verified.push(scheme.to_string()); }
                else if !attempted { errors.push(format!("{scheme}: no supported digest algorithm found")); }
            }
        }
        pairs_off += 8 + pair_size;
    }
    (verified, errors)
}

fn hex_bytes(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b { s.push_str(&format!("{x:02x}")); }
    s
}

fn oid_algo_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.4" => "md5WithRSAEncryption".into(),
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption".into(),
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption".into(),
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption".into(),
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption".into(),
        "1.2.840.113549.1.1.10" => "RSASSA-PSS".into(),
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1".into(),
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256".into(),
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384".into(),
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512".into(),
        "1.3.101.112" => "Ed25519".into(),
        "1.3.101.113" => "Ed448".into(),
        other => other.to_string(),
    }
}

fn signer_info_from_der(der_bytes: &[u8]) -> Option<ApkSignerInfo> {
    use der::Decode as _;
    let cert = x509_cert::Certificate::from_der(der_bytes).ok()?;
    let tbs = cert.tbs_certificate();
    let algo_oid = cert.signature_algorithm().oid.to_string();
    Some(ApkSignerInfo {
        subject: tbs.subject().to_string(),
        issuer: tbs.issuer().to_string(),
        serial_number: hex_bytes(tbs.serial_number().as_bytes()),
        valid_from: tbs.validity().not_before.to_string(),
        valid_to: tbs.validity().not_after.to_string(),
        signature_algorithm: oid_algo_name(&algo_oid),
        sha256_fingerprint: hex_bytes(&Sha256::digest(der_bytes)),
        sha1_fingerprint: hex_bytes(&Sha1::digest(der_bytes)),
        md5_fingerprint: None,
    })
}

fn certs_from_signer(signer: &[u8]) -> Vec<ApkSignerInfo> {
    let mut off = 0;
    let Some(signed) = lp(signer, &mut off) else { return Vec::new() };
    let mut soff = 0;
    let Some(_digests) = lp(signed, &mut soff) else { return Vec::new() };
    let Some(certs_blob) = lp(signed, &mut soff) else { return Vec::new() };
    let mut out = Vec::new();
    let mut coff = 0;
    while coff + 4 <= certs_blob.len() {
        let Some(der_bytes) = lp(certs_blob, &mut coff) else { break };
        if let Some(info) = signer_info_from_der(der_bytes) {
            if !out.contains(&info) { out.push(info); }
        }
    }
    out
}

fn fallback_parse_signing_block(bytes: &[u8], schemes: &mut Vec<String>, signers: &mut Vec<ApkSignerInfo>) {
    if bytes.len() < 22 { return; }
    let search_start = bytes.len().saturating_sub(65536 + 22);
    let mut eocd_offset = None;
    for i in (search_start..=bytes.len() - 22).rev() {
        if bytes[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] { eocd_offset = Some(i); break; }
    }
    let Some(eocd_offset) = eocd_offset else { return };
    let Some(cd_offset) = u32le(bytes, eocd_offset + 16).map(|v| v as usize) else { return };
    if cd_offset < 24 || cd_offset > bytes.len() { return; }
    if &bytes[cd_offset - 16..cd_offset] != APK_SIG_BLOCK_MAGIC { return; }
    let Some(size_of_block) = u64le(bytes, cd_offset - 24) else { return };
    let Some(total) = usize::try_from(size_of_block).ok().and_then(|v| v.checked_add(8)) else { return };
    if total < 24 || total > cd_offset { return; }
    let block_start = cd_offset - total;
    let mut pairs_off = block_start + 8;
    let pairs_end = cd_offset - 24;
    while pairs_off + 12 <= pairs_end {
        let Some(pair_size) = u64le(bytes, pairs_off) else { break };
        let pair_size = pair_size.max(4) as usize;
        let val_start = pairs_off + 12;
        let val_end = (pairs_off + 8 + pair_size).min(pairs_end);
        let id = u32le(bytes, pairs_off + 8).unwrap_or(0);
        let scheme = match id {
            V2_BLOCK_ID => Some("v2"),
            V3_BLOCK_ID => Some("v3"),
            V31_BLOCK_ID => Some("v3.1"),
            V32_BLOCK_ID => Some("v3.2"),
            _ => None,
        };
        if let Some(scheme) = scheme {
            if !schemes.iter().any(|s| s == scheme) { schemes.push(scheme.to_string()); }
            let value = &bytes[val_start..val_end];
            let mut off = 0;
            if let Some(signers_blob) = lp(value, &mut off) {
                let mut soff = 0;
                while soff + 4 <= signers_blob.len() {
                    let Some(signer) = lp(signers_blob, &mut soff) else { break };
                    for info in certs_from_signer(signer) {
                        if !signers.contains(&info) { signers.push(info); }
                    }
                }
            }
        }
        pairs_off += 8 + pair_size;
    }
}

/// Verify and extract APK signatures and X.509 certificates from an APK archive or directory.
pub fn verify_apk_signature(path: &Path, verify: bool) -> Result<ApkSignatureInfo, AppError> {
    if !path.exists() {
        return Err(AppError::FileNotFound(path.display().to_string()));
    }
    if path.is_file() {
        let meta = std::fs::metadata(path)?;
        if meta.len() == 0 {
            return Err(AppError::ZeroByteFile(path.display().to_string()));
        }
    }

    let file_bytes = if path.is_file() {
        std::fs::read(path)?
    } else {
        Vec::new()
    };

    let is_zip = file_bytes.len() >= 4 && (&file_bytes[..4] == b"PK\x03\x04" || &file_bytes[..4] == b"PK\x05\x06");

    let signing_block_present = if is_zip {
        check_apk_signing_block(&file_bytes)
    } else {
        false
    };

    let mut schemes = Vec::new();
    let mut signers = Vec::new();
    let mut verification_errors = Vec::new();
    let mut warnings = Vec::new();

    if path.is_file() && is_zip {
        // Try parsing via apk_info::Apk
        if let Ok(apk) = apk_info::Apk::new(path) {
            if let Ok(signatures) = apk.get_signatures() {
                for sig in signatures {
                    let scheme_name = sig.name();
                    if !schemes.contains(&scheme_name) {
                        schemes.push(scheme_name.clone());
                    }

                    match sig {
                        apk_info::Signature::V1(certs)
                        | apk_info::Signature::V2(certs)
                        | apk_info::Signature::V3(certs)
                        | apk_info::Signature::V31(certs)
                        | apk_info::Signature::V32(certs) => {
                            for cert in certs {
                                let signer = ApkSignerInfo {
                                    subject: cert.subject,
                                    issuer: cert.issuer,
                                    serial_number: cert.serial_number,
                                    valid_from: cert.valid_from,
                                    valid_to: cert.valid_until,
                                    signature_algorithm: cert.signature_type,
                                    sha256_fingerprint: cert.sha256_fingerprint,
                                    sha1_fingerprint: cert.sha1_fingerprint,
                                    md5_fingerprint: Some(cert.md5_fingerprint),
                                };
                                if !signers.contains(&signer) {
                                    signers.push(signer);
                                }
                            }
                        }
                        apk_info::Signature::StampBlockV1(cert)
                        | apk_info::Signature::StampBlockV2(cert) => {
                            let signer = ApkSignerInfo {
                                subject: cert.subject,
                                issuer: cert.issuer,
                                serial_number: cert.serial_number,
                                valid_from: cert.valid_from,
                                valid_to: cert.valid_until,
                                signature_algorithm: cert.signature_type,
                                sha256_fingerprint: cert.sha256_fingerprint,
                                sha1_fingerprint: cert.sha1_fingerprint,
                                md5_fingerprint: Some(cert.md5_fingerprint),
                            };
                            if !signers.contains(&signer) {
                                signers.push(signer);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    // Phase-4 fallback: when apk-info yields nothing (e.g. it cannot obtain
    // minSdk from a malformed/text manifest on a genuinely signed APK),
    // parse the APK Signing Block directly. Signers parsed here carry no
    // MD5 fingerprint (field stays None) to avoid a new dependency.
    if schemes.is_empty() && signers.is_empty() && is_zip {
        fallback_parse_signing_block(&file_bytes, &mut schemes, &mut signers);
    }

    let is_signed = !schemes.is_empty() || !signers.is_empty();

    let mut verification_level = "not_requested".to_string();
    let mut digest_verified_schemes: Vec<String> = Vec::new();
    let verified = if verify {
        if !is_signed {
            verification_errors.push("APK is not signed: no valid v1, v2, or v3 signature found".to_string());
            verification_level = "none".to_string();
            Some(false)
        } else {
            // Phase-4: recompute v2/v3 chunked content digests and compare
            // against signed-data. A mismatch means the protected bytes no
            // longer match what was signed (tampered/repacked APK), so it is
            // a verification failure, not a warning.
            let mut digest_failed = false;
            if is_zip && signing_block_present {
                let (ok_schemes, digest_errors) = verify_signing_block_digests(&file_bytes);
                digest_verified_schemes = ok_schemes;
                if !digest_errors.is_empty() {
                    digest_failed = true;
                    verification_errors.extend(digest_errors);
                }
            }
            if !digest_verified_schemes.is_empty() {
                verification_level = "digest_verified".to_string();
                warnings.push(
                    "APK Signing Block content digest verified against recomputation; RSA/ECDSA signature over signed-data not separately verified".to_string(),
                );
            } else if digest_failed {
                verification_level = "digest_mismatch".to_string();
            } else {
                verification_level = "presence_only".to_string();
                warnings.push(
                    "Signature presence verified; cryptographic verification not performed".to_string(),
                );
            }
            for signer in &signers {
                if signer.signature_algorithm.to_ascii_uppercase().contains("MD5") {
                    warnings.push(format!("Signer '{}' uses weak MD5 signature algorithm", signer.subject));
                }
                if signer.signature_algorithm.to_ascii_uppercase().contains("SHA1") {
                    warnings.push(format!("Signer '{}' uses legacy SHA-1 signature algorithm", signer.subject));
                }
            }
            Some(verification_errors.is_empty())
        }
    } else {
        None
    };

    Ok(ApkSignatureInfo {
        is_signed,
        schemes,
        signing_block_present,
        signers,
        verified,
        verification_errors,
        warnings,
        verification_level,
        digest_verified_schemes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures")
    }

    #[test]
    fn test_check_apk_signing_block_empty() {
        assert!(!check_apk_signing_block(&[]));
        assert!(!check_apk_signing_block(&[0u8; 10]));
    }

    #[test]
    fn test_verify_apk_signature_on_sample_raw() {
        let apk_path = fixtures_dir().join("sample_raw.apk");
        if apk_path.is_file() {
            let info = verify_apk_signature(&apk_path, true).unwrap();
            assert!(info.is_signed);
            assert!(info.signing_block_present);
            assert_eq!(info.verified, Some(true));
            assert!(!info.signers.is_empty());
        }
    }

    #[test]
    fn test_compute_top_digest_aosp_chunked_vector() {
        // Layout: sec1 "HELLO" (5) | signing block placeholder (10) |
        // CD "CDDATA" (6) | EOCD (22, CD-offset field = 999 garbage).
        // Digest treats EOCD CD-offset as block_start (5). Expected value
        // computed independently per AOSP v2 chunked-digest spec and
        // cross-checked against a real apksigner-signed APK.
        let mut eocd = vec![0u8; 22];
        eocd[0..4].copy_from_slice(b"PK\x05\x06");
        eocd[12..16].copy_from_slice(&6u32.to_le_bytes()); // cd_size
        eocd[16..20].copy_from_slice(&999u32.to_le_bytes()); // cd_offset (ignored, patched)
        let mut data = Vec::new();
        data.extend_from_slice(b"HELLO");
        data.extend_from_slice(&[b'X'; 10]);
        data.extend_from_slice(b"CDDATA");
        data.extend_from_slice(&eocd);
        let got = compute_top_digest("sha256", &data, 5, 15, 21).unwrap();
        let expect: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&"09ae0648568e9f6e051bfdeda8b892f34c5feb8e36039e1b8cf76393c3026010"[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        assert_eq!(got, expect);
    }

    #[test]
    fn test_verify_apk_signature_nonexistent() {
        let p = Path::new("nonexistent_path_to_apk.apk");
        assert!(verify_apk_signature(p, false).is_err());
    }
}
