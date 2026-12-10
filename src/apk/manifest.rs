use serde::{Deserialize, Serialize};
use crate::error::AppError;
use crate::apk::sanitize::sanitize_identifier;

/// Phase-3: one `<data>` element of an intent-filter (additive; `data_schemes` is kept for compat).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentDataInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_pattern: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// Detailed information about an Android intent-filter.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntentFilterInfo {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_schemes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data: Vec<IntentDataInfo>,
}

/// Structured representation of an Android component (activity, service, receiver, provider).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestComponent {
    pub name: String,
    pub component_type: String, // "activity", "service", "receiver", "provider"
    pub exported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intent_filters: Vec<IntentFilterInfo>,
    // Phase-3 additive fields (omitted when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorities: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_uri_permissions: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_activity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exported_explicit: Option<bool>,
}

/// Phase-3: detailed permission request/declaration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sdk_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_level: Option<String>,
    #[serde(default)]
    pub sdk23_only: bool,
    #[serde(default)]
    pub declared: bool,
}

/// Phase-3: `<queries>` block.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestQueryInfo {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_schemes: Vec<String>,
}

/// Phase-3: `<meta-data>` entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetaDataInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

/// Helper to determine if an Android permission is categorized as dangerous / runtime-prompted.
pub fn is_dangerous_permission(permission: &str) -> bool {
    let perm = permission.trim();
    const DANGEROUS: &[&str] = &[
        "READ_CALENDAR",
        "WRITE_CALENDAR",
        "CAMERA",
        "READ_CONTACTS",
        "WRITE_CONTACTS",
        "GET_ACCOUNTS",
        "ACCESS_FINE_LOCATION",
        "ACCESS_COARSE_LOCATION",
        "ACCESS_BACKGROUND_LOCATION",
        "RECORD_AUDIO",
        "READ_PHONE_STATE",
        "READ_PHONE_NUMBERS",
        "CALL_PHONE",
        "ANSWER_PHONE_CALLS",
        "READ_CALL_LOG",
        "WRITE_CALL_LOG",
        "ADD_VOICEMAIL",
        "USE_SIP",
        "PROCESS_OUTGOING_CALLS",
        "BODY_SENSORS",
        "BODY_SENSORS_BACKGROUND",
        "SEND_SMS",
        "RECEIVE_SMS",
        "READ_SMS",
        "RECEIVE_WAP_PUSH",
        "RECEIVE_MMS",
        "READ_EXTERNAL_STORAGE",
        "WRITE_EXTERNAL_STORAGE",
        "ACCESS_MEDIA_LOCATION",
        "POST_NOTIFICATIONS",
        "NEARBY_WIFI_DEVICES",
        "BLUETOOTH_SCAN",
        "BLUETOOTH_CONNECT",
        "BLUETOOTH_ADVERTISE",
        "UWB_RANGING",
        "ACTIVITY_RECOGNITION",
    ];
    // Fast path: an exact match on the fully-qualified permission name is the
    // common case for standard Android permissions and avoids the suffix scan.
    if DANGEROUS.contains(&perm) {
        return true;
    }

    let short_name = perm.rsplit('.').next().unwrap_or(perm);
    DANGEROUS.contains(&short_name) || DANGEROUS.iter().any(|d| perm.ends_with(d))
}

/// Structured summary of an AndroidManifest.xml file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestInfo {
    pub package_name: String,
    pub version_code: Option<u32>,
    pub version_name: Option<String>,
    pub min_sdk_version: Option<u32>,
    pub target_sdk_version: Option<u32>,
    pub debuggable: bool,
    pub permissions: Vec<String>,
    pub activities: Vec<String>,
    pub services: Vec<String>,
    pub receivers: Vec<String>,
    pub providers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_xml: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<ManifestComponent>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dangerous_permissions: Vec<String>,
    // ── Phase-3 additive fields (omitted when absent; legacy fields unchanged) ──
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compile_sdk_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_backup: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uses_cleartext_traffic: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_security_config: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extract_native_libs: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_label: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions_detailed: Vec<PermissionInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queries: Option<ManifestQueryInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub meta_data: Vec<MetaDataInfo>,
    /// Derived Phase-3 convenience: unique schemes from all intent-filter data.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deep_link_schemes: Vec<String>,
}

fn parse_bool_str(s: &str) -> Option<bool> {
    let v = s.trim();
    if v.eq_ignore_ascii_case("true") || v == "1" {
        Some(true)
    } else if v.eq_ignore_ascii_case("false") || v == "0" {
        Some(false)
    } else {
        None
    }
}

fn collect_deep_link_schemes(components: &[ManifestComponent]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for c in components {
        for f in &c.intent_filters {
            for s in &f.data_schemes {
                if !out.contains(s) {
                    out.push(s.clone());
                }
            }
            for d in &f.data {
                if let Some(s) = &d.scheme {
                    if !out.contains(s) {
                        out.push(s.clone());
                    }
                }
            }
        }
    }
    out
}

fn push_permission_detailed(list: &mut Vec<PermissionInfo>, info: PermissionInfo) {
    if !list.iter().any(|p| p.name == info.name && p.sdk23_only == info.sdk23_only && p.declared == info.declared) {
        list.push(info);
    }
}

/// Decode AndroidManifest raw bytes (binary AXML or plain text XML) into readable XML text.
pub fn decode_raw_manifest(bytes: &[u8]) -> Result<String, AppError> {
    if bytes.is_empty() {
        return Err(AppError::ZeroByteFile("Manifest data is empty (0 bytes)".to_string()));
    }
    if is_binary_axml(bytes) {
        let normalized = normalize_axml(bytes);
        if let Ok(xml) = asc_axml::decode(&normalized) {
            return Ok(xml);
        }
        if let Ok(xml) = asc_axml::decode(bytes) {
            return Ok(xml);
        }
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        if text.trim_start().starts_with('<') {
            return Ok(text.to_string());
        }
    }
    // Fallback attempt with asc_axml
    let normalized = normalize_axml(bytes);
    if let Ok(xml) = asc_axml::decode(&normalized) {
        return Ok(xml);
    }
    if let Ok(xml) = asc_axml::decode(bytes) {
        return Ok(xml);
    }
    Err(AppError::InvalidBinary(
        "Failed to decode Android binary XML (AXML) manifest".to_string(),
    ))
}

/// Checks whether the raw byte buffer begins with Android binary XML (AXML) magic.
///
/// In Android AXML, the document begins with a `ResXMLTree_header`:
/// - Chunk type: `RES_XML_TYPE = 0x0003` (2 bytes, little-endian: `0x03, 0x00`)
/// - Header size: 8 bytes (2 bytes, little-endian: `0x08, 0x00`), or padded (e.g. 0x0C, 0x1C)
pub fn is_binary_axml(bytes: &[u8]) -> bool {
    if bytes.len() < 8 {
        return false;
    }
    let chunk_type = u16::from_le_bytes([bytes[0], bytes[1]]);
    if chunk_type != 0x0003 {
        return false;
    }
    let header_size = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    let total_size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    header_size >= 8 && header_size <= total_size && total_size >= 8
}

/// Helper to clamp an embedded string pool chunk's stringCount to available bounds
/// and sanitize out-of-bounds offsets to prevent panics in downstream decoders.
pub(crate) fn normalize_string_pool_chunk(chunk_slice: &[u8], c_header_size: usize) -> Vec<u8> {
    let mut pool_chunk = chunk_slice.to_vec();
    if pool_chunk.len() >= 28 {
        let declared_count = u32::from_le_bytes([
            pool_chunk[8],
            pool_chunk[9],
            pool_chunk[10],
            pool_chunk[11],
        ]) as usize;
        let strings_start = u32::from_le_bytes([
            pool_chunk[20],
            pool_chunk[21],
            pool_chunk[22],
            pool_chunk[23],
        ]) as usize;
        let offsets_start = c_header_size.max(28);
        let offsets_limit = if strings_start >= offsets_start && strings_start <= pool_chunk.len() {
            strings_start
        } else {
            pool_chunk.len()
        };
        let available = (offsets_limit.saturating_sub(offsets_start)) / 4;
        let count = declared_count.min(available);
        if count != declared_count {
            pool_chunk[8..12].copy_from_slice(&(count as u32).to_le_bytes());
        }

        // Clamp out-of-bounds offsets to 0
        for i in 0..count {
            let off_pos = offsets_start + i * 4;
            if off_pos + 4 <= pool_chunk.len() {
                let str_off = u32::from_le_bytes([
                    pool_chunk[off_pos],
                    pool_chunk[off_pos + 1],
                    pool_chunk[off_pos + 2],
                    pool_chunk[off_pos + 3],
                ]) as usize;
                if strings_start + str_off >= pool_chunk.len() {
                    pool_chunk[off_pos..off_pos + 4].copy_from_slice(&0u32.to_le_bytes());
                }
            }
        }
    }
    pool_chunk
}

/// Normalizes an Android binary XML (AXML) buffer by:
/// 1. Stripping root `ResXMLTree_header` padding when `header_size > 8` so decoders expecting 8-byte root succeed.
/// 2. Safely skipping unknown or corrupt chunks (`0x0000`, `0xFFFF`, or `header_size > size`).
/// 3. Clamping anomalous `stringCount` and OOB offsets in embedded `RES_STRING_POOL_TYPE` chunks.
pub fn normalize_axml(bytes: &[u8]) -> Vec<u8> {
    if !is_binary_axml(bytes) {
        return bytes.to_vec();
    }
    let header_size = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    let declared_size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    let file_size = if declared_size >= header_size && declared_size <= bytes.len() {
        declared_size
    } else {
        bytes.len()
    };

    if header_size < 8 || header_size > file_size {
        return bytes.to_vec();
    }

    let mut valid_chunks = Vec::new();
    let mut p = header_size;

    while p + 8 <= file_size {
        let chunk_type = u16::from_le_bytes([bytes[p], bytes[p + 1]]);
        let chunk_h_size = u16::from_le_bytes([bytes[p + 2], bytes[p + 3]]) as usize;
        let chunk_size = u32::from_le_bytes([
            bytes[p + 4],
            bytes[p + 5],
            bytes[p + 6],
            bytes[p + 7],
        ]) as usize;

        if chunk_size < 8 || chunk_h_size < 8 || p + chunk_size > bytes.len() {
            break;
        }

        // Malformed headerSize exceeding chunk_size
        if chunk_h_size > chunk_size {
            p += chunk_size;
            continue;
        }

        let chunk_slice = &bytes[p..p + chunk_size];

        match chunk_type {
            0x0001 => {
                // RES_STRING_POOL_TYPE
                valid_chunks.extend_from_slice(&normalize_string_pool_chunk(chunk_slice, chunk_h_size));
            }
            0x0180 | 0x0100..=0x0104 => {
                // RES_XML_RESOURCE_MAP_TYPE, namespace, element, and cdata chunks
                valid_chunks.extend_from_slice(chunk_slice);
            }
            _ => {
                // Skip ALL unknown chunk types (0x0000, 0xFFFF, 0x1234, etc.)
            }
        }

        p += chunk_size;
    }

    let mut normalized = Vec::with_capacity(8 + valid_chunks.len());
    normalized.extend_from_slice(&0x0003u16.to_le_bytes()); // RES_XML_TYPE
    normalized.extend_from_slice(&8u16.to_le_bytes());      // standard header_size = 8
    let total_len = (8 + valid_chunks.len()) as u32;
    normalized.extend_from_slice(&total_len.to_le_bytes());
    normalized.extend_from_slice(&valid_chunks);
    normalized
}

impl ManifestInfo {
    /// Parse an `AndroidManifest.xml` from raw bytes.
    ///
    /// Automatically detects whether the bytes are binary AXML or plain text XML,
    /// while honoring `is_binary` as an initial hint.
    pub fn parse(bytes: &[u8], is_binary: bool) -> Result<Self, AppError> {
        if bytes.is_empty() {
            return Err(AppError::ZeroByteFile("Manifest data is empty (0 bytes)".to_string()));
        }

        let is_axml = is_binary || is_binary_axml(bytes);

        if is_axml {
            let normalized = normalize_axml(bytes);
            let input_bytes = if is_binary_axml(&normalized) {
                normalized.as_slice()
            } else {
                bytes
            };

            // 1. Try parsing binary AXML element tree directly
            if let Ok(tree) = asc_axml::parse_tree(input_bytes, None) {
                if let Ok(info) = Self::from_axml_element(&tree) {
                    return Ok(info);
                }
            }
            if input_bytes != bytes {
                if let Ok(tree) = asc_axml::parse_tree(bytes, None) {
                    if let Ok(info) = Self::from_axml_element(&tree) {
                        return Ok(info);
                    }
                }
            }

            // 2. Try decoding AXML to string with asc_axml, then parse XML
            if let Ok(decoded_xml) = asc_axml::decode(input_bytes) {
                if let Ok(info) = Self::from_xml_str(&decoded_xml) {
                    return Ok(info);
                }
            }
            if input_bytes != bytes {
                if let Ok(decoded_xml) = asc_axml::decode(bytes) {
                    if let Ok(info) = Self::from_xml_str(&decoded_xml) {
                        return Ok(info);
                    }
                }
            }

            // 3. Fallback: if bytes were actually plain text XML
            if let Ok(text) = std::str::from_utf8(bytes) {
                if text.trim_start().starts_with('<') {
                    if let Ok(info) = Self::from_xml_str(text) {
                        return Ok(info);
                    }
                }
            }

            Err(AppError::InvalidBinary(
                "Failed to decode Android binary XML (AXML) manifest".to_string(),
            ))
        } else {
            // Text XML mode
            if is_binary_axml(bytes) {
                return Self::parse(bytes, true);
            }

            let text = std::str::from_utf8(bytes)
                .map_err(|e| AppError::InvalidBinary(format!("Invalid UTF-8 in manifest: {}", e)))?;

            // If it starts with '<', parse as XML text
            if text.trim_start().starts_with('<') {
                Self::from_xml_str(text)
            } else {
                // Last ditch attempt as binary AXML
                Self::parse(bytes, true)
            }
        }
    }

    /// Parse directly from binary AXML bytes.
    pub fn from_axml(bytes: &[u8]) -> Result<Self, AppError> {
        Self::parse(bytes, true)
    }

    /// Parse directly from a plain text XML string.
    pub fn from_xml_str(xml_str: &str) -> Result<Self, AppError> {
        let mut reader = quick_xml::reader::Reader::from_str(xml_str);
        reader.config_mut().trim_text(true);

        let mut package_name = String::new();
        let mut version_code = None;
        let mut version_name = None;
        let mut min_sdk_version = None;
        let mut target_sdk_version = None;
        let mut debuggable = false;
        let mut permissions = Vec::new();
        let mut dangerous_permissions = Vec::new();
        let mut activities = Vec::new();
        let mut services = Vec::new();
        let mut receivers = Vec::new();
        let mut providers = Vec::new();
        let mut components = Vec::new();
        // Phase-3 locals
        let mut compile_sdk_version = None;
        let mut allow_backup = None;
        let mut uses_cleartext_traffic = None;
        let mut network_security_config = None;
        let mut extract_native_libs = None;
        let mut app_category = None;
        let mut application_name = None;
        let mut application_label = None;
        let mut permissions_detailed: Vec<PermissionInfo> = Vec::new();
        let mut queries = ManifestQueryInfo::default();
        let mut has_queries = false;
        let mut features: Vec<String> = Vec::new();
        let mut meta_data: Vec<MetaDataInfo> = Vec::new();
        let mut in_queries = false;
        let mut cur_query_action_filter: Option<IntentFilterInfo> = None;

        struct CurComp {
            name: String,
            component_type: String,
            explicit_exported: Option<bool>,
            permission: Option<String>,
            intent_filters: Vec<IntentFilterInfo>,
            authorities: Option<String>,
            grant_uri_permissions: Option<bool>,
            target_activity: Option<String>,
            enabled: Option<bool>,
        }

        let mut cur_component: Option<CurComp> = None;
        let mut cur_filter: Option<IntentFilterInfo> = None;

        let mut buf = Vec::new();
        loop {
            match reader.read_event_into(&mut buf) {
                Ok(quick_xml::events::Event::Start(e)) => {
                    let local_tag = e.name().local_name();
                    let tag_bytes = local_tag.as_ref();

                    let get_attr = |target: &str| -> Option<String> {
                        for attr in e.attributes().flatten() {
                            let key_local = attr.key.local_name();
                            if key_local.as_ref().eq_ignore_ascii_case(target.as_bytes()) {
                                if let Ok(val) = attr.unescape_value() {
                                    return Some(val.trim().to_string());
                                }
                            }
                        }
                        None
                    };

                    match tag_bytes {
                        b"manifest" => {
                            if let Some(pkg) = get_attr("package") {
                                package_name = sanitize_identifier(&pkg);
                            }
                            if let Some(vc) = get_attr("versionCode").and_then(|s| parse_int(&s)) {
                                version_code = Some(vc);
                            }
                            if let Some(vn) = get_attr("versionName") {
                                version_name = Some(sanitize_identifier(&vn));
                            }
                            if let Some(cs) = get_attr("compileSdkVersion").and_then(|s| parse_int(&s)) {
                                compile_sdk_version = Some(cs);
                            }
                        }
                        b"uses-sdk" => {
                            if let Some(min) = get_attr("minSdkVersion").and_then(|s| parse_int(&s)) {
                                min_sdk_version = Some(min);
                            }
                            if let Some(target) = get_attr("targetSdkVersion").and_then(|s| parse_int(&s)) {
                                target_sdk_version = Some(target);
                            }
                        }
                        b"uses-permission" | b"permission" => {
                            if let Some(name) = get_attr("name") {
                                let clean = sanitize_identifier(&name);
                                if !clean.is_empty() && !permissions.contains(&clean) {
                                    if is_dangerous_permission(&clean) && !dangerous_permissions.contains(&clean) {
                                        dangerous_permissions.push(clean.clone());
                                    }
                                    push_permission_detailed(&mut permissions_detailed, PermissionInfo { name: clean.clone(), max_sdk_version: get_attr("maxSdkVersion").and_then(|s| parse_int(&s)), protection_level: get_attr("protectionLevel").map(|s| sanitize_identifier(&s)), sdk23_only: false, declared: false });
                                    permissions.push(clean);
                                }
                            }
                        }
                        b"application" => {
                            if let Some(dbg) = get_attr("debuggable") {
                                debuggable = dbg.eq_ignore_ascii_case("true") || dbg == "1";
                            }
                            allow_backup = get_attr("allowBackup").and_then(|s| parse_bool_str(&s)).or(allow_backup);
                            uses_cleartext_traffic = get_attr("usesCleartextTraffic").and_then(|s| parse_bool_str(&s)).or(uses_cleartext_traffic);
                            network_security_config = get_attr("networkSecurityConfig").map(|s| sanitize_identifier(&s)).or(network_security_config);
                            extract_native_libs = get_attr("extractNativeLibs").and_then(|s| parse_bool_str(&s)).or(extract_native_libs);
                            app_category = get_attr("category").map(|s| sanitize_identifier(&s)).or(app_category);
                            application_name = get_attr("name").map(|s| sanitize_identifier(&s)).or(application_name);
                            application_label = get_attr("label").map(|s| sanitize_identifier(&s)).or(application_label);
                        }
                        b"activity" | b"activity-alias" | b"service" | b"receiver" | b"provider" => {
                            let comp_type = match tag_bytes {
                                b"service" => "service",
                                b"receiver" => "receiver",
                                b"provider" => "provider",
                                _ => "activity",
                            };
                            let name = get_attr("name").map(|n| sanitize_identifier(&n)).unwrap_or_default();
                            let permission = get_attr("permission").map(|p| sanitize_identifier(&p));
                            let explicit_exported = get_attr("exported").map(|v| v.eq_ignore_ascii_case("true") || v == "1");
                            let authorities_x = get_attr("authorities").map(|s| sanitize_identifier(&s));
                            let grant_x = get_attr("grantUriPermissions").and_then(|s| parse_bool_str(&s));
                            let target_x = get_attr("targetActivity").map(|s| sanitize_identifier(&s));
                            let enabled_x = get_attr("enabled").and_then(|s| parse_bool_str(&s));

                            if !name.is_empty() {
                                match comp_type {
                                    "activity" if !activities.contains(&name) => activities.push(name.clone()),
                                    "service" if !services.contains(&name) => services.push(name.clone()),
                                    "receiver" if !receivers.contains(&name) => receivers.push(name.clone()),
                                    "provider" if !providers.contains(&name) => providers.push(name.clone()),
                                    _ => {}
                                }
                            }

                            cur_component = Some(CurComp {
                                name,
                                component_type: comp_type.to_string(),
                                explicit_exported,
                                permission,
                                intent_filters: Vec::new(),
                                authorities: authorities_x,
                                grant_uri_permissions: grant_x,
                                target_activity: target_x,
                                enabled: enabled_x,
                            });
                        }
                        b"intent-filter" => {
                            if in_queries {
                                cur_query_action_filter = Some(IntentFilterInfo::default());
                            } else if cur_component.is_some() {
                                cur_filter = Some(IntentFilterInfo::default());
                            }
                        }
                        b"intent" if in_queries => {
                            cur_query_action_filter = Some(IntentFilterInfo::default());
                        }
                        b"action" => {
                            if in_queries && cur_filter.is_none() {
                                if let Some(ref mut f) = cur_query_action_filter {
                                    if let Some(act) = get_attr("name").map(|a| sanitize_identifier(&a)) {
                                        if !act.is_empty() && !f.actions.contains(&act) { f.actions.push(act); }
                                    }
                                }
                            } else if let Some(ref mut f) = cur_filter {
                                if let Some(act) = get_attr("name").map(|a| sanitize_identifier(&a)) {
                                    if !act.is_empty() && !f.actions.contains(&act) {
                                        f.actions.push(act);
                                    }
                                }
                            }
                        }
                        b"category" => {
                            if let Some(ref mut f) = cur_filter {
                                if let Some(cat) = get_attr("name").map(|c| sanitize_identifier(&c)) {
                                    if !cat.is_empty() && !f.categories.contains(&cat) {
                                        f.categories.push(cat);
                                    }
                                }
                            }
                        }
                        b"data" => {
                            if in_queries && cur_filter.is_none() {
                                if let Some(ref mut f) = cur_query_action_filter {
                                    let d = IntentDataInfo { scheme: get_attr("scheme").map(|s| sanitize_identifier(&s)), host: get_attr("host").map(|s| sanitize_identifier(&s)), port: get_attr("port").map(|s| sanitize_identifier(&s)), path: get_attr("path").map(|s| sanitize_identifier(&s)), path_prefix: get_attr("pathPrefix").map(|s| sanitize_identifier(&s)), path_pattern: get_attr("pathPattern").map(|s| sanitize_identifier(&s)), mime_type: get_attr("mimeType").map(|s| sanitize_identifier(&s)) };
                                    if let Some(sch) = &d.scheme { if !sch.is_empty() && !f.data_schemes.contains(sch) { f.data_schemes.push(sch.clone()); } }
                                    if d.scheme.is_some() || d.host.is_some() || d.path.is_some() || d.path_prefix.is_some() || d.mime_type.is_some() { f.data.push(d); }
                                }
                            } else if let Some(ref mut f) = cur_filter {
                                let d = IntentDataInfo { scheme: get_attr("scheme").map(|s| sanitize_identifier(&s)), host: get_attr("host").map(|s| sanitize_identifier(&s)), port: get_attr("port").map(|s| sanitize_identifier(&s)), path: get_attr("path").map(|s| sanitize_identifier(&s)), path_prefix: get_attr("pathPrefix").map(|s| sanitize_identifier(&s)), path_pattern: get_attr("pathPattern").map(|s| sanitize_identifier(&s)), mime_type: get_attr("mimeType").map(|s| sanitize_identifier(&s)) };
                                if let Some(sch) = &d.scheme { if !sch.is_empty() && !f.data_schemes.contains(sch) { f.data_schemes.push(sch.clone()); } }
                                if d.scheme.is_some() || d.host.is_some() || d.path.is_some() || d.path_prefix.is_some() || d.mime_type.is_some() { f.data.push(d); }
                            }
                        }
                        b"uses-permission-sdk-23" => {
                            if let Some(name) = get_attr("name") {
                                let clean = sanitize_identifier(&name);
                                if !clean.is_empty() {
                                    push_permission_detailed(&mut permissions_detailed, PermissionInfo { name: clean.clone(), max_sdk_version: get_attr("maxSdkVersion").and_then(|s| parse_int(&s)), protection_level: None, sdk23_only: true, declared: false });
                                    if !permissions.contains(&clean) {
                                        if is_dangerous_permission(&clean) && !dangerous_permissions.contains(&clean) { dangerous_permissions.push(clean.clone()); }
                                        permissions.push(clean);
                                    }
                                }
                            }
                        }
                        b"uses-feature" => {
                            if let Some(n) = get_attr("name").map(|s| sanitize_identifier(&s)) {
                                if !n.is_empty() && !features.contains(&n) { features.push(n); }
                            }
                        }
                        b"queries" => { has_queries = true; in_queries = true; }
                        b"package" if in_queries => {
                            if let Some(n) = get_attr("name").map(|s| sanitize_identifier(&s)) {
                                if !n.is_empty() && !queries.packages.contains(&n) { queries.packages.push(n); }
                            }
                        }
                        b"meta-data" => {
                            if let Some(n) = get_attr("name").map(|s| sanitize_identifier(&s)) {
                                if !n.is_empty() && !meta_data.iter().any(|m| m.name == n) {
                                    meta_data.push(MetaDataInfo { name: n, value: get_attr("value").map(|s| sanitize_identifier(&s)), resource: get_attr("resource").map(|s| sanitize_identifier(&s)) });
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Ok(quick_xml::events::Event::Empty(e)) => {
                    let local_tag = e.name().local_name();
                    let tag_bytes = local_tag.as_ref();

                    let get_attr = |target: &str| -> Option<String> {
                        for attr in e.attributes().flatten() {
                            let key_local = attr.key.local_name();
                            if key_local.as_ref().eq_ignore_ascii_case(target.as_bytes()) {
                                if let Ok(val) = attr.unescape_value() {
                                    return Some(val.trim().to_string());
                                }
                            }
                        }
                        None
                    };

                    match tag_bytes {
                        b"manifest" => {
                            if let Some(pkg) = get_attr("package") {
                                package_name = sanitize_identifier(&pkg);
                            }
                            if let Some(vc) = get_attr("versionCode").and_then(|s| parse_int(&s)) {
                                version_code = Some(vc);
                            }
                            if let Some(vn) = get_attr("versionName") {
                                version_name = Some(sanitize_identifier(&vn));
                            }
                            if let Some(cs) = get_attr("compileSdkVersion").and_then(|s| parse_int(&s)) {
                                compile_sdk_version = Some(cs);
                            }
                        }
                        b"uses-sdk" => {
                            if let Some(min) = get_attr("minSdkVersion").and_then(|s| parse_int(&s)) {
                                min_sdk_version = Some(min);
                            }
                            if let Some(target) = get_attr("targetSdkVersion").and_then(|s| parse_int(&s)) {
                                target_sdk_version = Some(target);
                            }
                        }
                        b"uses-permission" | b"permission" => {
                            if let Some(name) = get_attr("name") {
                                let clean = sanitize_identifier(&name);
                                if !clean.is_empty() && !permissions.contains(&clean) {
                                    if is_dangerous_permission(&clean) && !dangerous_permissions.contains(&clean) {
                                        dangerous_permissions.push(clean.clone());
                                    }
                                    push_permission_detailed(&mut permissions_detailed, PermissionInfo { name: clean.clone(), max_sdk_version: get_attr("maxSdkVersion").and_then(|s| parse_int(&s)), protection_level: get_attr("protectionLevel").map(|s| sanitize_identifier(&s)), sdk23_only: false, declared: false });
                                    permissions.push(clean);
                                }
                            }
                        }
                        b"application" => {
                            if let Some(dbg) = get_attr("debuggable") {
                                debuggable = dbg.eq_ignore_ascii_case("true") || dbg == "1";
                            }
                            allow_backup = get_attr("allowBackup").and_then(|s| parse_bool_str(&s)).or(allow_backup);
                            uses_cleartext_traffic = get_attr("usesCleartextTraffic").and_then(|s| parse_bool_str(&s)).or(uses_cleartext_traffic);
                            network_security_config = get_attr("networkSecurityConfig").map(|s| sanitize_identifier(&s)).or(network_security_config);
                            extract_native_libs = get_attr("extractNativeLibs").and_then(|s| parse_bool_str(&s)).or(extract_native_libs);
                            app_category = get_attr("category").map(|s| sanitize_identifier(&s)).or(app_category);
                            application_name = get_attr("name").map(|s| sanitize_identifier(&s)).or(application_name);
                            application_label = get_attr("label").map(|s| sanitize_identifier(&s)).or(application_label);
                        }
                        b"activity" | b"activity-alias" | b"service" | b"receiver" | b"provider" => {
                            let comp_type = match tag_bytes {
                                b"service" => "service",
                                b"receiver" => "receiver",
                                b"provider" => "provider",
                                _ => "activity",
                            };
                            let name = get_attr("name").map(|n| sanitize_identifier(&n)).unwrap_or_default();
                            let permission = get_attr("permission").map(|p| sanitize_identifier(&p));
                            let explicit_exported = get_attr("exported").map(|v| v.eq_ignore_ascii_case("true") || v == "1");
                            let authorities_x = get_attr("authorities").map(|s| sanitize_identifier(&s));
                            let grant_x = get_attr("grantUriPermissions").and_then(|s| parse_bool_str(&s));
                            let target_x = get_attr("targetActivity").map(|s| sanitize_identifier(&s));
                            let enabled_x = get_attr("enabled").and_then(|s| parse_bool_str(&s));

                            if !name.is_empty() {
                                match comp_type {
                                    "activity" if !activities.contains(&name) => activities.push(name.clone()),
                                    "service" if !services.contains(&name) => services.push(name.clone()),
                                    "receiver" if !receivers.contains(&name) => receivers.push(name.clone()),
                                    "provider" if !providers.contains(&name) => providers.push(name.clone()),
                                    _ => {}
                                }
                                components.push(ManifestComponent {
                                    name,
                                    component_type: comp_type.to_string(),
                                    exported: explicit_exported.unwrap_or(false),
                                    exported_explicit: explicit_exported,
                                    permission,
                                    intent_filters: Vec::new(),
                                    authorities: authorities_x,
                                    grant_uri_permissions: grant_x,
                                    target_activity: target_x,
                                    enabled: enabled_x,
                                });
                            }
                        }
                        b"action" => {
                            if in_queries && cur_filter.is_none() {
                                if let Some(ref mut f) = cur_query_action_filter {
                                    if let Some(act) = get_attr("name").map(|a| sanitize_identifier(&a)) {
                                        if !act.is_empty() && !f.actions.contains(&act) { f.actions.push(act); }
                                    }
                                }
                            } else if let Some(ref mut f) = cur_filter {
                                if let Some(act) = get_attr("name").map(|a| sanitize_identifier(&a)) {
                                    if !act.is_empty() && !f.actions.contains(&act) {
                                        f.actions.push(act);
                                    }
                                }
                            }
                        }
                        b"category" => {
                            if let Some(ref mut f) = cur_filter {
                                if let Some(cat) = get_attr("name").map(|c| sanitize_identifier(&c)) {
                                    if !cat.is_empty() && !f.categories.contains(&cat) {
                                        f.categories.push(cat);
                                    }
                                }
                            }
                        }
                        b"data" => {
                            if in_queries && cur_filter.is_none() {
                                if let Some(ref mut f) = cur_query_action_filter {
                                    let d = IntentDataInfo { scheme: get_attr("scheme").map(|s| sanitize_identifier(&s)), host: get_attr("host").map(|s| sanitize_identifier(&s)), port: get_attr("port").map(|s| sanitize_identifier(&s)), path: get_attr("path").map(|s| sanitize_identifier(&s)), path_prefix: get_attr("pathPrefix").map(|s| sanitize_identifier(&s)), path_pattern: get_attr("pathPattern").map(|s| sanitize_identifier(&s)), mime_type: get_attr("mimeType").map(|s| sanitize_identifier(&s)) };
                                    if let Some(sch) = &d.scheme { if !sch.is_empty() && !f.data_schemes.contains(sch) { f.data_schemes.push(sch.clone()); } }
                                    if d.scheme.is_some() || d.host.is_some() || d.path.is_some() || d.path_prefix.is_some() || d.mime_type.is_some() { f.data.push(d); }
                                }
                            } else if let Some(ref mut f) = cur_filter {
                                let d = IntentDataInfo { scheme: get_attr("scheme").map(|s| sanitize_identifier(&s)), host: get_attr("host").map(|s| sanitize_identifier(&s)), port: get_attr("port").map(|s| sanitize_identifier(&s)), path: get_attr("path").map(|s| sanitize_identifier(&s)), path_prefix: get_attr("pathPrefix").map(|s| sanitize_identifier(&s)), path_pattern: get_attr("pathPattern").map(|s| sanitize_identifier(&s)), mime_type: get_attr("mimeType").map(|s| sanitize_identifier(&s)) };
                                if let Some(sch) = &d.scheme { if !sch.is_empty() && !f.data_schemes.contains(sch) { f.data_schemes.push(sch.clone()); } }
                                if d.scheme.is_some() || d.host.is_some() || d.path.is_some() || d.path_prefix.is_some() || d.mime_type.is_some() { f.data.push(d); }
                            }
                        }
                        b"uses-permission-sdk-23" => {
                            if let Some(name) = get_attr("name") {
                                let clean = sanitize_identifier(&name);
                                if !clean.is_empty() {
                                    push_permission_detailed(&mut permissions_detailed, PermissionInfo { name: clean.clone(), max_sdk_version: get_attr("maxSdkVersion").and_then(|s| parse_int(&s)), protection_level: None, sdk23_only: true, declared: false });
                                    if !permissions.contains(&clean) {
                                        if is_dangerous_permission(&clean) && !dangerous_permissions.contains(&clean) { dangerous_permissions.push(clean.clone()); }
                                        permissions.push(clean);
                                    }
                                }
                            }
                        }
                        b"uses-feature" => {
                            if let Some(n) = get_attr("name").map(|s| sanitize_identifier(&s)) {
                                if !n.is_empty() && !features.contains(&n) { features.push(n); }
                            }
                        }
                        b"queries" => { has_queries = true; in_queries = true; }
                        b"package" if in_queries => {
                            if let Some(n) = get_attr("name").map(|s| sanitize_identifier(&s)) {
                                if !n.is_empty() && !queries.packages.contains(&n) { queries.packages.push(n); }
                            }
                        }
                        b"meta-data" => {
                            if let Some(n) = get_attr("name").map(|s| sanitize_identifier(&s)) {
                                if !n.is_empty() && !meta_data.iter().any(|m| m.name == n) {
                                    meta_data.push(MetaDataInfo { name: n, value: get_attr("value").map(|s| sanitize_identifier(&s)), resource: get_attr("resource").map(|s| sanitize_identifier(&s)) });
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Ok(quick_xml::events::Event::End(e)) => {
                    let local_tag = e.name().local_name();
                    let tag_bytes = local_tag.as_ref();
                    if tag_bytes == b"queries" {
                        in_queries = false;
                    } else if (tag_bytes == b"intent-filter" || tag_bytes == b"intent") && in_queries {
                        if let Some(f) = cur_query_action_filter.take() {
                            for a in f.actions { if !queries.actions.contains(&a) { queries.actions.push(a); } }
                            for s in f.data_schemes { if !queries.data_schemes.contains(&s) { queries.data_schemes.push(s); } }
                        }
                    } else if tag_bytes == b"intent-filter" {
                        if let (Some(ref mut comp), Some(f)) = (&mut cur_component, cur_filter.take()) {
                            comp.intent_filters.push(f);
                        }
                    } else if matches!(tag_bytes, b"activity" | b"activity-alias" | b"service" | b"receiver" | b"provider") {
                        if let Some(c) = cur_component.take() {
                            if !c.name.is_empty() {
                                let exported = c.explicit_exported.unwrap_or(!c.intent_filters.is_empty());
                                components.push(ManifestComponent {
                                    name: c.name,
                                    component_type: c.component_type,
                                    exported,
                                    exported_explicit: c.explicit_exported,
                                    permission: c.permission,
                                    intent_filters: c.intent_filters,
                                    authorities: c.authorities,
                                    grant_uri_permissions: c.grant_uri_permissions,
                                    target_activity: c.target_activity,
                                    enabled: c.enabled,
                                });
                            }
                        }
                    }
                }
                Ok(quick_xml::events::Event::Eof) => break,
                Err(e) => {
                    return Err(AppError::InvalidBinary(format!("XML parsing error: {}", e)));
                }
                _ => {}
            }
            buf.clear();
        }

        let deep_link_schemes = collect_deep_link_schemes(&components);
        Ok(ManifestInfo {
            package_name,
            version_code,
            version_name,
            min_sdk_version,
            target_sdk_version,
            debuggable,
            permissions,
            activities,
            services,
            receivers,
            providers,
            raw_xml: None,
            components,
            dangerous_permissions,
            compile_sdk_version,
            allow_backup,
            uses_cleartext_traffic,
            network_security_config,
            extract_native_libs,
            app_category,
            application_name,
            application_label,
            permissions_detailed,
            queries: if has_queries { Some(queries) } else { None },
            features,
            meta_data,
            deep_link_schemes,
        })
    }

    /// Extract `ManifestInfo` from an `asc_axml::Element` tree.
    fn from_axml_element(root: &asc_axml::Element) -> Result<Self, AppError> {
        let package_name = find_attr(root, "package")
            .map(|a| sanitize_identifier(a.value.trim()))
            .unwrap_or_default();

        let version_code = find_attr(root, "versionCode")
            .and_then(|a| a.as_int().map(|v| v as u32).or_else(|| parse_int(&a.value)));

        let version_name = find_attr(root, "versionName")
            .map(|a| sanitize_identifier(a.value.trim()));

        let mut min_sdk_version = None;
        let mut target_sdk_version = None;
        let mut debuggable = false;
        let mut permissions = Vec::new();
        let mut dangerous_permissions = Vec::new();
        let mut activities = Vec::new();
        let mut services = Vec::new();
        let mut receivers = Vec::new();
        let mut providers = Vec::new();
        let mut components = Vec::new();
        let mut compile_sdk_version = find_attr(root, "compileSdkVersion")
            .and_then(|a| a.as_int().map(|v| v as u32).or_else(|| parse_int(&a.value)));
        let _ = &mut compile_sdk_version;
        let mut allow_backup: Option<bool> = None;
        let mut uses_cleartext_traffic: Option<bool> = None;
        let mut network_security_config: Option<String> = None;
        let mut extract_native_libs: Option<bool> = None;
        let mut app_category: Option<String> = None;
        let mut application_name: Option<String> = None;
        let mut application_label: Option<String> = None;
        let mut permissions_detailed: Vec<PermissionInfo> = Vec::new();
        let mut queries = ManifestQueryInfo::default();
        let mut has_queries = false;
        let mut features: Vec<String> = Vec::new();
        let mut meta_data: Vec<MetaDataInfo> = Vec::new();

        // Traverse elements
        for child in &root.children {
            match child.name.as_str() {
                "uses-sdk" => {
                    if let Some(min) = find_attr(child, "minSdkVersion")
                        .and_then(|a| a.as_int().map(|v| v as u32).or_else(|| parse_int(&a.value)))
                    {
                        min_sdk_version = Some(min);
                    }
                    if let Some(target) = find_attr(child, "targetSdkVersion")
                        .and_then(|a| a.as_int().map(|v| v as u32).or_else(|| parse_int(&a.value)))
                    {
                        target_sdk_version = Some(target);
                    }
                }
                "uses-permission" | "uses-permission-sdk-23" | "permission" => {
                    let sdk23 = child.name == "uses-permission-sdk-23";
                    let declared = child.name == "permission";
                    if let Some(name) = find_attr(child, "name").map(|a| sanitize_identifier(a.value.trim())) {
                        if !name.is_empty() {
                            push_permission_detailed(&mut permissions_detailed, PermissionInfo {
                                name: name.clone(),
                                max_sdk_version: find_attr(child, "maxSdkVersion").and_then(|a| a.as_int().map(|v| v as u32).or_else(|| parse_int(&a.value))),
                                protection_level: find_attr(child, "protectionLevel").map(|a| sanitize_identifier(a.value.trim())),
                                sdk23_only: sdk23,
                                declared,
                            });
                            if !permissions.contains(&name) {
                                if is_dangerous_permission(&name) && !dangerous_permissions.contains(&name) {
                                    dangerous_permissions.push(name.clone());
                                }
                                permissions.push(name);
                            }
                        }
                    }
                }
                "uses-feature" => {
                    if let Some(n) = find_attr(child, "name").map(|a| sanitize_identifier(a.value.trim())) {
                        if !n.is_empty() && !features.contains(&n) { features.push(n); }
                    }
                }
                "queries" => {
                    has_queries = true;
                    for q in &child.children {
                        match q.name.as_str() {
                            "package" => {
                                if let Some(n) = find_attr(q, "name").map(|a| sanitize_identifier(a.value.trim())) {
                                    if !n.is_empty() && !queries.packages.contains(&n) { queries.packages.push(n); }
                                }
                            }
                            "intent" => {
                                for sub in &q.children {
                                    match sub.name.as_str() {
                                        "action" => {
                                            if let Some(n) = find_attr(sub, "name").map(|a| sanitize_identifier(a.value.trim())) {
                                                if !n.is_empty() && !queries.actions.contains(&n) { queries.actions.push(n); }
                                            }
                                        }
                                        "data" => {
                                            if let Some(n) = find_attr(sub, "scheme").map(|a| sanitize_identifier(a.value.trim())) {
                                                if !n.is_empty() && !queries.data_schemes.contains(&n) { queries.data_schemes.push(n); }
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                "application" => {
                    if let Some(dbg) = find_attr(child, "debuggable")
                        .and_then(|a| a.as_bool().or_else(|| a.value.trim().parse::<bool>().ok()).or_else(|| parse_bool_str(&a.value)))
                    {
                        debuggable = dbg;
                    }
                    allow_backup = find_attr(child, "allowBackup").and_then(|a| a.as_bool().or_else(|| parse_bool_str(&a.value)));
                    uses_cleartext_traffic = find_attr(child, "usesCleartextTraffic").and_then(|a| a.as_bool().or_else(|| parse_bool_str(&a.value)));
                    network_security_config = find_attr(child, "networkSecurityConfig").map(|a| sanitize_identifier(a.value.trim()));
                    extract_native_libs = find_attr(child, "extractNativeLibs").and_then(|a| a.as_bool().or_else(|| parse_bool_str(&a.value)));
                    app_category = find_attr(child, "category").map(|a| sanitize_identifier(a.value.trim())).or_else(|| find_attr(child, "appCategory").map(|a| sanitize_identifier(a.value.trim())));
                    application_name = find_attr(child, "name").map(|a| sanitize_identifier(a.value.trim()));
                    application_label = find_attr(child, "label").map(|a| sanitize_identifier(a.value.trim()));
                    for mc in &child.children {
                        if mc.name == "meta-data" {
                            if let Some(n) = find_attr(mc, "name").map(|a| sanitize_identifier(a.value.trim())) {
                                if !n.is_empty() && !meta_data.iter().any(|m| m.name == n) {
                                    meta_data.push(MetaDataInfo { name: n, value: find_attr(mc, "value").map(|a| sanitize_identifier(a.value.trim())), resource: find_attr(mc, "resource").map(|a| sanitize_identifier(a.value.trim())) });
                                }
                            }
                        }
                    }

                    for app_child in &child.children {
                        let comp_type = match app_child.name.as_str() {
                            "activity" | "activity-alias" => "activity",
                            "service" => "service",
                            "receiver" => "receiver",
                            "provider" => "provider",
                            _ => continue,
                        };

                        if let Some(name) = find_attr(app_child, "name").map(|a| sanitize_identifier(a.value.trim())) {
                            if !name.is_empty() {
                                match comp_type {
                                    "activity" if !activities.contains(&name) => activities.push(name.clone()),
                                    "service" if !services.contains(&name) => services.push(name.clone()),
                                    "receiver" if !receivers.contains(&name) => receivers.push(name.clone()),
                                    "provider" if !providers.contains(&name) => providers.push(name.clone()),
                                    _ => {}
                                }

                                let permission = find_attr(app_child, "permission").map(|a| sanitize_identifier(a.value.trim()));
                                let explicit_exported = find_attr(app_child, "exported").and_then(|a| {
                                    a.as_bool().or_else(|| a.value.trim().parse::<bool>().ok()).or_else(|| {
                                        if a.value.trim() == "1" {
                                            Some(true)
                                        } else if a.value.trim() == "0" {
                                            Some(false)
                                        } else {
                                            None
                                        }
                                    })
                                });

                                let authorities = find_attr(app_child, "authorities").map(|a| sanitize_identifier(a.value.trim()));
                                let grant_uri_permissions = find_attr(app_child, "grantUriPermissions").and_then(|a| a.as_bool().or_else(|| parse_bool_str(&a.value)));
                                let target_activity = find_attr(app_child, "targetActivity").map(|a| sanitize_identifier(a.value.trim()));
                                let enabled = find_attr(app_child, "enabled").and_then(|a| a.as_bool().or_else(|| parse_bool_str(&a.value)));
                                // component-level meta-data (activity etc.)
                                for mc in &app_child.children {
                                    if mc.name == "meta-data" {
                                        if let Some(n) = find_attr(mc, "name").map(|a| sanitize_identifier(a.value.trim())) {
                                            if !n.is_empty() && !meta_data.iter().any(|m| m.name == n) {
                                                meta_data.push(MetaDataInfo { name: n, value: find_attr(mc, "value").map(|a| sanitize_identifier(a.value.trim())), resource: find_attr(mc, "resource").map(|a| sanitize_identifier(a.value.trim())) });
                                            }
                                        }
                                    }
                                }
                                let mut intent_filters = Vec::new();
                                for filter_child in &app_child.children {
                                    if filter_child.name == "intent-filter" {
                                        let mut actions = Vec::new();
                                        let mut categories = Vec::new();
                                        let mut data_schemes = Vec::new();
                                        let mut data_infos: Vec<IntentDataInfo> = Vec::new();

                                        for sub in &filter_child.children {
                                            match sub.name.as_str() {
                                                "action" => {
                                                    if let Some(act) = find_attr(sub, "name").map(|a| sanitize_identifier(a.value.trim())) {
                                                        if !act.is_empty() && !actions.contains(&act) {
                                                            actions.push(act);
                                                        }
                                                    }
                                                }
                                                "category" => {
                                                    if let Some(cat) = find_attr(sub, "name").map(|a| sanitize_identifier(a.value.trim())) {
                                                        if !cat.is_empty() && !categories.contains(&cat) {
                                                            categories.push(cat);
                                                        }
                                                    }
                                                }
                                                "data" => {
                                                    let d = IntentDataInfo {
                                                        scheme: find_attr(sub, "scheme").map(|a| sanitize_identifier(a.value.trim())),
                                                        host: find_attr(sub, "host").map(|a| sanitize_identifier(a.value.trim())),
                                                        port: find_attr(sub, "port").map(|a| sanitize_identifier(a.value.trim())),
                                                        path: find_attr(sub, "path").map(|a| sanitize_identifier(a.value.trim())),
                                                        path_prefix: find_attr(sub, "pathPrefix").map(|a| sanitize_identifier(a.value.trim())),
                                                        path_pattern: find_attr(sub, "pathPattern").map(|a| sanitize_identifier(a.value.trim())),
                                                        mime_type: find_attr(sub, "mimeType").map(|a| sanitize_identifier(a.value.trim())),
                                                    };
                                                    if let Some(sch) = &d.scheme {
                                                        if !sch.is_empty() && !data_schemes.contains(sch) { data_schemes.push(sch.clone()); }
                                                    }
                                                    if d.scheme.is_some() || d.host.is_some() || d.path.is_some() || d.path_prefix.is_some() || d.mime_type.is_some() { data_infos.push(d); }
                                                }
                                                _ => {}
                                            }
                                        }
                                        intent_filters.push(IntentFilterInfo {
                                            actions,
                                            categories,
                                            data_schemes,
                                            data: data_infos,
                                        });
                                    }
                                }

                                let exported = explicit_exported.unwrap_or(!intent_filters.is_empty());
                                components.push(ManifestComponent {
                                    name,
                                    component_type: comp_type.to_string(),
                                    exported,
                                    exported_explicit: explicit_exported,
                                    permission,
                                    intent_filters,
                                    authorities,
                                    grant_uri_permissions,
                                    target_activity,
                                    enabled,
                                });
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        let deep_link_schemes = collect_deep_link_schemes(&components);
        Ok(ManifestInfo {
            package_name,
            version_code,
            version_name,
            min_sdk_version,
            target_sdk_version,
            debuggable,
            permissions,
            activities,
            services,
            receivers,
            providers,
            raw_xml: None,
            components,
            dangerous_permissions,
            compile_sdk_version,
            allow_backup,
            uses_cleartext_traffic,
            network_security_config,
            extract_native_libs,
            app_category,
            application_name,
            application_label,
            permissions_detailed,
            queries: if has_queries { Some(queries) } else { None },
            features,
            meta_data,
            deep_link_schemes,
        })
    }
}

/// Helper to parse decimal or hex u32 strings.
fn parse_int(s: &str) -> Option<u32> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

/// Helper to look up an attribute by name in an `asc_axml::Element`
/// across android namespace, plain namespace, and local attribute name.
fn find_attr<'a>(element: &'a asc_axml::Element, name: &str) -> Option<&'a asc_axml::Attribute> {
    element
        .android(name)
        .or_else(|| element.plain(name))
        .or_else(|| element.attrs.iter().find(|a| a.name.eq_ignore_ascii_case(name)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_TEXT_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.reversetarget"
    android:versionCode="42"
    android:versionName="2.1.0">

    <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34" />

    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />

    <application
        android:label="ReverseTarget"
        android:debuggable="true">

        <activity
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>

        <activity android:name="com.example.reversetarget.SettingsActivity" />
        <service android:name=".BackgroundWorkerService" />
        <receiver android:name=".BootReceiver" />
        <provider android:name=".DataProvider" android:authorities="com.example.provider" />
    </application>
</manifest>
"#;

    #[test]
    fn test_parse_text_manifest_full() {
        let info = ManifestInfo::from_xml_str(SAMPLE_TEXT_XML).expect("Failed to parse text manifest");
        assert_eq!(info.package_name, "com.example.reversetarget");
        assert_eq!(info.version_code, Some(42));
        assert_eq!(info.version_name.as_deref(), Some("2.1.0"));
        assert_eq!(info.min_sdk_version, Some(24));
        assert_eq!(info.target_sdk_version, Some(34));
        assert!(info.debuggable);

        assert_eq!(
            info.permissions,
            vec![
                "android.permission.INTERNET".to_string(),
                "android.permission.ACCESS_NETWORK_STATE".to_string(),
            ]
        );

        assert_eq!(
            info.activities,
            vec![
                ".MainActivity".to_string(),
                "com.example.reversetarget.SettingsActivity".to_string(),
            ]
        );

        assert_eq!(info.services, vec![".BackgroundWorkerService".to_string()]);
        assert_eq!(info.receivers, vec![".BootReceiver".to_string()]);
        assert_eq!(info.providers, vec![".DataProvider".to_string()]);
    }

    #[test]
    fn test_parse_text_manifest_minimal() {
        let minimal_xml = r#"<manifest package="com.minimal.app" />"#;
        let info = ManifestInfo::from_xml_str(minimal_xml).expect("parse minimal");
        assert_eq!(info.package_name, "com.minimal.app");
        assert_eq!(info.version_code, None);
        assert_eq!(info.version_name, None);
        assert_eq!(info.min_sdk_version, None);
        assert_eq!(info.target_sdk_version, None);
        assert!(!info.debuggable);
        assert!(info.permissions.is_empty());
        assert!(info.activities.is_empty());
    }

    #[test]
    fn test_parse_empty_manifest_fails() {
        let res = ManifestInfo::parse(&[], false);
        assert!(res.is_err());
    }

    #[test]
    fn test_is_binary_axml_detector() {
        assert!(!is_binary_axml(b"<?xml"));
        assert!(!is_binary_axml(b"<manifest"));
        assert!(is_binary_axml(&[0x03, 0x00, 0x08, 0x00, 0x50, 0x00, 0x00, 0x00]));
        // Padded header sizes (0x0C = 12, 0x1C = 28)
        assert!(is_binary_axml(&[0x03, 0x00, 0x0C, 0x00, 0x50, 0x00, 0x00, 0x00]));
        assert!(is_binary_axml(&[0x03, 0x00, 0x1C, 0x00, 0x50, 0x00, 0x00, 0x00]));
        // Invalid header sizes
        assert!(!is_binary_axml(&[0x03, 0x00, 0x04, 0x00, 0x50, 0x00, 0x00, 0x00]));
        assert!(!is_binary_axml(&[0x03, 0x00, 0x60, 0x00, 0x50, 0x00, 0x00, 0x00]));
    }

    #[test]
    fn test_normalize_axml_padded_and_unknown_chunks() {
        // Construct synthetic AXML with padded root header (0x1C = 28) and unknown chunk 0xFFFF
        let mut raw = Vec::new();
        // Root header: type 0x0003, header_size 28, total_size 28 + 16 = 44
        raw.extend_from_slice(&0x0003u16.to_le_bytes());
        raw.extend_from_slice(&28u16.to_le_bytes());
        raw.extend_from_slice(&44u32.to_le_bytes());
        raw.extend_from_slice(&[0xCCu8; 20]); // 20 bytes padding

        // Unknown chunk: type 0xFFFF, header_size 8, size 16
        raw.extend_from_slice(&0xFFFFu16.to_le_bytes());
        raw.extend_from_slice(&8u16.to_le_bytes());
        raw.extend_from_slice(&16u32.to_le_bytes());
        raw.extend_from_slice(&[0xAAu8; 8]);

        let normalized = normalize_axml(&raw);
        assert_eq!(&normalized[0..2], &0x0003u16.to_le_bytes());
        assert_eq!(&normalized[2..4], &8u16.to_le_bytes());
        // Unknown chunk 0xFFFF was skipped, so total size is just the 8-byte root header
        assert_eq!(&normalized[4..8], &8u32.to_le_bytes());
        assert_eq!(normalized.len(), 8);
    }

    #[test]
    fn test_normalize_axml_arbitrary_unknown_chunks() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&0x0003u16.to_le_bytes()); // RES_XML_TYPE
        raw.extend_from_slice(&8u16.to_le_bytes());      // header_size = 8
        let total = 8 + 16 + 16;
        raw.extend_from_slice(&(total as u32).to_le_bytes());

        // Arbitrary unknown chunk 0x1234
        raw.extend_from_slice(&0x1234u16.to_le_bytes());
        raw.extend_from_slice(&8u16.to_le_bytes());
        raw.extend_from_slice(&16u32.to_le_bytes());
        raw.extend_from_slice(&[0x11u8; 8]);

        // Arbitrary unknown chunk 0xABCD
        raw.extend_from_slice(&0xABCDu16.to_le_bytes());
        raw.extend_from_slice(&8u16.to_le_bytes());
        raw.extend_from_slice(&16u32.to_le_bytes());
        raw.extend_from_slice(&[0x22u8; 8]);

        let normalized = normalize_axml(&raw);
        assert_eq!(&normalized[0..2], &0x0003u16.to_le_bytes());
        assert_eq!(&normalized[2..4], &8u16.to_le_bytes());
        assert_eq!(&normalized[4..8], &8u32.to_le_bytes()); // both unknown chunks skipped
        assert_eq!(normalized.len(), 8);
    }

    #[test]
    fn test_parse_real_binary_axml_asset() {
        let sample_path = "/home/quanh/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/rusty-axml-0.2.1/tests/assets/AndroidManifest.xml";
        if let Ok(bytes) = std::fs::read(sample_path) {
            let info = ManifestInfo::parse(&bytes, true).expect("Failed to parse real binary AXML asset");
            assert!(!info.package_name.is_empty(), "Package name should not be empty");
            println!("Decoded real AXML package: {}", info.package_name);
        }
    }

    #[test]
    fn test_decode_raw_manifest_empty() {
        assert!(decode_raw_manifest(&[]).is_err());
    }

    #[test]
    fn test_parse_phase3_security_fields() {
        let xml = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.p3" android:versionCode="1" android:compileSdkVersion="34">
        <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>
        <uses-permission android:name="android.permission.CAMERA" android:maxSdkVersion="32"/>
        <uses-permission-sdk-23 android:name="android.permission.ACCESS_FINE_LOCATION"/>
        <uses-feature android:name="android.hardware.camera"/>
        <queries><package android:name="com.other.app"/><intent><action android:name="android.intent.action.VIEW"/><data android:scheme="https"/></intent></queries>
        <application android:allowBackup="false" android:usesCleartextTraffic="true" android:networkSecurityConfig="@xml/net" android:extractNativeLibs="true" android:category="appCategoryGame">
          <meta-data android:name="api_key" android:value="abc"/>
          <activity android:name=".Main" android:exported="true">
            <intent-filter><action android:name="android.intent.action.VIEW"/><category android:name="android.intent.category.BROWSABLE"/><data android:scheme="myapp" android:host="example.com" android:pathPrefix="/deep" android:mimeType="text/html"/></intent-filter>
          </activity>
          <provider android:name=".Prov" android:authorities="com.example.prov" android:grantUriPermissions="true"/>
          <activity-alias android:name=".Alias" android:targetActivity=".Main"/>
        </application></manifest>"#;
        let info = ManifestInfo::from_xml_str(xml).unwrap();
        assert_eq!(info.compile_sdk_version, Some(34));
        assert_eq!(info.allow_backup, Some(false));
        assert_eq!(info.uses_cleartext_traffic, Some(true));
        assert_eq!(info.network_security_config.as_deref(), Some("@xml/net"));
        assert_eq!(info.extract_native_libs, Some(true));
        assert!(info.features.contains(&"android.hardware.camera".to_string()));
        assert!(info.permissions_detailed.iter().any(|p| p.name=="android.permission.CAMERA" && p.max_sdk_version==Some(32)));
        assert!(info.permissions_detailed.iter().any(|p| p.sdk23_only && p.name.contains("ACCESS_FINE_LOCATION")));
        let q = info.queries.expect("queries");
        assert_eq!(q.packages, vec!["com.other.app".to_string()]);
        assert!(q.actions.iter().any(|a| a.contains("VIEW")));
        assert_eq!(q.data_schemes, vec!["https".to_string()]);
        assert!(info.meta_data.iter().any(|m| m.name=="api_key"));
        let main = info.components.iter().find(|c| c.name==".Main").unwrap();
        let d = &main.intent_filters[0].data[0];
        assert_eq!(d.scheme.as_deref(), Some("myapp"));
        assert_eq!(d.host.as_deref(), Some("example.com"));
        assert_eq!(d.path_prefix.as_deref(), Some("/deep"));
        assert_eq!(d.mime_type.as_deref(), Some("text/html"));
        assert_eq!(main.intent_filters[0].data_schemes, vec!["myapp".to_string()]);
        assert!(info.deep_link_schemes.contains(&"myapp".to_string()));
        let prov = info.components.iter().find(|c| c.name==".Prov").unwrap();
        assert_eq!(prov.authorities.as_deref(), Some("com.example.prov"));
        assert_eq!(prov.grant_uri_permissions, Some(true));
        let alias = info.components.iter().find(|c| c.name==".Alias").unwrap();
        assert_eq!(alias.target_activity.as_deref(), Some(".Main"));
    }

    #[test]
    fn test_decode_raw_manifest_text() {
        let xml = "<manifest package=\"com.test\"><application/></manifest>";
        let res = decode_raw_manifest(xml.as_bytes()).unwrap();
        assert!(res.contains("com.test"));
    }
}
