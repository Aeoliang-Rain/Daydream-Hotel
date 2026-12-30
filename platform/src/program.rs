//! Protocol 5 artifacts contain the executable bytes, never installation hooks.
//! Validate the complete combination before signing and on every load. Never
//! execute project code in the source fetcher, builder or HTTP handler.
use super::*;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const FORMAT: &str = "daydream.dream/1";
pub(crate) const MAX: usize = 768 * 1024;
const MISSING: Fault = Fault(400, "INVALID_PROGRAM");
fn require(v: bool) -> Res<()> {
    if v { Ok(()) } else { Err(MISSING) }
}
fn valid_wasm_structure(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"\0asm\x01\0\0\0") || bytes.len() > 384 * 1024 {
        return false;
    }
    for part in wasmparser::Parser::new(0).parse_all(bytes) {
        let Ok(payload) = part else {
            return false;
        };
        if matches!(
            payload,
            wasmparser::Payload::StartSection { .. } | wasmparser::Payload::ImportSection(_)
        ) {
            return false;
        }
    }
    let mut config = wasmi::Config::default();
    config
        .consume_fuel(true)
        .set_max_recursion_depth(256)
        .wasm_multi_memory(false);
    let engine = wasmi::Engine::new(&config);
    let Ok(module) = wasmi::Module::new(&engine, bytes) else {
        return false;
    };
    module.imports().next().is_none()
}
fn label(s: &str, n: usize) -> bool {
    !s.is_empty() && s.trim()==s && s.len()<=n && !s.chars().any(|c|c.is_control() || matches!(c,'\u{200b}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}'))
}
fn name(s: &str) -> bool {
    s.len() <= 64
        && s.split('.').all(|part| {
            part.starts_with(|c: char| c.is_ascii_alphabetic())
                && part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
                && !matches!(part, "prototype" | "constructor" | "__proto__")
        })
}
fn unique(xs: &[String], limit: usize) -> bool {
    xs.len() <= limit
        && xs.iter().all(|s| name(s))
        && xs.iter().collect::<BTreeSet<_>>().len() == xs.len()
}
fn options(xs: &[String], allowed: &[&str]) -> bool {
    !xs.is_empty() && unique(xs, allowed.len()) && xs.iter().all(|v| allowed.contains(&v.as_str()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Layer {
    role: String,
    version: String,
    kind: String,
    body: String,
    sha256: String,
    interface: u32,
    requires: BTreeMap<String, u32>,
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    imports: Vec<String>,
    #[serde(default)]
    secure: Vec<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    services: Vec<Value>,
    #[serde(default)]
    intents: Vec<Value>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Action {
    name: String,
    version: u32,
    layer: String,
    audience: Vec<String>,
    permission: String,
    side_effect: String,
    idempotent: bool,
    cancelable: bool,
    risk: String,
    input: BTreeMap<String, String>,
    output: BTreeMap<String, String>,
    errors: Vec<String>,
    timeout_ms: u32,
    max_calls: u32,
    cloud: Option<Value>,
}
fn fields(schema: &BTreeMap<String, String>) -> bool {
    schema.len() <= 32
        && schema.iter().all(|(k, t)| {
            name(k)
                && !k.contains('.')
                && matches!(
                    t.as_str(),
                    "string" | "integer" | "boolean" | "number" | "strings"
                )
        })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Privacy {
    #[serde(default)]
    purpose: String,
    #[serde(default)]
    contents: Vec<String>,
    #[serde(default)]
    revision: u32,
}

fn concrete(text: &str) -> bool {
    if !label(text, 240) || text.chars().count() < 3 {
        return false;
    }
    let lower = text.to_lowercase();
    let normalized: String = lower.chars().filter(|c| c.is_alphanumeric()).collect();
    !matches!(
        normalized.as_str(),
        "" | "个人信息"
            | "隐私数据"
            | "用户数据"
            | "用户信息"
            | "私人数据"
            | "用于优化体验"
            | "提高用户体验" | "优化用户体验" | "业务需要" | "功能需要" | "提供服务" | "用于测试"
            | "improveuserexperience" | "providebetterservice"
            | "优化体验"
            | "personaldata"
            | "private"
            | "privatedata"
            | "userdata"
            | "data"
            | "other"
            | "todo"
            | "tbd"
            | "测试数据"
    ) && !lower.contains("://")
        && !lower.contains('@')
        && !lower.contains("-----begin")
        && !lower.contains("bearer ")
        && !lower.contains("sk-")
        && !text
            .split(|c: char| !c.is_ascii_digit())
            .any(|s| s.len() >= 7)
        && (text.contains(' ') || !text.is_ascii())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Resource {
    id: String,
    kind: String,
    location: String,
    label: String,
    access: String,
    encrypted: bool,
    #[serde(default)]
    encryption: Option<String>,
    classification: String,
    privacy: Option<Privacy>,
    verification: Option<Value>,
    schema: Option<Value>,
}
impl Resource {
    fn validate(&self, has_cloud: bool) -> Res<()> {
        if let Some(mode) = &self.encryption {
            match mode.as_str() {
                "server" => require(self.encrypted)?,
                "server_password_wrapped" => {
                    require(self.encrypted)?;
                    if self.access == "function" || self.schema.is_some() {
                        return Err(Fault(403, "PASSWORD_WRAPPED_UNREADABLE"));
                    }
                }
                _ => return Err(MISSING),
            }
        }
        require(
            name(&self.id)
                && label(&self.label, 96)
                && matches!(self.kind.as_str(), "database" | "folder")
                && matches!(self.location.as_str(), "local" | "cloud")
                && matches!(self.access.as_str(), "owner" | "function")
                && (self.access != "function"
                    || (has_cloud && self.location == "cloud" && !self.encrypted)),
        )?;
        if !matches!(
            (self.classification.as_str(), &self.privacy),
            ("ordinary", None) | ("private", Some(_))
        ) {
            return Err(Fault(400, "PRIVACY_DESCRIPTION_REQUIRED"));
        }
        if let Some(policy) = &self.verification {
            require(self.kind=="database" && self.encrypted && self.location=="local"
                && self.access=="owner" && device_runtime::vault_rules::Guard::parse(policy).is_some())?;
        }
        if let Some(v) = &self.schema {
            require(self.kind == "database" && self.location == "cloud" && !self.encrypted)?;
            records::validate(v)?;
        }
        if let Some(p) = &self.privacy
            && (p.revision == 0
                || p.contents.is_empty()
                || p.contents.len() > 16
                || !concrete(&p.purpose) || p.purpose == self.label || p.purpose == self.id
                || p.contents.iter().collect::<BTreeSet<_>>().len() != p.contents.len()
                || p.contents
                    .iter()
                    .any(|s| !concrete(s) || s == &p.purpose || s == &self.label || s == &self.id))
        {
            return Err(Fault(400, "PRIVACY_DESCRIPTION_REQUIRED"));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WindowRule {
    platform: String,
    device: String,
    windows: Vec<String>,
    preferred: Option<String>,
    backend: Option<String>,
    input_any: Option<Vec<String>>,
    orientation: Option<Vec<String>>,
    min_width: Option<u32>,
    min_height: Option<u32>,
    preferred_width: Option<u32>,
    preferred_height: Option<u32>,
    required: Option<Vec<String>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Requirements {
    #[serde(default)]
    window_rules: Vec<WindowRule>,
    #[serde(default)]
    only_declared_hosts: bool,
    offline: Option<String>,
    local_state: Option<String>,
    #[serde(default)]
    temporary_state: bool,
    platforms: Vec<String>,
    devices: Vec<String>,
    windows: Vec<String>,
    orientation: Vec<String>,
    input_any: Vec<String>,
    min_width: u32,
    min_height: u32,
    preferred_width: u32,
    preferred_height: u32,
    required: Vec<String>,
    optional: Vec<String>,
    #[serde(rename = "memoryMiB")]
    memory_mib: u32,
}
impl Requirements {
    fn check(&self) -> Res<()> {
        let mut seen = BTreeSet::new();
        require(self.window_rules.len() <= 12
            && (!self.only_declared_hosts || !self.window_rules.is_empty()))?;
        for rule in &self.window_rules {
            let width = rule.preferred_width.unwrap_or(self.preferred_width);
            let height = rule.preferred_height.unwrap_or(self.preferred_height);
            require(
                self.platforms.contains(&rule.platform)
                    && self.devices.contains(&rule.device)
                    && seen.insert((&rule.platform, &rule.device, &rule.backend))
                    && rule.backend.as_deref().is_none_or(|kind|
                        rule.platform == "web" && matches!(kind, "browser" | "remote"))
                    && rule.input_any.as_ref().is_none_or(|inputs|
                        !inputs.is_empty() && unique(inputs, 3)
                        && inputs.iter().all(|x| self.input_any.contains(x)))
                    && rule.orientation.as_ref().is_none_or(|axes|
                        !axes.is_empty() && unique(axes, 2)
                        && axes.iter().all(|x| self.orientation.contains(x)))
                    && (1..=width).contains(&rule.min_width.unwrap_or(self.min_width))
                    && (1..=height).contains(&rule.min_height.unwrap_or(self.min_height))
                    && width <= 16384 && height <= 16384
                    && rule.required.as_ref().is_none_or(|caps|
                        unique(caps, 128) && caps.iter().all(|cap|
                            self.required.contains(cap) || self.optional.contains(cap)))
                    && options(&rule.windows, &["fullscreen", "split", "window"])
                    && rule.windows.iter().all(|w| {
                        self.windows.contains(w)
                            && (w != "window" || rule.device == "desktop")
                            && (w != "split" || rule.device != "phone")
                    })
                    && rule
                        .preferred
                        .as_ref()
                        .is_none_or(|p| rule.windows.contains(p)),
            )?;
        }
        require(
            self.offline
                .as_ref()
                .is_none_or(|value| matches!(value.as_str(), "online" | "verified" | "unlimited"))
                && options(&self.platforms, &["windows", "web", "android"])
                && options(&self.devices, &["desktop", "phone", "tablet"])
                && options(&self.windows, &["fullscreen", "split", "window"])
                && options(&self.orientation, &["landscape", "portrait"])
                && options(&self.input_any, &["touch", "pointer", "pen"])
                && (1..=self.preferred_width).contains(&self.min_width)
                && self.preferred_width <= 16384
                && (1..=self.preferred_height).contains(&self.min_height)
                && self.preferred_height <= 16384
                && unique(&self.required, 64)
                && unique(&self.optional, 64)
                && !self.required.iter().any(|s| self.optional.contains(s))
                && (1..=256).contains(&self.memory_mib),
        )
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Package {
    format: String,
    manifest_version: u32,
    sdk_version: String,
    protocol_version: i32,
    sdk: i32,
    version: String,
    default_frontend: Option<String>,
    layers: BTreeMap<String, Layer>,
    actions: Vec<Action>,
    resources: Vec<Resource>,
    #[serde(default)]
    data_migrations: Vec<Value>,
    #[serde(default)]
    connections:Vec<crate::network::Service>,
    #[serde(default)]
    notifications:Vec<crate::push::Category>,
    #[serde(default)]
    clipboard:Vec<crate::clipboard::Declaration>,
    #[serde(default)]
    members:Vec<crate::members::Declaration>,
    #[serde(default)]
    location:Vec<crate::location::Declaration>,
    #[serde(default)]
    capture:Vec<crate::capture::Declaration>,
    #[serde(default)]
    background: Vec<crate::background::Declaration>,
    requirements: Requirements,
}
impl Package {
    fn validate(&self, build_input: bool) -> Res<()> {
        require(
            self.format == FORMAT
                && self.sdk == crate::PROTOCOL
                && self.protocol_version == crate::PROTOCOL
                && self.manifest_version == crate::PROGRAM_MANIFEST as u32
                && self.version.len() <= 48
                && semver::Version::parse(&self.version).is_ok()
                && self.sdk_version.len() <= 128
                && semver::Version::parse(&self.sdk_version).is_ok()
                && (1..=10).contains(&self.layers.len())
                && self.actions.len() <= 64
                && self.resources.len() <= 32 && self.connections.len()<=16 && self.background.len()<=16 && self.notifications.len()<=12,
        )?;
        self.requirements.check()?;
        crate::hotel::studio_data::validate_rules(&self.data_migrations)?;
        let count = |role: &str| self.layers.values().filter(|l| l.role == role).count();
        require(
            count("cloud") <= 1
                && match &self.default_frontend {
                    Some(k) => self.layers.get(k).is_some_and(|l| l.role == "frontend"),
                    None => count("frontend") == 0,
                },
        )?;
        if self.requirements.temporary_state {
            let id = self.requirements.local_state.as_deref().ok_or(MISSING)?;
            require(self.requirements.offline.as_deref()==Some("online") &&
                self.resources.iter().filter(|r|r.location=="local").all(|r|
                    r.id == id && r.classification=="ordinary" && !r.encrypted))?;
        }
        if let Some(name) = &self.requirements.local_state {
            require(
                count("local") == 1
                    && self.resources.iter().any(|r| {
                        r.id == *name
                            && r.kind == "database"
                            && r.location == "local"
                            && r.access == "owner"
                            && !r.encrypted
                    }),
            )?;
        }
        for (key, layer) in &self.layers {
            require(
                name(key)
                    && matches!(layer.role.as_str(), "frontend" | "local" | "cloud")
                    && (layer.secure.is_empty() || (layer.role == "local"
                        && options(&layer.secure, &["read", "send", "media", "members"])
                        && layer.secure.iter().any(|s| matches!(s.as_str(), "read" | "send"))
                        && (!layer.secure.iter().any(|s| s=="members") || layer.secure.iter().any(|s| s=="send"))))
                    && layer.services.len() <= 64
                    && layer.intents.len() <= 64 && (layer.intents.is_empty() || layer.role == "local" && layer.kind != "js")
                    && layer.label.as_deref().is_none_or(|s| label(s, 96))
                    && layer.interface > 0
                    && layer.version.len() <= 48
                    && semver::Version::parse(&layer.version).is_ok()
                    && !layer.body.is_empty()
                    && layer.body.len() <= 512 * 1024,
            )?;
            let bytes = URL_SAFE_NO_PAD.decode(&layer.body).map_err(|_| MISSING)?;
            if digest(&bytes) != layer.sha256 {
                return Err(Fault(400, "LAYER_DIGEST_MISMATCH"));
            }
            let valid = match layer.kind.as_str() {
                "js" => std::str::from_utf8(&bytes).is_ok_and(|s| {
                    !s.contains('\0')
                        && !s.contains("sourceMappingURL")
                        && !s.contains("-----BEGIN PRIVATE KEY")
                }),
                "rust" if build_input => {
                    layer.role != "frontend"
                        && self.requirements.memory_mib <= 16
                        && crate::builder::rust::valid(&bytes)
                }
                "wasm" => {
                    layer.role != "frontend"
                        && self.requirements.memory_mib <= 16
                        && valid_wasm_structure(&bytes)
                }
                _ => false,
            };
            require(valid)?;
            for (target, version) in &layer.requires {
                let dest = self.layers.get(target).ok_or(Fault(400, "MISSING_LAYER"))?;
                if !matches!(
                    (layer.role.as_str(), dest.role.as_str()),
                    ("frontend", "local") | ("local", "cloud")
                ) || version != &dest.interface
                {
                    return Err(Fault(400, "LAYER_DEPENDENCY_DENIED"));
                }
            }
        }
        // A page open may replace public view state, never execute an action.
        // A separate compute module is usable only via its own scoped grant.
        let pages = self.actions.iter().any(|a| a.permission == "navigate" && a.audience == ["ai"]);
        if pages {
            require(
                count("frontend") == 1 && count("local") <= 1 && count("cloud") == 0
                && self.data_migrations.is_empty()
                && self.requirements.required.is_empty() && self.requirements.optional.is_empty()
                && self.layers.values().all(|l| l.services.is_empty() && l.requires.is_empty()
                    && l.allow.is_empty() && l.secure.is_empty() && l.imports.is_empty())
                && self.actions.iter().all(|a| a.audience == ["ai"] && a.cloud.is_none()
                    && a.risk == "low" && a.side_effect == "none"
                    && match a.permission.as_str() {
                        "navigate" => a.output.is_empty(),
                        "compute" => self.layers.get(&a.layer).is_some_and(|l| l.role == "local"),
                        _ => false,
                    })
            )?;
        }
        let mut names = BTreeSet::new();
        for a in &self.actions {
            require(
                name(&a.name)
                    && !a.name.starts_with("compute.") && !a.name.starts_with("dream.") && !a.name.starts_with("secure.") && !a.name.starts_with("net.") && !a.name.starts_with("notifications.") && !a.name.starts_with("capture.") && !a.name.starts_with("background.") && !a.name.starts_with("location.") && !a.name.starts_with("members.") && !a.name.starts_with("clipboard.") && !matches!(&*a.name, "records.request" | "content.request" | "env.getLimits")
                    && names.insert(&a.name)
                    && a.version > 0
                    && name(&a.permission)
                    && a.cloud.as_ref().is_none_or(Value::is_object)
                    && self.layers.get(&a.layer).is_some_and(|l|
                        if a.permission=="navigate" {
                            l.role=="frontend" && self.default_frontend.as_ref()==Some(&a.layer) &&
                            (a.audience==["dream"] || pages) && a.risk=="low" && a.side_effect=="none" &&
                            l.allow.is_empty() && l.secure.is_empty() && l.imports.is_empty() && l.requires.is_empty() &&
                            self.connections.is_empty() && self.notifications.is_empty() && self.location.is_empty() && self.capture.is_empty() && self.clipboard.is_empty() && self.members.is_empty() && (a.audience==["dream"] || self.resources.is_empty())
                        } else {l.role!="frontend"})
                    && options(&a.audience, &["ui", "ai", "dream", "local"])
                    && matches!(
                        a.side_effect.as_str(),
                        "none" | "write" | "device" | "external" | "payment"
                    )
                    && matches!(a.risk.as_str(), "low" | "medium" | "high")
                    && (a.side_effect != "payment"
                        || (a.risk == "high" && a.idempotent && !a.cancelable))
                    && fields(&a.input)
                    && fields(&a.output)
                    && unique(&a.errors, 32)
                    && (1..=30000).contains(&a.timeout_ms)
                    && (1..=100000).contains(&a.max_calls),
            )?;
        }
        for layer in self.layers.values() {
            require(unique(&layer.allow, 64) && unique(&layer.imports,16)
                && (layer.imports.is_empty() || (layer.role=="frontend" && !layer.imports.iter().any(|n|n.starts_with("dream.")))))?;
            for operation in &layer.allow {
                let action = self
                    .actions
                    .iter()
                    .find(|a| &a.name == operation)
                    .ok_or(MISSING)?;
                let reachable = layer.requires.contains_key(&action.layer)
                    || layer.requires.keys().any(|mid| {
                        self.layers.get(mid).is_some_and(|m| {
                            m.role == "local" && m.requires.contains_key(&action.layer)
                        })
                    });
                require(
                    layer.role == "frontend"
                        && action.audience.iter().any(|n| n == "ui")
                        && reachable,
                )?;
            }
        }
        let mut ids = BTreeSet::new();
        for r in &self.resources {
            require(ids.insert(&r.id))?;
            r.validate(count("cloud") > 0)?;
        }
        let has_local = count("local") >= 1;
        let needs_permission = count("cloud") > 0
            || !self.resources.is_empty()
            || !self.connections.is_empty()
            || !self.notifications.is_empty()
            || !self.clipboard.is_empty()
            || !self.members.is_empty()
            || !self.location.is_empty()
            || !self.capture.is_empty()
            || !self.background.is_empty()
            || !self.requirements.required.is_empty()
            || !self.requirements.optional.is_empty()
            || self
                .layers
                .values()
                .any(|l| !l.secure.is_empty() || !l.imports.is_empty())
            || self.actions.iter().any(|a| a.permission != "navigate");
        if needs_permission && !has_local {
            return Err(Fault(400, "LOCAL_BACKEND_REQUIRED"));
        }
        Ok(())
    }
}
// Validate the fixed JS constructor and signed rule data without running any
// guest code in the signing worker.
pub(crate) fn is_local_policy(manifest: &Value, id: &str, layer: &Value) -> bool {
    crate::device_runtime::business::policy(manifest, id, layer).is_ok()
}

pub(crate) fn resource_security(resource: &Value) -> Value {
    let mode = resource["encryption"].as_str().unwrap_or(if resource["encrypted"] == true {
        "server"
    } else {
        "none"
    });
    match mode {
        "server_password_wrapped" => json!({
            "encryption": "server_password_wrapped",
            "cloudFunctionReadable": false,
            "backupDecryptable": false,
        }),
        "server" => json!({
            "encryption": "server",
            "cloudFunctionReadable": false,
            "backupDecryptable": true,
        }),
        _ => json!({
            "encryption": "none",
            "cloudFunctionReadable": resource["access"] == "function",
            "backupDecryptable": true,
        }),
    }
}
pub(crate) fn features(manifest: &Value) -> Vec<&'static str> {
    let mut result = Vec::new();
    if manifest["layers"]
        .as_object()
        .is_some_and(|o| o.values().any(|l| l["role"] == "local"))
    {
        result.push("localCompute")
    }
    if manifest["actions"]
        .as_array()
        .is_some_and(|a| a.iter().any(|v| v["permission"] == "media.control"))
    {
        result.push("mediaPlayback")
    }
    if manifest["requirements"]["localState"].is_string() || manifest["resources"].as_array().is_some_and(|items|items.iter().any(|r|r["location"]=="local" && r["access"]=="owner")) {
        result.push("localState");
    }
    if manifest["resources"].as_array().is_some_and(|items| {
        items.iter().any(|r| {
            r["access"] == "owner" && (r["schema"].is_object() || (r["encrypted"] == true && r["kind"] == "database" && r["location"] == "cloud"))
        })
    }) {
        result.extend(["read", "write"]);
    }
    if uses_content(manifest) && !result.contains(&"read") {
        result.push("read");
    }
    result
}
pub(crate) fn uses_content(manifest: &Value) -> bool {
    manifest["requirements"]["required"]
        .as_array()
        .is_some_and(|caps| caps.iter().any(|c| c == "content.read"))
}
pub(crate) fn compile(bytes: &[u8]) -> Res<Value> {
    parse(bytes, false)
}
pub(crate) fn parse(bytes: &[u8], build_input: bool) -> Res<Value> {
    require(bytes.len() <= MAX)?;
    let pkg: Package = serde_json::from_slice(bytes).map_err(|_| MISSING)?;
    pkg.validate(build_input)?;
    // Do not let a null field silently select unprotected storage.
    let wire: Value=serde_json::from_slice(bytes).map_err(|_|MISSING)?;
    require(!wire["resources"].as_array().is_some_and(|rows|rows.iter().any(|r|r.get("verification")==Some(&Value::Null)||r.get("encryption")==Some(&Value::Null))))?;
    require(!wire["requirements"]["windowRules"].as_array().is_some_and(|rules|
        rules.iter().any(|rule| rule.as_object().is_none_or(|fields|
            fields.values().any(Value::is_null)))))?;
    let data = wire;
    require(serde_json::to_vec(&data).is_ok_and(|v| v.len() <= MAX))?;
    if build_input {
        // Validate the future cloud ABI declarations. This projection is
        // never returned, persisted, signed, or passed to the runtime.
        let mut preview = data.clone();
        for layer in preview["layers"]
            .as_object_mut()
            .ok_or(MISSING)?
            .values_mut()
        {
            if layer["kind"] == "rust" {
                layer["kind"] = json!("wasm");
            }
        }
        functions::validate(&preview)?;
    } else {
        functions::validate(&data)?;
    }
    crate::network::validate(&data)?;
    crate::push::validate(&data)?;
    crate::clipboard::validate(&data)?;
    crate::members::validate(&data)?;
    crate::device_runtime::module_calls::validate(&data).map_err(|_| Fault(400,"INVALID_MODULE_ACCESS"))?;
    crate::location::validate(&data)?;
    crate::capture::validate(&data)?;
    crate::background::validate(&data)?;
    Ok(data)
}
// A signature binds the hashes of *all* executable bodies. Keep private
// function code on the hotel. The device can recompute this digest from
// the public descriptors and rehash every body it actually receives.
pub(crate) fn package_digest(m: &Value) -> Res<String> {
    require(m["format"] == FORMAT)?;
    let mut meta = m.clone();
    for layer in meta["layers"].as_object_mut().ok_or(MISSING)?.values_mut() {
        layer.as_object_mut().ok_or(MISSING)?.remove("body");
    }
    Ok(digest(&serde_json::to_vec(&meta).map_err(|_| MISSING)?))
}
pub(crate) fn for_client(mut m: Value) -> Res<Value> {
    require(m["format"] == FORMAT)?;
    for layer in m["layers"].as_object_mut().ok_or(MISSING)?.values_mut() {
        if layer["role"] == "cloud" {
            layer.as_object_mut().ok_or(MISSING)?.remove("body");
        }
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn example() -> Value {
        let m = compile(include_bytes!("../fixtures/programs/manual/dream.json")).unwrap();
        let report: Value =
            serde_json::from_str(include_str!("../fixtures/programs/manual/dream.lock.json")).unwrap();
        assert_eq!(package_digest(&m).unwrap(), report["packageManifestDigest"]);
        m
    }
    fn check(m: &Value) -> Res<Value> {
        compile(&serde_json::to_vec(m).unwrap())
    }
    #[test]
    fn agent_pages_have_no_effects_or_frontend_link_to_the_local_computation() {
        let mut m = example();
        let radio = compile(include_bytes!("../fixtures/programs/radio/dream.json")).unwrap();
        m["layers"]["player"] = radio["layers"]["player"].clone();
        m["actions"] = json!([{
            "layer": "main", "permission": "navigate", "audience": ["ai"],
            "name": "report.show", "version": 1, "risk": "low", "sideEffect": "none",
            "input": {"day":"integer"}, "output": {}, "errors": [],
            "timeoutMs": 1000, "maxCalls": 5, "idempotent": true, "cancelable": true
        },radio["actions"][3]]);
        check(&m).unwrap();
        for (path, value) in [
            ("/actions/0/output", json!({"text":"string"})),
            ("/actions/0/audience", json!(["ai","dream"])),
            ("/actions/1/sideEffect", json!("write")),
            ("/layers/main/requires", json!({"player":1})),
        ] {
            let mut invalid = m.clone();
            *invalid.pointer_mut(path).unwrap() = value;
            assert!(check(&invalid).is_err());
        }
    }
    #[test]
    fn service_rules_are_checked_before_signing() {
        let mut m = compile(include_bytes!("../fixtures/programs/compass/dream.json")).unwrap();
        let services=&mut m["layers"]["compass"]["services"];
        services[0]["operation"]=json!("admin.configure");
        assert_eq!(check(&m).unwrap_err().1,"INVALID_MODULE_ACCESS");
    }
    #[test]
    fn independent_local_modules_are_signed_and_never_share_an_implicit_journal() {
        let mut m = compile(include_bytes!("../fixtures/programs/notes/dream.json")).unwrap();
        let pulse = compile(include_bytes!("../fixtures/programs/pulse/dream.json")).unwrap();
        m["layers"]["meter"] = pulse["layers"]["meter"].clone();
        m["layers"]["main"]["requires"]["meter"] = json!(1);
        m["layers"]["main"]["allow"].as_array_mut().unwrap().push(json!("meter.packet"));
        m["actions"].as_array_mut().unwrap().push(pulse["actions"][0].clone());
        assert!(check(&m).is_err());
        m["requirements"].as_object_mut().unwrap().remove("localState");
        m["resources"] = json!([]);
        m["capture"] = pulse["capture"].clone();
        let valid = check(&m).unwrap();
        assert_eq!(valid["layers"]["meter"]["sha256"], pulse["layers"]["meter"]["sha256"]);
        m["capture"][0]["processor"]["layer"] = json!("notebook");
        assert!(check(&m).is_err());
        m["capture"] = pulse["capture"].clone();
        m["layers"]["meter"]["body"] = m["layers"]["notebook"]["body"].clone();
        assert_eq!(check(&m).unwrap_err().1, "LAYER_DIGEST_MISMATCH");
    }
    #[test]
    fn owner_storage_project_requires_local_backend() {
        let mut package = compile(include_bytes!("../fixtures/programs/keepsake/dream.json")).unwrap();
        assert_eq!(features(&package), vec!["localCompute", "localState"]);
        package["layers"].as_object_mut().unwrap().remove("bridge");
        package["layers"]["main"]["requires"] = json!({});
        package["layers"]["large"]["requires"] = json!({});
        assert_eq!(check(&package).unwrap_err().1, "LOCAL_BACKEND_REQUIRED");
    }
    #[test]
    fn window_rules_are_restrictions_by_host_and_shape() {
        let mut m = example();
        let phone = json!({"platform":"android","device":"phone","windows":["fullscreen"]});
        let desk = json!({"platform":"windows","device":"desktop","windows":["window","split"],"preferred":"split"});
        m["requirements"]["windowRules"] = json!([phone, desk]);
        check(&m).unwrap();
        for invalid in [
            json!([phone, phone]),
            json!([{ "device":"tablet","platform":"web","windows":["window"]}]),
            json!([{"device":"phone","platform":"android","windows":["fullscreen"],"preferred":"split"}]),
        ] {
            m["requirements"]["windowRules"] = invalid;
            assert!(check(&m).is_err());
        }
        m["requirements"]["windowRules"] = json!([desk]);
        m["requirements"]["windows"] = json!(["fullscreen"]);
        assert!(check(&m).is_err());
    }
    #[test]
    fn host_requirements_are_strict_and_bound_to_the_declared_capabilities() {
        let mut m = compile(include_bytes!("../fixtures/programs/radio/dream.json")).unwrap();
        m["requirements"]["optional"] = json!(["fileRead"]);
        m["requirements"]["onlyDeclaredHosts"] = json!(true);
        assert!(check(&m).is_err());
        let phone = json!({"platform":"android","device":"phone","windows":["fullscreen"],
            "inputAny":["touch"],"orientation":["portrait"],"required":[]});
        let desk = json!({"platform":"windows","device":"desktop","windows":["fullscreen","split"],
            "preferred":"split","inputAny":["pointer"],"minWidth":480,"preferredWidth":860,
            "required":["fileRead"]});
        m["requirements"]["windowRules"] = json!([phone,desk]);
        check(&m).unwrap();
        for (key, bad) in [
            ("minWidth", json!(861)), ("minWidth", json!(null)),
            ("backend", json!("browser")), ("preferred", json!("window")),
            ("inputAny", json!([])), ("orientation", json!(["wide"])),
            ("required", json!(["other"])), ("required", json!(["fileRead","fileRead"])),
        ] {
            let mut invalid = m.clone();
            invalid["requirements"]["windowRules"][1][key] = bad;
            assert!(check(&invalid).is_err());
        }
    }

    #[test]
    fn verified_bytes_and_layer_boundary() {
        let mut m = example();
        m["layers"]["main"]["body"] = json!("YQ");
        assert_eq!(check(&m).unwrap_err().1, "LAYER_DIGEST_MISMATCH");
        let mut m = example();
        let mut local = m["layers"]["main"].clone();
        local["role"] = json!("local");
        local["requires"] = json!({"service":1});
        let mut cloud = m["layers"]["main"].clone();
        cloud["role"] = json!("cloud");
        m["layers"]["service"] = cloud;
        m["layers"]["main"]["requires"] = json!({"service":1});
        assert_eq!(check(&m).unwrap_err().1, "LAYER_DEPENDENCY_DENIED");
        m["layers"]["bridge"] = local;
        m["layers"]["main"]["requires"] = json!({"bridge":1});
        check(&m).unwrap();
        let client = for_client(m.clone()).unwrap();
        assert!(client["layers"]["service"].get("body").is_none());
        assert_eq!(
            package_digest(&m).unwrap(),
            package_digest(&client).unwrap()
        );
        assert_ne!(
            package_digest(&m).unwrap(),
            package_digest(&example()).unwrap()
        );
        m["layers"]["service"]["requires"] = json!({"main":1});
        assert!(check(&m).is_err());
        m["layers"]["service"]["requires"] = json!({});
        m["layers"]["main"]["requires"] = json!({"bridge":2});
        assert!(check(&m).is_err());
        m["layers"]["main"]["requires"] = json!({"no_handler":1});
        assert!(check(&m).is_err());
    }
    #[test]
    fn zero_permission_proxy_rejects_missing_local_and_frontend_secure() {
        let mut m = example();
        m["layers"]["main"]["secure"] = json!(["read"]);
        assert!(check(&m).is_err());
        let mut m = example();
        m["connections"] = json!([{"id":"api","protocol":"request","method":"GET","purpose":"读取公开天气信息","url":"https://example.test/api","layers":["main"],"providers":["developer"],"data":["公开编号"]}]);
        assert_eq!(check(&m).unwrap_err().1, "LOCAL_BACKEND_REQUIRED");
        let mut m = example();
        m["requirements"]["required"] = json!(["fileRead"]);
        assert_eq!(check(&m).unwrap_err().1, "LOCAL_BACKEND_REQUIRED");
    }
    #[test]
    fn password_wrapped_resource_rejects_cloud_functions_and_schema() {
        let mut m = example();
        let mut bridge = m["layers"]["main"].clone();
        bridge["role"] = json!("local");
        m["layers"]["bridge"] = bridge;
        m["layers"]["main"]["requires"] = json!({"bridge":1});
        m["resources"] = json!([{
            "id":"vault","kind":"database","location":"cloud","access":"owner",
            "classification":"private","label":"私密笔记","encrypted":true,
            "encryption":"server_password_wrapped",
            "privacy":{"revision":1,"purpose":"本人加密保存笔记","contents":["笔记正文"]}
        }]);
        check(&m).unwrap();
        assert_eq!(
            resource_security(&m["resources"][0]),
            json!({
                "encryption": "server_password_wrapped",
                "cloudFunctionReadable": false,
                "backupDecryptable": false,
            })
        );
        m["resources"][0]["encryption"] = json!(null);
        assert!(check(&m).is_err());
        m["resources"][0]["encryption"] = json!("plaintext");
        assert!(check(&m).is_err());
        m["resources"][0]["encryption"] = json!("server_password_wrapped");
        m["resources"][0]["encrypted"] = json!(false);
        assert!(check(&m).is_err());
        m["resources"][0]["encrypted"] = json!(true);
        m["resources"][0]["access"] = json!("function");
        assert_eq!(check(&m).unwrap_err().1, "PASSWORD_WRAPPED_UNREADABLE");
        m["resources"][0]["access"] = json!("owner");
        m["resources"][0]["schema"] = json!({"kv":true});
        assert_eq!(check(&m).unwrap_err().1, "PASSWORD_WRAPPED_UNREADABLE");
    }
    #[test]
    fn description_and_encryption_are_independent() {
        let mut m = example();
        let mut bridge = m["layers"]["main"].clone();
        bridge["role"] = json!("local");
        m["layers"]["bridge"] = bridge;
        m["layers"]["main"]["requires"] = json!({"bridge":1});
        for (location, kind) in [
            ("local", "database"),
            ("local", "folder"),
            ("cloud", "database"),
            ("cloud", "folder"),
        ] {
            for encrypted in [true, false] {
                m["resources"] = json!([{"id":"diary","kind":kind,"location":location,"access":"owner","classification":"private","label":"日记库","encrypted":encrypted}]);
                assert_eq!(check(&m).unwrap_err().1, "PRIVACY_DESCRIPTION_REQUIRED");
                m["resources"][0]["classification"] = json!("ordinary");
                check(&m).unwrap();
                m["resources"][0]["classification"] = json!("private");
                for contents in [
                    json!([]),
                    json!(["   "]),
                    json!(["个人信息"]),
                    json!(["用于优化体验"]),
                    json!(["topic_name"]),
                    json!(["日记库"]),
                    json!(["用户 数据"]),
                    json!(["???"]),
                    json!(["内容分类","内容分类"]),
                    json!(["用户邮箱test@example.invalid"]),
                    json!(["日记正文\u{2028}"] ),
                    json!(["本人查询日记"]),
                ] {
                    m["resources"][0]["privacy"] =
                        json!({"revision":1,"purpose":"本人查询日记","contents":contents});
                    assert_eq!(check(&m).unwrap_err().1, "PRIVACY_DESCRIPTION_REQUIRED");
                }
                m["resources"][0]["privacy"]["contents"] = json!(["日记正文", "记录日期"]);
                check(&m).unwrap();
                m["resources"][0]["classification"] = json!("ordinary");
                assert!(check(&m).is_err());
            }
        }
    }
    #[test]
    fn rejects_invalid_wasm_structure_imports_start_and_excess_memory_before_signing() {
        let base = compile(include_bytes!("../fixtures/programs/radio/dream.json")).unwrap();
        let mut over_mem = base.clone();
        over_mem["requirements"]["memoryMiB"] = json!(17);
        assert!(check(&over_mem).is_err());

        for bad_wasm in [
            b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0\x03\x02\x01\0\x08\x01\0\x0a\x04\x01\x02\0\x0b".as_slice(), // StartSection
            b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0\x02\x07\x01\x01m\x01f\0\0".as_slice(), // ImportSection
            b"\0asm\x01\0\0\0\xff\xff".as_slice(), // Corrupt section
        ] {
            let mut bad = base.clone();
            bad["layers"]["player"]["body"] = json!(URL_SAFE_NO_PAD.encode(bad_wasm));
            bad["layers"]["player"]["sha256"] = json!(digest(bad_wasm));
            assert!(check(&bad).is_err());
        }
    }
}
