use super::*;
use reqwest::{header::HeaderMap, Client};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::Deserializer;
use std::fmt;
use std::time::Instant;

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProbeOverrides {
    #[serde(default)]
    auth_origin: Option<String>,
    #[serde(default)]
    git_origin: Option<String>,
    #[serde(default)]
    oidc_issuer_url: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProbeCustomHeaders {
    #[serde(default)]
    platform: Option<Vec<CustomHeader>>,
    #[serde(default)]
    auth: Option<Vec<CustomHeader>>,
    #[serde(default)]
    git: Option<Vec<CustomHeader>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct InstanceProbeRequest {
    entry_url: String,
    #[serde(default)]
    overrides: Option<ProbeOverrides>,
    #[serde(default)]
    custom_headers: Option<ProbeCustomHeaders>,
    #[serde(default)]
    check_services: Option<bool>,
}

#[allow(dead_code)]
#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub(super) struct ServiceProbeStatus {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

#[allow(dead_code)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProbeCatalog {
    enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    root_public_key: Option<Pin>,
}

#[allow(dead_code)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProbeChecks {
    platform: ServiceProbeStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth: Option<ServiceProbeStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    git: Option<ServiceProbeStatus>,
}

#[allow(dead_code)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct InstanceProbeResult {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    instance_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovered_services: Option<Services>,
    #[serde(skip_serializing_if = "Option::is_none")]
    oidc_issuer_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_policy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    catalog: Option<ProbeCatalog>,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovered_custom_headers: Option<ServiceCustomHeaders>,
    checks: ProbeChecks,
}

// Rejects duplicate object keys at any nesting level while building a JSON
// value. serde_json's default Value parser silently keeps the last key.
struct UniqueJson(Value);

impl<'de> Deserialize<'de> for UniqueJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueVisitor;
        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = UniqueJson;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("JSON value without duplicate object keys")
            }
            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::Bool(value)))
            }
            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::from(value)))
            }
            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::from(value)))
            }
            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::from(value)))
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::String(value.to_owned())))
            }
            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::String(value)))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::Null))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueJson(Value::Null))
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                UniqueJson::deserialize(d)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element::<UniqueJson>()? {
                    items.push(item.0);
                }
                Ok(UniqueJson(Value::Array(items)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut object = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if object.contains_key(&key) {
                        return Err(de::Error::custom("duplicate object key"));
                    }
                    let value = map.next_value::<UniqueJson>()?;
                    object.insert(key, value.0);
                }
                Ok(UniqueJson(Value::Object(object)))
            }
        }
        deserializer.deserialize_any(UniqueVisitor)
    }
}

fn parse_json_unique(body: &[u8]) -> Result<Value, ()> {
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let value = UniqueJson::deserialize(&mut deserializer).map_err(|_| ())?;
    deserializer.end().map_err(|_| ())?;
    Ok(value.0)
}

struct ProbeHttp {
    status: reqwest::StatusCode,
    body: Vec<u8>,
    latency_ms: u64,
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().min(u64::MAX as u128) as u64
}

fn status(
    state: &'static str,
    http_status: Option<u16>,
    latency_ms: Option<u64>,
    message: Option<&str>,
) -> ServiceProbeStatus {
    ServiceProbeStatus {
        status: state,
        http_status,
        latency_ms,
        message: message.map(str::to_owned),
    }
}

fn has_tls_source(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(err);
    while let Some(error) = current {
        if error.downcast_ref::<rustls::Error>().is_some() {
            return true;
        }
        let text = error.to_string().to_ascii_lowercase();
        if text.contains("tls")
            || text.contains("ssl")
            || text.contains("certificate")
            || text.contains("handshake")
            || text.contains("invalid peer")
        {
            return true;
        }
        current = std::error::Error::source(error);
    }
    false
}

fn classify_error(err: &reqwest::Error) -> &'static str {
    if err.is_timeout() {
        "timeout"
    } else if has_tls_source(err) {
        "tls_error"
    } else {
        "network_unreachable"
    }
}

fn error_message(state: &str) -> &'static str {
    match state {
        "timeout" => "请求超时，探测已中止",
        "tls_error" => "TLS 握手或证书校验失败",
        _ => "无法连接到目标服务",
    }
}

fn headers_contain_token(headers: &HeaderMap, token: &str) -> bool {
    let needle = token.as_bytes();
    if needle.is_empty() {
        return false;
    }
    headers.iter().any(|(name, value)| {
        name.as_str().as_bytes().windows(needle.len()).any(|w| w == needle)
            || value
                .as_bytes()
                .windows(needle.len())
                .any(|w| w == needle)
    })
}

async fn probe_get(
    client: &Client,
    url: Url,
    headers: &[CustomHeader],
    stop: &mut watch::Receiver<bool>,
    max_body: usize,
    native_client: bool,
    session_token: Option<&str>,
) -> Res<Result<ProbeHttp, ServiceProbeStatus>> {
    let started = Instant::now();
    let mut req = client.get(url);
    if native_client {
        req = req.header("X-Daydream-Client", "native-rust/2");
    }
    for header in headers {
        req = req.header(header.name.as_str(), header.value.as_str());
    }
    let sent = tokio::select! {
        biased;
        _ = stop.changed() => return Err(CHANGED),
        r = req.send() => r,
    };
    let response = match sent {
        Ok(response) => response,
        Err(err) => {
            let latency = elapsed_ms(started);
            let state = classify_error(&err);
            return Ok(Err(status(
                state,
                None,
                Some(latency),
                Some(error_message(state)),
            )));
        }
    };
    let status_code = response.status();
    if status_code.is_redirection() {
        return Ok(Err(status(
            "gateway_rejected",
            Some(status_code.as_u16()),
            Some(elapsed_ms(started)),
            Some("上游返回了重定向响应"),
        )));
    }
    if !status_code.is_success() {
        return Ok(Err(status(
            "gateway_rejected",
            Some(status_code.as_u16()),
            Some(elapsed_ms(started)),
            Some("上游服务拒绝了探测请求"),
        )));
    }
    if let Some(token) = session_token.filter(|token| !token.is_empty()) {
        if headers_contain_token(response.headers(), token) {
            return Ok(Err(status(
                "invalid_payload",
                Some(status_code.as_u16()),
                Some(elapsed_ms(started)),
                Some("响应头包含会话令牌，已拒绝"),
            )));
        }
    }
    if response
        .content_length()
        .is_some_and(|len| len > max_body as u64)
    {
        return Ok(Err(status(
            "invalid_payload",
            Some(status_code.as_u16()),
            Some(elapsed_ms(started)),
            Some("探测响应超出体积上限"),
        )));
    }
    let mut response = response;
    let mut body = Vec::new();
    loop {
        let next = tokio::select! {
            biased;
            _ = stop.changed() => return Err(CHANGED),
            r = response.chunk() => r,
        };
        match next {
            Ok(Some(chunk)) => {
                if chunk.len() > max_body.saturating_sub(body.len()) {
                    return Ok(Err(status(
                        "invalid_payload",
                        Some(status_code.as_u16()),
                        Some(elapsed_ms(started)),
                        Some("探测响应超出体积上限"),
                    )));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(err) => {
                let latency = elapsed_ms(started);
                let state = classify_error(&err);
                return Ok(Err(status(
                    state,
                    Some(status_code.as_u16()),
                    Some(latency),
                    Some(error_message(state)),
                )));
            }
        }
    }
    let latency = elapsed_ms(started);
    if let Some(token) = session_token.filter(|token| !token.is_empty()) {
        if body
            .windows(token.len())
            .any(|window| window == token.as_bytes())
        {
            return Ok(Err(status(
                "invalid_payload",
                Some(status_code.as_u16()),
                Some(latency),
                Some("响应体包含会话令牌，已拒绝"),
            )));
        }
    }
    Ok(Ok(ProbeHttp {
        status: status_code,
        body,
        latency_ms: latency,
    }))
}

struct ParsedPlatform {
    instance_id: String,
    services: Services,
    oidc_issuer_url: String,
    registration_policy: Option<String>,
    catalog: Option<ProbeCatalog>,
    custom_headers: Option<ServiceCustomHeaders>,
}

struct ProbedService {
    status: ServiceProbeStatus,
    verified: Option<VerifiedGroup>,
}

fn invalid_payload(latency: u64, http_status: u16, message: &str) -> ServiceProbeStatus {
    status(
        "invalid_payload",
        Some(http_status),
        Some(latency),
        Some(message),
    )
}

fn parse_platform(body: &[u8], latency: u64, http_status: u16) -> Result<ParsedPlatform, ServiceProbeStatus> {
    let invalid = |message: &str| invalid_payload(latency, http_status, message);
    let value: Value = parse_json_unique(body).map_err(|_| invalid("平台响应不是有效的 JSON"))?;
    if value.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(invalid("平台响应未确认探测成功"));
    }
    let data = value
        .get("data")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("平台响应缺少 data 对象"))?;
    if data.keys().any(|key| {
        !matches!(
            key.as_str(),
            "instanceId"
                | "services"
                | "oidcIssuerUrl"
                | "registrationPolicy"
                | "catalog"
                | "customHeaders"
        )
    }) {
        return Err(invalid("平台响应 data 包含未知字段"));
    }
    let instance_id = data
        .get("instanceId")
        .and_then(Value::as_str)
        .filter(|value| identifier(value))
        .ok_or_else(|| invalid("平台响应中的实例标识无效"))?
        .to_owned();
    let services: Services = serde_json::from_value(
        data.get("services")
            .cloned()
            .ok_or_else(|| invalid("平台响应缺少 services"))?,
    )
    .map_err(|_| invalid("平台响应中的服务配置无效"))?;
    transport::base_url(&services.platform_origin).map_err(|_| invalid("平台服务地址无效"))?;
    transport::base_url(&services.git_origin).map_err(|_| invalid("Git 服务地址无效"))?;
    transport::base_url(&services.auth_origin).map_err(|_| invalid("认证服务地址无效"))?;
    let oidc_issuer_url = data
        .get("oidcIssuerUrl")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && !value.chars().any(char::is_control))
        .ok_or_else(|| invalid("平台响应中的 OIDC 签发者无效"))?
        .to_owned();
    transport::base_url(&oidc_issuer_url).map_err(|_| invalid("OIDC 签发者地址无效"))?;
    let registration_policy = match data.get("registrationPolicy") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_str()
                .filter(|text| text.len() <= 128 && !text.chars().any(char::is_control))
                .ok_or_else(|| invalid("注册策略字段无效"))?
                .to_owned(),
        ),
    };
    let catalog = match data.get("catalog") {
        None | Some(Value::Null) => None,
        Some(raw) => {
            let object = raw
                .as_object()
                .ok_or_else(|| invalid("目录信息格式无效"))?;
            if object
                .keys()
                .any(|key| key != "enabled" && key != "rootPublicKey")
            {
                return Err(invalid("目录信息包含未知字段"));
            }
            let enabled = object
                .get("enabled")
                .and_then(Value::as_bool)
                .ok_or_else(|| invalid("目录启用状态无效"))?;
            let root_public_key = match object.get("rootPublicKey") {
                None | Some(Value::Null) => None,
                Some(raw) => {
                    let pin: Pin =
                        serde_json::from_value(raw.clone()).map_err(|_| invalid("目录根公钥格式无效"))?;
                    pin.validate()
                        .map_err(|_| invalid("目录根公钥校验失败"))?;
                    Some(pin)
                }
            };
            Some(ProbeCatalog {
                enabled,
                root_public_key,
            })
        }
    };
    let custom_headers = parse_discovered_custom_headers(data, &invalid)?;
    Ok(ParsedPlatform {
        instance_id,
        services,
        oidc_issuer_url,
        registration_policy,
        catalog,
        custom_headers,
    })
}

fn parse_discovered_custom_headers(
    data: &serde_json::Map<String, Value>,
    invalid: &dyn Fn(&str) -> ServiceProbeStatus,
) -> Result<Option<ServiceCustomHeaders>, ServiceProbeStatus> {
    let Some(raw) = data.get("customHeaders") else {
        return Ok(None);
    };
    let object = raw
        .as_object()
        .ok_or_else(|| invalid("平台响应中的自定义请求头配置无效"))?;
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "platform" | "auth" | "git"))
    {
        return Err(invalid("平台响应中的自定义请求头包含未知分组"));
    }
    let group = |name: &str| -> Result<Vec<CustomHeader>, ServiceProbeStatus> {
        let Some(raw) = object.get(name) else {
            return Ok(Vec::new());
        };
        let array = raw
            .as_array()
            .ok_or_else(|| invalid("平台响应中的自定义请求头分组无效"))?;
        let mut headers = Vec::with_capacity(array.len());
        for item in array {
            let entry = item
                .as_object()
                .ok_or_else(|| invalid("平台响应中的自定义请求头项无效"))?;
            if entry.len() != 2 || !entry.contains_key("name") || !entry.contains_key("value") {
                return Err(invalid("平台响应中的自定义请求头项无效"));
            }
            let name = entry
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid("平台响应中的自定义请求头名称无效"))?;
            let value = entry
                .get("value")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid("平台响应中的自定义请求头值无效"))?;
            headers.push(CustomHeader {
                name: name.to_owned(),
                value: value.to_owned(),
            });
        }
        transport::valid_custom_headers(&headers)
            .map_err(|_| invalid("平台响应中的自定义请求头无效"))
    };
    Ok(Some(ServiceCustomHeaders {
        platform: group("platform")?,
        auth: group("auth")?,
        git: group("git")?,
    }))
}

async fn probe_auth(
    client: &Client,
    entry_url: &str,
    parsed: &ParsedPlatform,
    overrides: &ProbeOverrides,
    headers: &[CustomHeader],
    stop: &mut watch::Receiver<bool>,
    session_token: Option<&str>,
) -> Res<ProbedService> {
    let entry = transport::base_url(entry_url)?;
    let raw_issuer = overrides
        .oidc_issuer_url
        .as_deref()
        .unwrap_or(&parsed.oidc_issuer_url);
    let issuer_text = if raw_issuer.ends_with('/') {
        raw_issuer.to_owned()
    } else {
        format!("{raw_issuer}/")
    };
    let issuer = match transport::base_url(&issuer_text) {
        Ok(url) => url,
        Err(_) => {
            return Ok(ProbedService {
                status: status("invalid_payload", None, None, Some("认证签发者 URL 无效")),
                verified: None,
            })
        }
    };
    // An issuer override only points at discovery metadata; it never grants
    // origin-override probing rights for the auth service itself.
    let explicit = overrides.auth_origin.is_some();
    let target = if let Some(auth_origin) = overrides.auth_origin.as_deref() {
        let path = format!("{}.well-known/openid-configuration", issuer.path());
        match transport::route(auth_origin, &path) {
            Ok(url) => url,
            Err(_) => {
                return Ok(ProbedService {
                    status: status(
                        "invalid_payload",
                        None,
                        None,
                        Some("认证服务覆盖地址无效"),
                    ),
                    verified: None,
                })
            }
        }
    } else {
        match issuer.join(".well-known/openid-configuration") {
            Ok(url) => url,
            Err(_) => {
                return Ok(ProbedService {
                    status: status("invalid_payload", None, None, Some("认证发现地址无效")),
                    verified: None,
                })
            }
        }
    };
    let target_origin = target.origin().ascii_serialization();
    let entry_origin = entry.origin().ascii_serialization();
    let discovered_origin = canonical_origin(&parsed.services.auth_origin)?;
    if !explicit && target_origin != entry_origin {
        return Ok(ProbedService {
            status: status(
                "unprobed_external_origin",
                None,
                None,
                Some("认证服务位于外部源，未自动发起探测"),
            ),
            verified: None,
        });
    }
    let eligible = target_origin == entry_origin
        || (explicit && target_origin == discovered_origin);
    let discovered: &[CustomHeader] = if eligible && target_origin == discovered_origin {
        parsed
            .custom_headers
            .as_ref()
            .map(|headers| headers.auth.as_slice())
            .unwrap_or(&[])
    } else {
        &[]
    };
    let manual_names: Vec<String> = headers
        .iter()
        .map(|header| header.name.to_ascii_lowercase())
        .collect();
    let sent_discovered: Vec<CustomHeader> = discovered
        .iter()
        .filter(|header| !manual_names.contains(&header.name.to_ascii_lowercase()))
        .cloned()
        .collect();
    let merged = transport::merge_custom_headers(headers, discovered)?;
    let fetched = match probe_get(
        client,
        target,
        &merged,
        stop,
        256 * 1024,
        false,
        session_token,
    )
    .await?
    {
        Ok(value) => value,
        Err(failure) => {
            return Ok(ProbedService {
                status: failure,
                verified: None,
            })
        }
    };
    let code = fetched.status.as_u16();
    let value: Value = match serde_json::from_slice(&fetched.body) {
        Ok(value @ Value::Object(_)) => value,
        _ => {
            return Ok(ProbedService {
                status: invalid_payload(fetched.latency_ms, code, "认证发现响应不是有效的 JSON 对象"),
                verified: None,
            })
        }
    };
    if !value
        .get("issuer")
        .and_then(Value::as_str)
        .is_some_and(|issuer| !issuer.is_empty())
    {
        return Ok(ProbedService {
            status: invalid_payload(
                fetched.latency_ms,
                code,
                "认证发现响应缺少有效的签发者字段",
            ),
            verified: None,
        });
    }
    Ok(ProbedService {
        status: ServiceProbeStatus {
            status: "ok",
            http_status: Some(code),
            latency_ms: Some(fetched.latency_ms),
            message: None,
        },
        verified: eligible.then(|| VerifiedGroup {
            origin: target_origin,
            headers: sent_discovered,
        }),
    })
}

async fn probe_git(
    client: &Client,
    entry_url: &str,
    parsed: &ParsedPlatform,
    overrides: &ProbeOverrides,
    headers: &[CustomHeader],
    stop: &mut watch::Receiver<bool>,
    session_token: Option<&str>,
) -> Res<ProbedService> {
    let entry = transport::base_url(entry_url)?;
    let (raw, explicit) = match overrides.git_origin.as_deref() {
        Some(value) => (value, true),
        None => (parsed.services.git_origin.as_str(), false),
    };
    let git_url = match transport::base_url(raw) {
        Ok(url) => url,
        Err(_) => {
            return Ok(ProbedService {
                status: status("invalid_payload", None, None, Some("Git 服务地址无效")),
                verified: None,
            })
        }
    };
    let target = match transport::route(raw, "/") {
        Ok(url) => url,
        Err(_) => {
            return Ok(ProbedService {
                status: status("invalid_payload", None, None, Some("Git 服务探测地址无效")),
                verified: None,
            })
        }
    };
    let target_origin = target.origin().ascii_serialization();
    let entry_origin = entry.origin().ascii_serialization();
    let discovered_origin = canonical_origin(&parsed.services.git_origin)?;
    if !explicit && target_origin != entry_origin {
        return Ok(ProbedService {
            status: status(
                "unprobed_external_origin",
                None,
                None,
                Some("Git 服务位于外部源，未自动发起探测"),
            ),
            verified: None,
        });
    }
    // `git_url` is the discovered origin for eligibility purposes.
    let eligible = target_origin == entry_origin
        || (explicit && canonical_origin(git_url.as_str())? == discovered_origin);
    let discovered: &[CustomHeader] = if eligible && target_origin == discovered_origin {
        parsed
            .custom_headers
            .as_ref()
            .map(|headers| headers.git.as_slice())
            .unwrap_or(&[])
    } else {
        &[]
    };
    let manual_names: Vec<String> = headers
        .iter()
        .map(|header| header.name.to_ascii_lowercase())
        .collect();
    let sent_discovered: Vec<CustomHeader> = discovered
        .iter()
        .filter(|header| !manual_names.contains(&header.name.to_ascii_lowercase()))
        .cloned()
        .collect();
    let merged = transport::merge_custom_headers(headers, discovered)?;
    let fetched = match probe_get(
        client,
        target,
        &merged,
        stop,
        256 * 1024,
        false,
        session_token,
    )
    .await?
    {
        Ok(value) => value,
        Err(failure) => {
            return Ok(ProbedService {
                status: failure,
                verified: None,
            })
        }
    };
    Ok(ProbedService {
        status: ServiceProbeStatus {
            status: "ok",
            http_status: Some(fetched.status.as_u16()),
            latency_ms: Some(fetched.latency_ms),
            message: None,
        },
        verified: eligible.then(|| VerifiedGroup {
            origin: target_origin,
            headers: sent_discovered,
        }),
    })
}

impl Host {
    pub(super) async fn probe_instance(
        &self,
        g: u64,
        req: InstanceProbeRequest,
    ) -> Res<InstanceProbeResult> {
        let InstanceProbeRequest {
            entry_url,
            overrides,
            custom_headers,
            check_services,
        } = req;
        transport::base_url(&entry_url)?;
        let platform_headers = transport::valid_custom_headers(
            custom_headers
                .as_ref()
                .and_then(|headers| headers.platform.as_deref())
                .unwrap_or(&[]),
        )?;
        let auth_headers = transport::valid_custom_headers(
            custom_headers
                .as_ref()
                .and_then(|headers| headers.auth.as_deref())
                .unwrap_or(&[]),
        )?;
        let git_headers = transport::valid_custom_headers(
            custom_headers
                .as_ref()
                .and_then(|headers| headers.git.as_deref())
                .unwrap_or(&[]),
        )?;
        let (mut stop, session_token) = {
            let s = self.at(g)?;
            (
                s.stop.subscribe(),
                s.session.as_ref().map(|session| session.token.clone()),
            )
        };
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|_| NET)?;
        let platform_url = transport::route(&entry_url, "/api/v1/auth/instance")?;
        let fetched = match probe_get(
            &client,
            platform_url,
            &platform_headers,
            &mut stop,
            256 * 1024,
            true,
            session_token.as_deref(),
        )
        .await?
        {
            Ok(value) => value,
            Err(failure) => {
                return Ok(InstanceProbeResult {
                    ok: false,
                    instance_id: None,
                    discovered_services: None,
                    oidc_issuer_url: None,
                    registration_policy: None,
                    catalog: None,
                    discovered_custom_headers: None,
                    checks: ProbeChecks {
                        platform: failure,
                        auth: None,
                        git: None,
                    },
                })
            }
        };
        let code = fetched.status.as_u16();
        let parsed = match parse_platform(&fetched.body, fetched.latency_ms, code) {
            Ok(parsed) => parsed,
            Err(failure) => {
                return Ok(InstanceProbeResult {
                    ok: false,
                    instance_id: None,
                    discovered_services: None,
                    oidc_issuer_url: None,
                    registration_policy: None,
                    catalog: None,
                    discovered_custom_headers: None,
                    checks: ProbeChecks {
                        platform: failure,
                        auth: None,
                        git: None,
                    },
                })
            }
        };
        let platform_status = ServiceProbeStatus {
            status: "ok",
            http_status: Some(code),
            latency_ms: Some(fetched.latency_ms),
            message: None,
        };
        let mut auth_status = None;
        let mut git_status = None;
        let mut auth_verified = None;
        let mut git_verified = None;
        if check_services.unwrap_or(false) {
            let overrides = overrides.unwrap_or_default();
            let auth = probe_auth(
                    &client,
                    &entry_url,
                    &parsed,
                    &overrides,
                    &auth_headers,
                    &mut stop,
                    session_token.as_deref(),
                )
                .await?;
            auth_status = Some(auth.status);
            auth_verified = auth.verified;
            let git = probe_git(
                    &client,
                    &entry_url,
                    &parsed,
                    &overrides,
                    &git_headers,
                    &mut stop,
                    session_token.as_deref(),
                )
                .await?;
            git_status = Some(git.status);
            git_verified = git.verified;
        }
        let entry_origin = canonical_origin(&entry_url)?;
        let platform_origin = canonical_origin(&parsed.services.platform_origin)?;
        let binding = binding_key(
            &parsed.instance_id,
            &parsed.services,
            &parsed.oidc_issuer_url,
        );
        let mut record = self.discoveries_for(g, &binding)?;
        if check_services.unwrap_or(false) {
            if let Some(verified) = auth_verified {
                record.auth = Some(verified);
            }
            if let Some(verified) = git_verified {
                record.git = Some(verified);
            }
        }
        if platform_origin == entry_origin {
            record.platform = Some(VerifiedGroup {
                origin: entry_origin,
                headers: parsed
                    .custom_headers
                    .as_ref()
                    .map(|headers| headers.platform.clone())
                    .unwrap_or_default(),
            });
        }
        self.record_verified_services(g, &binding, record)?;
        drop(self.at(g)?);
        Ok(InstanceProbeResult {
            ok: true,
            instance_id: Some(parsed.instance_id),
            discovered_services: Some(parsed.services),
            oidc_issuer_url: Some(parsed.oidc_issuer_url),
            registration_policy: parsed.registration_policy,
            catalog: parsed.catalog,
            discovered_custom_headers: parsed.custom_headers,
            checks: ProbeChecks {
                platform: platform_status,
                auth: auth_status,
                git: git_status,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"{"ok":true,"data":{"instanceId":"one","services":{"platformOrigin":"https://app.example.test","gitOrigin":"https://app.example.test","authOrigin":"https://app.example.test"},"oidcIssuerUrl":"https://app.example.test/auth/v1/"}}"#;

    fn parse_error(body: &str) -> &'static str {
        match parse_platform(body.as_bytes(), 1, 200) {
            Ok(_) => panic!("expected invalid platform payload"),
            Err(status) => status.status,
        }
    }

    fn with_data_extra(extra: &str) -> String {
        BASE.replacen(
            r#""instanceId":"one""#,
            &format!(r#""instanceId":"one",{extra}"#),
            1,
        )
    }

    fn with_headers(custom_headers: &str) -> String {
        BASE.replacen(
            r#""oidcIssuerUrl""#,
            &format!(r#""customHeaders":{custom_headers},"oidcIssuerUrl""#),
            1,
        )
    }

    #[test]
    fn platform_payload_is_strict_but_tolerates_future_top_level_fields() {
        assert!(parse_platform(BASE.as_bytes(), 1, 200).is_ok());
        let future_top = BASE.replacen(
            r#"{"ok":true,"data""#,
            r#"{"ok":true,"futureField":1,"data""#,
            1,
        );
        assert!(parse_platform(future_top.as_bytes(), 1, 200).is_ok());
        assert_eq!(
            parse_error(&with_data_extra(r#""echo":"test-canary""#)),
            "invalid_payload"
        );
        assert_eq!(
            parse_error(&BASE.replacen(
                r#""instanceId":"one""#,
                r#""instanceId":"one","instanceId":"one""#,
                1,
            )),
            "invalid_payload"
        );
        assert_eq!(
            parse_error(&BASE.replacen(
                r#""authOrigin":"https://app.example.test""#,
                r#""authOrigin":"https://app.example.test","extra":"https://app.example.test""#,
                1,
            )),
            "invalid_payload"
        );
    }

    #[test]
    fn discovered_custom_headers_are_strict_and_normalized() {
        let valid = with_headers(
            r#"{"platform":[{"name":" X-Test ","value":"\tv\t"}]}"#,
        );
        let parsed = parse_platform(valid.as_bytes(), 1, 200).unwrap();
        let headers = parsed.custom_headers.unwrap().platform;
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].name, "X-Test");
        assert_eq!(headers[0].value, "v");

        for invalid in [
            r#"{"other":[]}"#,
            r#"{"platform":null}"#,
            r#"{"platform":{}}"#,
            r#"{"platform":[{"name":"X","value":"v","extra":"x"}]}"#,
            r#"{"platform":[{"name":"X","name":"Y","value":"v"}]}"#,
            r#"{"platform":[{"name":"X"}]}"#,
            r#"{"platform":[{"name":"X","value":"bad\u0001"}]}"#,
            r#"{"platform":[{"name":"Bad Name","value":"v"}]}"#,
        ] {
            assert_eq!(
                parse_error(&with_headers(invalid)),
                "invalid_payload",
                "{invalid}"
            );
        }
    }
}
