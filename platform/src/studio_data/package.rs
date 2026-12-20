use super::*;
use serde::{Deserialize, Serialize};
use std::io::Cursor;
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Document {
    format: String,
    pub schema: i32,
    pub records: Vec<Record>,
    #[serde(default)]
    pub files: Vec<Attachment>,
    #[serde(default)]
    manifest: Option<Value>,
}
#[derive(Deserialize, Serialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub id: String,
    pub data: BTreeMap<String, Value>,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<Uuid>,
}
#[derive(Deserialize, Serialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Attachment {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub bytes: usize,
    pub sha256: String,
    #[serde(default)]
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail: Option<String>,
}
pub(super) fn identifier(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 100
        && k != "."
        && k != ".."
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
fn attribute(k: &str) -> bool {
    let norm = k.to_ascii_lowercase().replace('_', "");
    identifier(k)
        && k.len() <= 64
        && k.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        && ![
            "token",
            "role",
            "password",
            "passwd",
            "secret",
            "credential",
            "privatekey",
            "apikey",
            "permission",
            "cookie",
            "authorization",
            "prototype",
            "constructor",
            "sessionid",
            "accesskey",
            "authkey",
        ]
        .iter()
        .any(|x| norm.contains(x))
}
fn scalar(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(_) => true,
        Value::String(s) => {
            s.len() <= 16_384
                && !s.contains('\0')
                && !s.contains("PRIVATE KEY")
                && !s.starts_with("Bearer ")
        }
        Value::Number(n) => n
            .as_f64()
            .is_some_and(|x| x.is_finite() && x.abs() <= 9_007_199_254_740_991.0),
        _ => false,
    }
}
impl Record {
    pub fn check(&self) -> Res<()> {
        if !identifier(&self.id)
            || self.data.is_empty()
            || self.data.len() > 64
            || self.files.len() > 64
            || self.files.iter().collect::<BTreeSet<_>>().len() != self.files.len()
            || self.data.iter().any(|(k, v)| !attribute(k) || !scalar(v))
            || serde_json::to_vec(self).map_err(|_| BAD)?.len() > 22 * 1024
        {
            return Err(BAD);
        }
        Ok(())
    }
}
impl Attachment {
    pub fn body(&self) -> Res<Vec<u8>> {
        if !identifier(&self.id)
            || self.name.trim().is_empty()
            || self.name.len() > 255
            || self.name.contains(['/', '\\', ':'])
            || self.name.chars().any(char::is_control)
            || !matches!(
                &*self.kind,
                "image/png"
                    | "image/jpeg"
                    | "image/webp"
                    | "text/plain"
                    | "application/pdf"
                    | "application/octet-stream"
            )
            || !(1..=8 * 1024 * 1024).contains(&self.bytes)
        {
            return Err(BAD);
        }
        let bytes = STANDARD.decode(&self.content).map_err(|_| BAD)?;
        if bytes.len() != self.bytes
            || digest(&bytes) != self.sha256
            || (self.kind == "text/plain" && std::str::from_utf8(&bytes).is_err())
            || (self.kind == "application/pdf" && !bytes.starts_with(b"%PDF-"))
        {
            return Err(BAD);
        }
        Ok(bytes)
    }
    pub async fn check(&mut self) -> Res<()> {
        let b = self.body()?;
        let thumb = if self.kind.starts_with("image/") {
            let fmt = image::ImageFormat::from_mime_type(&self.kind).ok_or(BAD)?;
            Some(
                tokio::task::spawn_blocking(move || -> Res<String> {
                    let mut reader = image::ImageReader::with_format(Cursor::new(b), fmt);
                    let mut limits = image::Limits::default();
                    limits.max_alloc = Some(64 * 1024 * 1024);
                    limits.max_image_width = Some(4096);
                    limits.max_image_height = Some(4096);
                    reader.limits(limits);
                    let small = reader
                        .decode()
                        .map_err(|_| BAD)?
                        .thumbnail(160, 160)
                        .to_rgb8();
                    let mut buf = vec![];
                    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut buf, 78)
                        .encode_image(&small)
                        .map_err(|_| BAD)?;
                    Ok(STANDARD.encode(buf))
                })
                .await
                .map_err(|_| BAD)??,
            )
        } else {
            None
        };
        if self.thumbnail.is_some() && self.thumbnail != thumb {
            return Err(BAD);
        }
        self.thumbnail = thumb;
        Ok(())
    }
}
impl Document {
    pub fn check(&self) -> Res<()> {
        if self.format != "daydream.source/1"
            || self.records.len() > 5000
            || self.files.len() > 256
            || !(1..=100000).contains(&self.schema)
        {
            return Err(BAD);
        }
        if let Some(manifest) = &self.manifest {
            let input = serde_json::to_vec(&(&self.records, &self.files)).map_err(|_| BAD)?;
            if manifest["count"] != self.records.len()
                || manifest["files"] != self.files.len()
                || manifest["digest"] != digest(&input)
            {
                return Err(BAD);
            }
        }
        Ok(())
    }
}
pub(super) fn rules(v: &Value) -> Res<()> {
    if v.as_object().is_none_or(|o| {
        o.keys()
            .any(|k| !matches!(&**k, "from" | "to" | "steps" | "package"))
    }) {
        return Err(RULE);
    }
    let from = v["from"]
        .as_i64()
        .filter(|n| (1..=100000).contains(n))
        .ok_or(RULE)?;
    let to = v["to"]
        .as_i64()
        .filter(|n| (1..=100000).contains(n))
        .ok_or(RULE)?;
    if from.abs_diff(to) > 1 {
        return Err(RULE);
    }
    if !v["package"].is_null()
        && !v["package"]
            .as_str()
            .is_some_and(|s| s.len() == 64 && hash(s))
    {
        return Err(RULE);
    }
    let steps = v["steps"]
        .as_array()
        .filter(|s| (1..=32).contains(&s.len()))
        .ok_or(RULE)?;
    for item in steps {
        if item.as_object().is_none_or(|o| o.len() != 3) {
            return Err(RULE);
        }
        let f = item["field"]
            .as_str()
            .filter(|v| attribute(v))
            .ok_or(RULE)?;
        match item["op"].as_str() {
            Some("default") if scalar(&item["value"]) && !item["value"].is_null() => (),
            Some("rename" | "booleanState" | "stateBoolean")
                if item["target"]
                    .as_str()
                    .is_some_and(|t| t != f && attribute(t)) => {}
            _ => return Err(RULE),
        }
    }
    Ok(())
}
pub(super) fn convert(r: &mut Record, steps: &Value) -> Res<()> {
    for step in steps.as_array().ok_or(RULE)? {
        let field = step["field"].as_str().ok_or(RULE)?;
        if step["op"] == "default" {
            r.data
                .entry(field.to_owned())
                .or_insert_with(|| step["value"].clone());
            continue;
        }
        let Some(value) = r.data.remove(field) else {
            continue;
        };
        let target = step["target"].as_str().ok_or(RULE)?;
        let next = match step["op"].as_str() {
            Some("rename") => value,
            Some("booleanState") => json!(if value.as_bool().ok_or(RULE)? {
                "read"
            } else {
                "unread"
            }),
            Some("stateBoolean") => match value.as_str() {
                Some("read") => json!(true),
                Some("unread") => json!(false),
                _ => return Err(RULE),
            },
            _ => return Err(RULE),
        };
        if r.data.insert(target.to_owned(), next).is_some() {
            return Err(RULE);
        }
    }
    r.check()
}
#[derive(Default)]
pub(super) struct Dataset {
    pub revision: i64,
    pub schema: i32,
    pub source: String,
    pub records: BTreeMap<String, Record>,
    pub files: BTreeMap<String, Attachment>,
}
pub(super) async fn versions(
    t: &Transaction<'_>,
    owner: Uuid,
    app: Uuid,
    scope: &str,
) -> Res<Vec<Row>> {
    Ok(t.query("WITH item AS (SELECT DISTINCT ON(k) k,digest FROM journal WHERE traveler_id=$1 AND dream_id=$2 AND k LIKE $3 ORDER BY k,change_id DESC)
   SELECT k,digest,payload,replica FROM item JOIN record_blob USING(digest) ORDER BY k",&[&owner,&app,&scope]).await?)
}
pub(super) fn verified(r: &Row) -> Res<Vec<u8>> {
    history::verified(r.get(1), r.get(2), r.get(3))
}
impl Dataset {
    pub async fn load(t: &Transaction<'_>, a: &Access) -> Res<Self> {
        let mut data = Self {
            schema: 1,
            ..Self::default()
        };
        let mut parts = BTreeMap::new();
        for r in versions(t, a.owner, a.app, "@content/%").await? {
            let path: &str = r.get(0);
            let bytes = verified(&r)?;
            if path == "@content/root" {
                let meta: Value = serde_json::from_slice(&bytes).map_err(|_| CORRUPT)?;
                data.revision = meta["revision"].as_i64().ok_or(CORRUPT)?;
                data.schema = meta["schema"].as_i64().ok_or(CORRUPT)? as i32;
                data.source = meta["source"].as_str().ok_or(CORRUPT)?.to_owned();
            } else if let Some(k) = path.strip_prefix("@content/row/") {
                let rec: Record = serde_json::from_slice(&bytes).map_err(|_| CORRUPT)?;
                if rec.member.is_some() || rec.id != k {
                    return Err(CORRUPT);
                }
                data.records.insert(k.into(), rec);
            } else if let Some(k) = path.strip_prefix("@content/file/") {
                let file: Attachment = serde_json::from_slice(&bytes).map_err(|_| CORRUPT)?;
                if file.id != k {
                    return Err(CORRUPT);
                }
                data.files.insert(k.into(), file);
            } else if path.starts_with("@content/part/") {
                parts.insert(path.to_owned(), bytes);
            }
        }
        for file in data.files.values_mut() {
            let mut content = Vec::new();
            for index in 0..file.bytes.div_ceil(BLOCK) {
                content.extend(
                    parts
                        .remove(&format!("@content/part/{}/{index}", file.id))
                        .ok_or(CORRUPT)?,
                )
            }
            if content.len() != file.bytes || digest(&content) != file.sha256 {
                return Err(CORRUPT);
            }
            file.content = STANDARD.encode(content);
        }
        Ok(data)
    }
    pub fn fields(&self) -> BTreeSet<&String> {
        self.records.values().flat_map(|r| r.data.keys()).collect()
    }
    pub fn bytes(&self) -> usize {
        self.files.values().map(|f| f.bytes).sum::<usize>()
            + self
                .records
                .values()
                .map(|r| serde_json::to_vec(r).unwrap().len())
                .sum::<usize>()
    }
    pub fn export(&self, a: &Access, batch: Uuid) -> Res<Vec<u8>> {
        let records = self.records.values().cloned().collect::<Vec<_>>();
        let files = self.files.values().cloned().collect::<Vec<_>>();
        let h = digest(&serde_json::to_vec(&(&records, &files)).map_err(|_| BAD)?);
        let manifest = json!({"source":self.source,"instance":a.instance,"dream":a.app,"revision":self.revision,
       "batch":batch,"count":records.len(),"files":files.len(),"fields":self.fields(),"digest":h});
        serde_json::to_vec(&Document {
            format: "daydream.source/1".into(),
            records,
            files,
            schema: self.schema,
            manifest: Some(manifest),
        })
        .map_err(|_| BAD)
    }
}
