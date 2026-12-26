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
pub(super) const MAX_DOC_DECODED_PIXELS: u64 = 64_000_000;

impl Attachment {
    pub fn body(&self) -> Res<Vec<u8>> {
        if !identifier(&self.id)
            || !crate::files::valid_filename(&self.name)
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
    pub async fn check(&mut self, remaining_pixels: &mut u64) -> Res<Vec<u8>> {
        let b = self.body()?;
        let (thumb, b) = if self.kind.starts_with("image/") {
            static DECODERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
            let slot = DECODERS
                .try_acquire()
                .map_err(|_| Fault(429, "PREVIEW_BUSY"))?;
            let fmt = image::ImageFormat::from_mime_type(&self.kind).ok_or(BAD)?;
            let pixel_budget = *remaining_pixels;
            let (encoded, pixels, raw) = tokio::task::spawn_blocking(move || -> Res<(String, u64, Vec<u8>)> {
                let _guard = slot;
                let mut reader = image::ImageReader::with_format(Cursor::new(&b), fmt);
                let mut limits = image::Limits::default();
                limits.max_alloc = Some(64 * 1024 * 1024);
                limits.max_image_width = Some(4096);
                limits.max_image_height = Some(4096);
                reader.limits(limits);
                let (w, h) = reader.into_dimensions().map_err(|_| BAD)?;
                let pixels = u64::from(w).saturating_mul(u64::from(h));
                if pixels == 0 || pixels > pixel_budget {
                    return Err(BAD);
                }
                let mut reader = image::ImageReader::with_format(Cursor::new(&b), fmt);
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
                Ok((STANDARD.encode(buf), pixels, b))
            })
            .await
            .map_err(|_| BAD)??;
            *remaining_pixels = remaining_pixels.saturating_sub(pixels);
            (Some(encoded), raw)
        } else {
            (None, b)
        };
        if self.thumbnail.is_some() && self.thumbnail != thumb {
            return Err(BAD);
        }
        self.thumbnail = thumb;
        Ok(b)
    }
}

pub(super) async fn predecode_document(
    doc: &mut Document,
) -> Res<std::collections::HashMap<String, Vec<u8>>> {
    doc.check()?;
    let mut remaining_pixels = MAX_DOC_DECODED_PIXELS;
    let mut decoded = std::collections::HashMap::with_capacity(doc.files.len());
    let mut seen = BTreeSet::new();
    for f in &mut doc.files {
        if !seen.insert(f.id.clone()) {
            return Err(BAD);
        }
        let bytes = f.check(&mut remaining_pixels).await?;
        decoded.insert(f.id.clone(), bytes);
    }
    Ok(decoded)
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
pub(super) struct DatasetSummary {
    pub revision: i64,
    pub schema: i32,
    pub source: String,
    pub records: usize,
    pub files: usize,
    pub bytes: usize,
    pub fields: BTreeSet<String>,
}
impl DatasetSummary {
    /// Loads studio dataset metadata (`@content/root`, `@content/row/%`, `@content/file/%`)
    /// without fetching `@content/part/%` binary chunks or Base64-encoding up to 32 MiB.
    pub async fn load(t: &Transaction<'_>, a: &Access) -> Res<Self> {
        let mut summary = Self {
            schema: 1,
            ..Self::default()
        };
        let rows = t
            .query(
                "WITH item AS (
                    SELECT DISTINCT ON(k) k, digest
                    FROM journal
                    WHERE traveler_id=$1 AND dream_id=$2
                      AND k LIKE '@content/%' AND k NOT LIKE '@content/part/%'
                    ORDER BY k, change_id DESC
                )
                SELECT k, digest, payload, replica
                FROM item JOIN record_blob USING(digest)
                ORDER BY k",
                &[&a.owner, &a.app],
            )
            .await?;
        for r in rows {
            let path: &str = r.get(0);
            let bytes = verified(&r)?;
            summary.apply_entry(path, &bytes)?;
        }
        Ok(summary)
    }

    fn apply_entry(&mut self, path: &str, bytes: &[u8]) -> Res<()> {
        if path == "@content/root" {
            let meta: Value = serde_json::from_slice(bytes).map_err(|_| CORRUPT)?;
            self.revision = meta["revision"].as_i64().ok_or(CORRUPT)?;
            self.schema = meta["schema"].as_i64().ok_or(CORRUPT)? as i32;
            self.source = meta["source"].as_str().ok_or(CORRUPT)?.to_owned();
        } else if let Some(k) = path.strip_prefix("@content/row/") {
            let rec: Record = serde_json::from_slice(bytes).map_err(|_| CORRUPT)?;
            if rec.member.is_some() || rec.id != k {
                return Err(CORRUPT);
            }
            self.records += 1;
            self.bytes += serde_json::to_vec(&rec).map_err(|_| CORRUPT)?.len();
            for field in rec.data.keys() {
                self.fields.insert(field.clone());
            }
        } else if let Some(k) = path.strip_prefix("@content/file/") {
            let file: Attachment = serde_json::from_slice(bytes).map_err(|_| CORRUPT)?;
            if file.id != k {
                return Err(CORRUPT);
            }
            self.files += 1;
            self.bytes += file.bytes;
        }
        Ok(())
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dataset_summary_matches_full_dataset_counts_bytes_and_fields_without_parts() {
        let mut rec = Record {
            id: "r1".into(),
            data: BTreeMap::new(),
            files: vec!["f1".into()],
            member: None,
        };
        rec.data.insert("title".into(), json!("Chapter 1"));
        rec.data.insert("score".into(), json!(42));
        let att = Attachment {
            id: "f1".into(),
            name: "cover.png".into(),
            kind: "image/png".into(),
            bytes: 123_456,
            sha256: "a".repeat(64),
            content: String::new(),
            thumbnail: None,
        };
        let mut full = Dataset {
            revision: 7,
            schema: 3,
            source: "book-import".into(),
            records: BTreeMap::new(),
            files: BTreeMap::new(),
        };
        full.records.insert(rec.id.clone(), rec.clone());
        full.files.insert(att.id.clone(), att.clone());

        let mut summary = DatasetSummary {
            schema: 1,
            ..DatasetSummary::default()
        };
        let root_bytes =
            serde_json::to_vec(&json!({"revision": 7, "schema": 3, "source": "book-import"}))
                .unwrap();
        let rec_bytes = serde_json::to_vec(&rec).unwrap();
        let file_bytes = serde_json::to_vec(&att).unwrap();
        summary.apply_entry("@content/root", &root_bytes).unwrap();
        summary.apply_entry("@content/row/r1", &rec_bytes).unwrap();
        summary.apply_entry("@content/file/f1", &file_bytes).unwrap();
        // Part entries are ignored even if accidentally passed.
        summary.apply_entry("@content/part/f1/0", b"raw-binary").unwrap();

        assert_eq!(summary.revision, full.revision);
        assert_eq!(summary.schema, full.schema);
        assert_eq!(summary.source, full.source);
        assert_eq!(summary.records, full.records.len());
        assert_eq!(summary.files, full.files.len());
        assert_eq!(summary.bytes, full.bytes());
        let expected_fields: BTreeSet<String> = full.fields().into_iter().cloned().collect();
        assert_eq!(summary.fields, expected_fields);
    }
}
