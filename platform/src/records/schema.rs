//! Manifest-bound schema validation. A published SQL subset is parsed to
//! a typed plan. Source text and identifiers are never executed as SQL.
use super::*;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Schema {
    version: u32,
    #[serde(default)]
    pub kv: bool,
    #[serde(default)]
    pub tables: BTreeMap<String, Table>,
    #[serde(default)]
    pub queries: BTreeMap<String, Query>,
}
#[derive(Debug, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(super) enum Mode {
    #[default]
    Strict,
    Mixed,
    Free,
}
impl Mode {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Mixed => "mixed",
            Self::Free => "free",
        }
    }
}
#[derive(Debug, Copy, Clone, Deserialize, serde::Serialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(super) enum Permission {
    #[default]
    Own,
    Members,
    ReadOnly,
    Admin,
}
impl Permission {
    pub fn all_members(self) -> bool {
        matches!(self, Self::Members | Self::ReadOnly)
    }
    pub fn can_read(self, creator: bool) -> bool {
        self.all_members() || (creator && self == Self::Own)
    }
    pub fn can_write(self, creator: bool) -> bool {
        creator && matches!(self, Self::Own | Self::Members)
    }
}
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Table {
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub permission: Permission,
    #[serde(default)]
    pub overwrite: bool,
    #[serde(default)]
    pub columns: BTreeMap<String, Column>,
}
#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
enum Kind {
    Text,
    Boolean,
    Integer,
    Number,
    Uuid,
    Json,
}
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Column {
    #[serde(rename = "type")]
    kind: Kind,
    #[serde(default)]
    required: bool,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    pub version: u32,
    sql: String,
}
#[derive(Debug)]
pub(super) struct Plan {
    pub table: String,
    pub count: bool,
    pub fields: Vec<String>,
    pub join: Option<(String, String)>,
    params: BTreeMap<String, String>,
}
fn name(name: &str) -> bool {
    name.len() <= 48
        && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !matches!(
            name,
            "constructor"
                | "prototype"
                | "id"
                | "epoch"
                | "owner"
                | "revision"
                | "dream"
                | "member"
                | "account"
                | "instance"
                | "resource"
                | "traveler"
                | "version"
        )
}
fn require(v: bool) -> Res<()> {
    if v { Ok(()) } else { Err(BAD) }
}
pub(super) fn bounded(v: &Value, depth: usize) -> bool {
    depth <= 8
        && match v {
            Value::Number(n) => n
                .as_f64()
                .is_some_and(|x| x.abs() <= 9_007_199_254_740_991.0),
            Value::String(s) => s.len() <= 8192 && !s.contains('\0'),
            Value::Array(a) => a.len() <= 128 && a.iter().all(|v| bounded(v, depth + 1)),
            Value::Object(a) => {
                a.len() <= 64
                    && a.iter().all(|(key, v)| {
                        !key.is_empty()
                            && key.len() <= 96
                            && !key.contains('\0')
                            && !matches!(key.as_str(), "constructor" | "prototype" | "__proto__")
                            && bounded(v, depth + 1)
                    })
            }
            _ => true,
        }
}
impl Column {
    fn accepts(&self, v: &Value) -> bool {
        match self.kind {
            Kind::Text => v.is_string(),
            Kind::Boolean => v.is_boolean(),
            Kind::Integer => v.as_i64().is_some(),
            Kind::Number => v.is_number(),
            Kind::Uuid => v
                .as_str()
                .is_some_and(|s| Uuid::parse_str(s).is_ok_and(|id| id.to_string() == s)),
            Kind::Json => v.is_object(),
        }
    }
}
impl Table {
    pub fn description(&self) -> Value {
        json!({"mode": self.mode.name(), "permission": self.permission})
    }
    pub fn validate(&self, values: &Value, complete: bool) -> Res<()> {
        let fields = values.as_object().ok_or(BAD)?;
        require(!fields.is_empty() && bounded(values, 0))?;
        for (key, v) in fields {
            require(name(key))?;
            if let Some(c) = self.columns.get(key) {
                require(c.accepts(v))?;
            } else {
                require(self.mode == Mode::Free)?;
            }
        }
        if complete {
            require(
                self.columns
                    .iter()
                    .all(|(k, c)| !c.required || fields.contains_key(k)),
            )?;
        }
        Ok(())
    }
    pub fn filter(&self, values: &Value) -> Res<()> {
        let fields = values.as_object().ok_or(BAD)?;
        require(fields.len() <= 6 && bounded(values, 0) && values.to_string().len() <= 2048)?;
        for (k, v) in fields {
            self.scalar(k)?;
            require(self.columns[k].accepts(v))?;
        }
        Ok(())
    }
    pub(super) fn scalar(&self, key: &str) -> Res<()> {
        require(self.columns.get(key).is_some_and(|c| c.kind != Kind::Json))
    }
}
impl Schema {
    pub fn table(&self, id: &str) -> Res<&Table> {
        self.tables.get(id).ok_or(DENY)
    }
    pub fn parse(data: &Value) -> Res<Self> {
        let schema: Self = serde_json::from_value(data.clone()).map_err(|_| BAD)?;
        require(
            schema.version > 0
                && (schema.kv || !schema.tables.is_empty())
                && schema.tables.len() <= 24
                && schema.queries.len() <= 32,
        )?;
        for (k, t) in &schema.tables {
            let descriptor = &data["tables"][k];
            require(
                descriptor.get("mode").is_none_or(Value::is_string)
                    && descriptor.get("permission").is_none_or(Value::is_string),
            )?;
            require(name(k) && t.columns.len() <= 48)?;
            require(t.mode == Mode::Free || !t.columns.is_empty())?;
            for (field, c) in &t.columns {
                require(
                    name(field)
                        && descriptor["columns"][field]["type"].is_string()
                        && (t.mode != Mode::Strict || c.kind != Kind::Json),
                )?;
            }
            if t.mode == Mode::Mixed {
                require(t.columns.values().any(|c| c.kind == Kind::Json))?;
            }
        }
        for (k, q) in &schema.queries {
            require(name(k) && q.version > 0)?;
            q.plan(&schema)?;
        }
        Ok(schema)
    }
}
impl Query {
    pub fn plan(&self, schema: &Schema) -> Res<Plan> {
        // SELECT a,b FROM t [JOIN other ON ref=other.id] [WHERE key=:p [AND ...]]
        require(self.sql.len() <= 1024 && self.sql.is_ascii())?;
        let mut words = self.sql.split_ascii_whitespace();
        require(words.next() == Some("SELECT"))?;
        let projection = words.next().ok_or(BAD)?;
        require(words.next() == Some("FROM"))?;
        let table = words.next().ok_or(BAD)?;
        let t = schema.table(table)?;
        let count = projection == "COUNT(*)";
        let mut fields = Vec::new();
        if !count && projection != "*" {
            for f in projection.split(',') {
                t.scalar(f)?;
                fields.push(f.to_string());
            }
            require(
                fields.len() <= 16 && fields.iter().collect::<BTreeSet<_>>().len() == fields.len(),
            )?;
        }
        let mut word = words.next();
        let mut join = None;
        if word == Some("JOIN") {
            let other = words.next().ok_or(BAD)?;
            schema.table(other)?;
            require(words.next() == Some("ON"))?;
            let (ref_key, foreign) = words.next().and_then(|s| s.split_once('=')).ok_or(BAD)?;
            t.scalar(ref_key)?;
            require(t.columns[ref_key].kind == Kind::Uuid && foreign == format!("{other}.id"))?;
            join = Some((ref_key.to_string(), other.to_string()));
            word = words.next();
        }
        let mut params = BTreeMap::new();
        if let Some(w) = word {
            require(w == "WHERE")?;
            loop {
                let (field, arg) = words.next().and_then(|w| w.split_once("=:")).ok_or(BAD)?;
                t.scalar(field)?;
                require(name(arg) && params.len() < 6 && params.values().all(|s| s != field))?;
                require(params.insert(arg.to_string(), field.to_string()).is_none())?;
                match words.next() {
                    None => break,
                    Some("AND") => {}
                    _ => return Err(BAD),
                }
            }
        }
        Ok(Plan {
            table: table.to_string(),
            count,
            fields,
            join,
            params,
        })
    }
}
impl Plan {
    pub fn bind(&self, values: &Value) -> Res<Value> {
        let values = values.as_object().ok_or(BAD)?;
        require(self.params.len() == values.len())?;
        let mut filter = json!({});
        for (name, field) in &self.params {
            filter[field] = values.get(name).ok_or(BAD)?.clone();
        }
        Ok(filter)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Value {
        json!({"version":1,"tables":{
            "jobs":{"columns":{"title":{"type":"text","required":true},"done":{"type":"boolean"}}},
            "freeform":{"mode":"free"},
            "labels":{"mode":"mixed","columns":{"extra":{"type":"json"}}}
        }})
    }
    #[test]
    fn schema_boundaries() {
        let s = Schema::parse(&fixture()).unwrap();
        let strict = s.table("jobs").unwrap();
        assert_eq!(strict.mode, Mode::Strict);
        assert_eq!(strict.permission, Permission::Own);
        assert!(!strict.overwrite);
        assert!(
            strict
                .validate(&json!({"title":"read","done":false}), true)
                .is_ok()
        );
        assert!(
            strict
                .validate(&json!({"title":"read","done":0}), true)
                .is_err()
        );
        assert!(strict.validate(&json!({"done":true}), true).is_err());
        assert!(
            strict
                .validate(&json!({"missing":"unexpected"}), false)
                .is_err()
        );
        assert!(
            strict
                .validate(&json!({"title":"read","other":true}), true)
                .is_err()
        );
        let mixed = s.table("labels").unwrap();
        assert!(
            mixed
                .validate(&json!({"extra":{"other":true}}), true)
                .is_ok()
        );
        assert!(mixed.validate(&json!({"other":true}), true).is_err());
        let free = s.table("freeform").unwrap();
        assert!(free.validate(&json!({"other":true}), true).is_ok());
        assert!(free.validate(&json!({"id":"forged"}), true).is_err());
        assert!(
            free.validate(&json!({"data":{"__proto__":"bad"}}), true)
                .is_err()
        );
    }
    #[test]
    fn permissions_apply_to_every_column_and_never_change_ownership() {
        for (name, write, read_own, read_other) in [
            ("own", true, true, false),
            ("members", true, true, true),
            ("readOnly", false, true, true),
            ("admin", false, false, false),
        ] {
            let mut v = fixture();
            v["tables"]["jobs"]["permission"] = json!(name);
            let schema = Schema::parse(&v).unwrap();
            let t = schema.table("jobs").unwrap();
            assert_eq!(t.permission.can_write(true), write);
            assert!(!t.permission.can_write(false));
            assert_eq!(t.permission.can_read(true), read_own);
            assert_eq!(t.permission.can_read(false), read_other);
            assert_eq!(t.description(), json!({"mode":"strict","permission":name}));
        }
        for (key, value) in [
            ("permission", json!("write")),
            ("permission", Value::Null),
            ("permission", json!({"members":null})),
            ("mode", json!({"free":null})),
            ("share", json!("read")),
            ("policy", json!({"row":"custom"})),
        ] {
            let mut v = fixture();
            v["tables"]["jobs"][key] = value;
            assert!(Schema::parse(&v).is_err());
        }
        let mut v = fixture();
        v["tables"]["jobs"]["columns"]["title"]["ownerOnly"] = json!(true);
        assert!(Schema::parse(&v).is_err());
    }
    #[test]
    fn named_queries_are_not_a_sql_transport() {
        for sql in [
            "SELECT title FROM jobs;",
            "SELECT * FROM jobs WHERE note=:v",
            "SELECT note FROM jobs",
            "SELECT * FROM jobs JOIN labels ON done=labels.id",
            "SELECT * FROM jobs WHERE title=:v OR done=:ok",
            "SELECT * FROM missing",
            "SELECT * FROM jobs WHERE title=:v AND done=:v",
            "SELECT * FROM jobs WHERE title='foo'",
        ] {
            let mut v = fixture();
            v["queries"] = json!({"find":{"version":1,"sql":sql}});
            assert!(Schema::parse(&v).is_err(), "{sql}");
        }
        let mut v = fixture();
        v["queries"] =
            json!({"find":{"version":1,"sql":"SELECT title FROM jobs WHERE done=:flag"}});
        let s = Schema::parse(&v).unwrap();
        let plan = s.queries["find"].plan(&s).unwrap();
        assert!(plan.bind(&json!({"flag":false,"other":1})).is_err());
        let args = plan.bind(&json!({"flag":true})).unwrap();
        assert_eq!(args, json!({"done":true}));
    }
}
