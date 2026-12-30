//! A listing is a public projection of a currently listed edition.
//! All entry points, including direct IDs and counts, share its visibility rules.
use super::{Fault, Hotel, Res, Transaction, Uuid, Value, list, protocol_policy};
use serde::Deserialize;

const INVALID: Fault = Fault(400, "INVALID_CATALOG");
const BATCH: usize = 48;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    order: Option<String>,
    offset: Option<i64>,
    limit: Option<i64>,
    q: Option<String>,
    ids: Option<Vec<Uuid>>,
    category: Option<String>,
    group: Option<String>,
    protocol: Option<i32>,
}

impl Query {
    fn parse(data: &Value) -> Res<Self> {
        if data.is_null() {
            return Ok(Self::default());
        }
        let object = data.as_object().ok_or(INVALID)?;
        if object.values().any(Value::is_null)
            || object.get("ids").is_some_and(|v| {
                !v.as_array().is_some_and(|a| a.len() <= BATCH && a.iter().all(Value::is_string))
            })
        {
            return Err(INVALID);
        }
        let input: Self = serde_json::from_value(data.clone()).map_err(|_| INVALID)?;
        let order = input.order.as_deref().unwrap_or("recent");
        if !matches!(
            order,
            "recent" | "featured" | "uses" | "online" | "rating" | "directory" | "types"
        ) || !(1..=BATCH as i64).contains(&input.limit.unwrap_or(24))
            || !(0..=i32::MAX as i64).contains(&input.offset.unwrap_or(0))
            || input.protocol.is_some_and(|p| p < 1)
            || input.q.as_ref().is_some_and(|v| v.chars().count() > 256 || v.contains('\0'))
            || input.category.as_ref().is_some_and(|v| v.chars().count() > 48 || v.contains('\0'))
            || input.group.as_ref().is_some_and(|v| v.chars().count() > 96 || v.contains('\0'))
        {
            return Err(INVALID);
        }
        Ok(input)
    }
}

pub(super) async fn page(hotel: &Hotel, t: &Transaction<'_>, data: &Value) -> Res<Value> {
    let input = Query::parse(data)?;
    let order = input.order.as_deref().unwrap_or("recent");
    let search = input.q.as_deref().unwrap_or_default().trim();
    let limit = input.limit.unwrap_or(24);
    let offset = input.offset.unwrap_or(0);
    let protocols = protocol_policy::effective(hotel, t).await?;
    let rows = t
        .query(
            include_str!("catalog.sql"),
            &[
                &limit,
                &offset,
                &order,
                &search,
                &input.ids,
                &input.category,
                &input.group,
                &input.protocol,
                &protocols,
            ],
        )
        .await?;
    Ok(list(rows))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn strict_bounds_and_no_broadening_an_invalid_id_query() {
        assert!(Query::parse(&json!({})).is_ok());
        assert!(Query::parse(&json!({"limit":48,"offset":500,"order":"uses"})).is_ok());
        assert!(Query::parse(&json!({"ids":[]})).is_ok());
        for input in [
            json!({"ids":null}),
            json!({"ids":[false]}),
            json!({"ids":["bad-id"]}),
            json!({"ids":vec![Uuid::nil(); 49]}),
            json!({"limit":"3"}),
            json!({"limit":49}),
            json!({"limit":0}),
            json!({"offset":-1}),
            json!({"protocol":false}),
            json!({"q":"甲".repeat(257)}),
            json!({"order":"unknown"}),
            json!({"includeUnlisted":true}),
            json!([]),
        ] {
            assert!(Query::parse(&input).is_err(), "{input}");
        }
    }
}
