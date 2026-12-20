//! Carry only signed, still-authorized scopes across publication. Never
//! use an earlier copy of a reactivated package as an authorization source.
use super::*;

fn entries<'a>(m: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    m[key].as_array().into_iter().flatten()
}

fn same_or_narrower(before: &Value, after: &Value, cap: &str) -> bool {
    let covers = |key: &str, applies: &dyn Fn(&Value) -> bool| {
        entries(after, key)
            .filter(|x| applies(x))
            .all(|next| entries(before, key).any(|old| old == next))
    };
    match cap {
        "localCompute" => {
            if !covers("capture", &|s| s.get("processor").is_some()) {
                return false;
            }
            after["layers"].as_object().is_some_and(|layers| {
                layers
                    .iter()
                    .filter(|(_, l)| l["role"] == "local")
                    .all(|(key, layer)| before["layers"][key] == *layer)
            }) && covers("actions", &|a| {
                a["layer"]
                    .as_str()
                    .is_some_and(|key| after["layers"][key]["role"] == "local")
            })
        }
        "mediaPlayback" => covers("actions", &|a| a["permission"] == "media.control"),
        "localState" => {
            (after["requirements"]["localState"].is_null()
                || before["requirements"]["localState"] == after["requirements"]["localState"])
                && covers("resources", &|r| {
                    r["access"] == "owner" && r["location"] == "local"
                })
        }
        "read" | "write" => {
            (cap != "read" || !program::uses_content(after) || program::uses_content(before))
                && covers("resources", &|r| {
                    r["access"] == "owner"
                        && (r["schema"].is_object()
                            || (r["encrypted"] == true
                                && r["kind"] == "database"
                                && r["location"] == "cloud"))
                })
        }
        _ => false,
    }
}

// The caller holds FOR UPDATE on dream, also taken by grant/revocation
// before touching program_grant. Existing compatible releases keep their
// own rows. Networking, privacy and function grants have separate rules.
pub(super) async fn transfer(
    hotel: &Hotel,
    t: &Transaction<'_>,
    app: Uuid,
    from: Option<&str>,
    to: &str,
    next: &Value,
) -> Res<()> {
    if next["sdk"] != 5 {
        return Ok(());
    }
    t.execute(
        "DELETE FROM program_grant WHERE dream_id=$1 AND package=$2",
        &[&app, &to],
    )
    .await?;
    let Some(old) = from else { return Ok(()) };
    if t.query_opt(
        "SELECT 1 FROM edition WHERE dream_id=$1 AND digest=$2 AND sdk=5
        AND NOT revoked AND NOT operator_hold FOR SHARE",
        &[&app, &old],
    )
    .await?
    .is_none()
    {
        return Ok(());
    }
    // A damaged or no-longer-verifiable release cannot donate permissions,
    // but must not prevent publishing its replacement.
    let Ok(previous) = builder::verify(t, hotel.trusted.as_deref(), hotel.instance, app, old).await
    else {
        return Ok(());
    };
    let prior = program::features(&previous);
    let keep: Vec<_> = program::features(next)
        .into_iter()
        .filter(|cap| prior.contains(cap) && same_or_narrower(&previous, next, cap))
        .collect();
    if !keep.is_empty() {
        t.execute(
            "INSERT INTO program_grant(traveler_id,dream_id,package,cap,granted)
          SELECT g.traveler_id,g.dream_id,$3,g.cap,g.granted FROM program_grant g
          JOIN grants_v2 a USING(traveler_id,dream_id)
          WHERE g.dream_id=$1 AND g.package=$2 AND a.cap='open' AND g.cap=ANY($4)",
            &[&app, &old, &to, &keep],
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compare_each_scope_independently() {
        let before = json!({"layers":{"device":{"role":"local","sha256":"a"}},"requirements":{"localState":"notes"},
          "resources":[{"location":"local","access":"owner","id":"notes"},{"location":"local","access":"owner","id":"other"}],
          "actions":[{"name":"pause","permission":"media.control"}]});
        let mut after = before.clone();
        after["resources"].as_array_mut().unwrap().pop();
        after["layers"]["device"]["sha256"] = json!("b");
        assert!(same_or_narrower(&before, &after, "localState"));
        assert!(!same_or_narrower(&after, &before, "localState"));
        assert!(!same_or_narrower(&before, &after, "localCompute"));
        assert!(same_or_narrower(&before, &after, "mediaPlayback"));
        after["actions"][0]["name"] = json!("play");
        assert!(!same_or_narrower(&before, &after, "mediaPlayback"));
        after["requirements"]["required"] = json!(["content.read"]);
        assert!(!same_or_narrower(&before, &after, "read"));
        assert!(!same_or_narrower(&before, &after, "unknown"));
    }
}
