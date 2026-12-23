//! Registration of a Rauthy identity and admission to this hotel are separate.
//! Only the interactive callback of an explicitly allowed traveler client can enroll.
use super::*;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    issuer: String,
    clients: Vec<String>,
}

impl Policy {
    pub(super) fn configured() -> Option<Self> {
        match (
            env::var("HOTEL_ENROLL_ISSUER"),
            env::var("HOTEL_ENROLL_CLIENTS"),
        ) {
            (Err(env::VarError::NotPresent), Err(env::VarError::NotPresent)) => None,
            (Ok(issuer), Ok(clients)) => {
                assert!(
                    web_url(&issuer).is_ok_and(|u| u.as_str() == issuer
                        && u.scheme() == "https"
                        && u.path() == "/auth/v1/"),
                    "HOTEL_ENROLL_ISSUER must use the exact Rauthy HTTPS issuer"
                );
                let clients: Vec<_> = clients.split(',').map(|c| c.trim().to_owned()).collect();
                assert!(
                    clients.len() <= 16
                        && clients.iter().all(|c| !c.is_empty()
                            && c.len() <= 128
                            && c.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))),
                    "invalid HOTEL_ENROLL_CLIENTS"
                );
                Some(Self { issuer, clients })
            }
            _ => panic!("set both HOTEL_ENROLL_ISSUER and HOTEL_ENROLL_CLIENTS, or neither"),
        }
    }

    pub(crate) fn allows(&self, product: &str, issuer: &str, client: &str) -> bool {
        product == "traveler" && self.issuer == issuer && self.clients.iter().any(|c| c == client)
    }

    fn admits(&self, request: &Value) -> bool {
        let data = &request["data"];
        request["interactive"] == true
            && request["command"] == "me"
            && request["product"] == "traveler"
            && data["emailVerified"] == true
            && data["issuer"] == self.issuer
            && data["client"]
                .as_str()
                .is_some_and(|v| self.clients.iter().any(|c| c == v))
    }
}

// Called only after the product has validated the token signature, issuer,
// audience, nonce and time claims. Do not send or persist the address.
pub(crate) fn evidence(claims: &Value, client: &str, issuer: &str, subject: &str) -> Value {
    if claims["iss"] == issuer
        && claims["sub"] == subject
        && !subject.trim().is_empty()
        && (claims["aud"] == client || claims["aud"] == json!([client]))
        && claims["email_verified"] == true
        && claims["email"].as_str().is_some_and(|v| {
            v.len() <= 320
                && !v.contains(char::is_whitespace)
                && v.split_once('@')
                    .is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains('@'))
        })
    {
        json!({"issuer":issuer,"client":client,"emailVerified":true})
    } else {
        Value::Null
    }
}

pub(super) async fn actor(
    t: &Transaction<'_>,
    policy: Option<&Policy>,
    subject: &str,
    request: &Value,
    mutating: bool,
) -> Res<tokio_postgres::Row> {
    const READ_QUERY: &str =
        "SELECT id,name,operator,creator,revision,favorites,enabled FROM traveler WHERE subject=$1";
    const WRITE_QUERY: &str =
        "SELECT id,name,operator,creator,revision,favorites,enabled FROM traveler WHERE subject=$1 FOR NO KEY UPDATE";
    const DENIED: Fault = Fault(403, "NOT_MEMBER");
    let query = if mutating || policy.is_some_and(|p| p.admits(request)) {
        WRITE_QUERY
    } else {
        READ_QUERY
    };
    let stmt = t.prepare_cached(query).await?;
    let existing = t.query_opt(&stmt, &[&subject]).await?;
    let row = match existing {
        Some(row) => row,
        None if policy.is_some_and(|p| p.admits(request)) => {
            // Never re-enable or alter a row on conflict. A competing first login
            // either commits this same subject, or rolls back with its audit event.
            if let Some(new) = t
                .query_opt(
                    "INSERT INTO traveler(subject,name,operator,creator)
                VALUES($1,'旅者',false,false) ON CONFLICT(subject) DO NOTHING RETURNING id",
                    &[&subject],
                )
                .await?
            {
                let uid: Uuid = new.get(0);
                t.execute(
                    "INSERT INTO event_log(actor,action,detail) VALUES($1,'travelerEnrolled',$2)",
                    &[
                        &uid,
                        &json!({"source":"verifiedLogin","client":request["data"]["client"]}),
                    ],
                )
                .await?;
            }
            let wstmt = t.prepare_cached(WRITE_QUERY).await?;
            t.query_opt(&wstmt, &[&subject]).await?.ok_or(DENIED)?
        }
        None => return Err(DENIED),
    };
    if !row.get::<_, bool>(6) {
        return Err(DENIED);
    }
    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_verified_traveler_callback_can_enroll() {
        let issuer = "https://id.test/auth/v1/";
        let policy = Policy {
            issuer: issuer.into(),
            clients: vec!["native".into()],
        };
        let claims = json!({"iss":issuer,"sub":"sub","aud":"native","email_verified":true,"email":"guest@example.test"});
        let data = evidence(&claims, "native", issuer, "sub");
        assert!(!data.to_string().contains("guest"));
        let request = json!({"data":data,"interactive":true,"command":"me","product":"traveler"});
        assert!(policy.admits(&request));
        for (key, value) in [
            ("interactive", json!(false)),
            ("command", json!("open")),
            ("product", json!("admin")),
            ("product", json!("studio")),
        ] {
            let mut r = request.clone();
            r[key] = value;
            assert!(!policy.admits(&r));
        }
        for (key, value) in [
            ("iss", json!("other")),
            ("sub", json!("other")),
            ("aud", json!(["native", "other"])),
            ("email", Value::Null),
            ("email_verified", json!("true")),
            ("email_verified", json!(false)),
        ] {
            let mut c = claims.clone();
            c[key] = value;
            assert!(evidence(&c, "native", issuer, "sub").is_null());
        }
    }
}
