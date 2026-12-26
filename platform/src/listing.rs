//! Storefront metadata is never a source of executable code, release policy or identity.
use super::{Fault, Hotel, Res, Transaction, Uuid, Value, control, field, id, json, legal, list};
use base64::{Engine, engine::general_purpose::STANDARD};
use image::{ImageEncoder, ImageFormat};
use tokio::sync::Semaphore;

const INVALID: Fault = Fault(400, "INVALID_LISTING");
const STALE: Fault = Fault(409, "STALE_LISTING");
const MISSING: Fault = Fault(404, "MISSING");
static DECODERS: Semaphore = Semaphore::const_new(2);

fn text<'a>(v: &'a Value, k: &str, max: usize) -> Res<&'a str> {
    let s = field(v, k, max)?;
    if s.chars()
        .any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t')
    {
        return Err(INVALID);
    }
    Ok(s)
}

// Re-encode pixels with a known codec. Never relay source metadata, external
// links, SVG or HTML. Limit aggregate output as well as individual resources.
fn picture(input: &str, icon: bool) -> Res<String> {
    let (header, body) = input.split_once(',').ok_or(INVALID)?;
    let format = match header {
        "data:image/png;base64" => ImageFormat::Png,
        "data:image/jpeg;base64" => ImageFormat::Jpeg,
        "data:image/webp;base64" => ImageFormat::WebP,
        _ => return Err(INVALID),
    };
    if body.len() > 600_000 {
        return Err(INVALID);
    }
    let raw = STANDARD.decode(body).map_err(|_| INVALID)?;
    let mut reader = image::ImageReader::with_format(std::io::Cursor::new(raw), format);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(3072);
    limits.max_image_height = Some(3072);
    limits.max_alloc = Some(48 * 1024 * 1024);
    reader.limits(limits);
    let decoded = reader.decode().map_err(|_| INVALID)?;
    let mut out = Vec::new();
    if icon {
        let small = decoded.thumbnail(48, 48).to_rgba8();
        image::codecs::png::PngEncoder::new(&mut out)
            .write_image(
                small.as_raw(),
                small.width(),
                small.height(),
                image::ExtendedColorType::Rgba8,
            )
            .map_err(|_| INVALID)?;
        if out.len() <= 2400 {
            return Ok(format!("data:image/png;base64,{}", STANDARD.encode(out)));
        }
        out.clear();
    }
    let size = if icon { 40 } else { 1280 };
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 80)
        .encode_image(&decoded.thumbnail(size, size).to_rgb8())
        .map_err(|_| INVALID)?;
    if out.len() > if icon { 2400 } else { 360_000 } {
        return Err(INVALID);
    }
    Ok(format!("data:image/jpeg;base64,{}", STANDARD.encode(out)))
}
fn pictures(data: Value) -> Res<(String, Vec<Value>)> {
    let icon = match data["icon"].as_str() {
        Some("") | None => String::new(),
        Some(url) => picture(url, true)?,
    };
    let items = data["images"]
        .as_array()
        .filter(|a| a.len() <= 6)
        .ok_or(INVALID)?;
    let mut total = 0;
    let mut images = Vec::new();
    for item in items {
        let src = picture(field(item, "src", 610000)?, false)?;
        total += src.len();
        if total > 740000 {
            return Err(INVALID);
        }
        images.push(json!({"src":src,"alt":text(item,"alt",300)?}));
    }
    Ok((icon, images))
}
pub(super) async fn details(
    t: &Transaction<'_>,
    uid: Uuid,
    owner: bool,
    data: &Value,
) -> Res<Value> {
    let row=t.query_opt("SELECT d.title,d.about,d.category,d.unlisted,l.content,l.category_group,l.icon,l.revision
      FROM dream d LEFT JOIN listing_details l ON l.dream=d.id
      WHERE d.id=$1 AND (($2 AND d.owner_id=$3) OR
        (NOT $2 AND NOT d.unlisted AND EXISTS(SELECT 1 FROM edition e WHERE e.dream_id=d.id AND e.digest=d.current_digest AND NOT e.revoked)))",
      &[&id(data,"dream")?,&owner,&uid]).await?.ok_or(MISSING)?;
    let mut page = row.get::<_, Option<Value>>(4).unwrap_or_else(|| json!({}));
    page["description"] = page
        .get("description")
        .cloned()
        .unwrap_or_else(|| json!(row.get::<_, String>(1)));
    page["reviewTools"] = json!(!owner);
    if owner {
        for (n, k) in ["title", "summary", "category"].iter().enumerate() {
            page[*k] = json!(row.get::<_, String>(n));
        }
        page["unlisted"] = json!(row.get::<_, bool>(3));
        page["group"] = json!(row.get::<_, Option<String>>(5).unwrap_or_default());
        page["icon"] = json!(row.get::<_, Option<String>>(6).unwrap_or_default());
        page["revision"] = json!(row.get::<_, Option<i64>>(7).unwrap_or_default());
    }
    Ok(page)
}
pub(super) struct PredecodedListing {
    dream: Uuid,
    expected: i64,
    icon: String,
    images: Vec<Value>,
}

async fn decode_pictures(data: &Value) -> Res<(String, Vec<Value>)> {
    let permit = DECODERS.try_acquire().map_err(|_| Fault(429, "BUSY"))?;
    let raw = json!({"icon": data["icon"], "images": data["images"]});
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        pictures(raw)
    })
    .await
    .map_err(|_| INVALID)?
}

/// Decodes and re-encodes listing icon + screenshots completely OUTSIDE the
/// write DB transaction so up to 7 3072x3072 image decodes never pin PostgreSQL
/// pool connections or `dream FOR UPDATE` row locks.
/// Verifies creator/legal/publish/ownership/revision before acquiring `DECODERS`
/// so unauthorized callers never burn CPU or get pre-authz oracles.
pub(super) async fn predecode_save(
    s: &Hotel,
    subject: &str,
    envelope: &Value,
) -> Res<Option<PredecodedListing>> {
    let data = &envelope["data"];
    let Ok(dream) = id(data, "dream") else {
        return Ok(None);
    };
    let Some(expected) = data["revision"].as_i64() else {
        return Ok(None);
    };
    if text(data, "title", 90).is_err()
        || text(data, "summary", 500).is_err()
        || text(data, "category", 48).is_err()
        || text(data, "creator", 100).is_err()
        || text(data, "description", 12000).is_err()
        || match data["group"].as_str() {
            None | Some("") => false,
            Some(_) => text(data, "group", 60).is_err(),
        }
    {
        return Ok(None);
    }
    let mut db = s.db().await?;
    let t = db.transaction().await?;
    let Some(user_row) = t
        .query_opt(
            "SELECT id, operator FROM traveler WHERE subject=$1 AND enabled AND creator",
            &[&subject],
        )
        .await?
    else {
        return Ok(None);
    };
    let uid: Uuid = user_row.get(0);
    let operator: bool = user_row.get(1);
    if legal::gate(&t, uid, operator, envelope, "saveListing")
        .await
        .is_err()
    {
        return Ok(None);
    }
    if control::allowed(&t, uid, None, "publish").await.is_err() {
        return Ok(None);
    }
    let Some(row) = t
        .query_opt(
            "SELECT coalesce(l.revision, 0)
             FROM dream d LEFT JOIN listing_details l ON l.dream=d.id
             WHERE d.id=$1 AND d.owner_id=$2",
            &[&dream, &uid],
        )
        .await?
    else {
        return Ok(None);
    };
    if row.get::<_, i64>(0) != expected {
        return Ok(None);
    }
    drop(t);
    drop(db);
    let (icon, images) = decode_pictures(data).await?;
    Ok(Some(PredecodedListing {
        dream,
        expected,
        icon,
        images,
    }))
}

pub(super) async fn save(
    t: &Transaction<'_>,
    uid: Uuid,
    data: &Value,
    predecoded: Option<PredecodedListing>,
) -> Res<Value> {
    let dream = id(data, "dream")?;
    let expected = data["revision"].as_i64().ok_or(INVALID)?;
    let title = text(data, "title", 90)?;
    let summary = text(data, "summary", 500)?;
    let category = text(data, "category", 48)?;
    let group = match data["group"].as_str() {
        None | Some("") => "",
        Some(_) => text(data, "group", 60)?,
    };
    let mut body = json!({"creator":text(data,"creator",100)?,"description":text(data,"description",12000)?});
    t.query_opt(
        "SELECT id FROM dream WHERE id=$1 AND owner_id=$2 FOR UPDATE",
        &[&dream, &uid],
    )
    .await?
    .ok_or(MISSING)?;
    let before = t
        .query_one(
            "SELECT coalesce((SELECT revision FROM listing_details WHERE dream=$1),0)",
            &[&dream],
        )
        .await?
        .get::<_, i64>(0);
    if before != expected {
        return Err(STALE);
    }
    let (icon, images) = match predecoded {
        Some(pre) if pre.dream == dream && pre.expected == expected => (pre.icon, pre.images),
        _ => decode_pictures(data).await?,
    };
    body["images"] = json!(images);
    if body.to_string().len() > 900_000 {
        return Err(INVALID);
    }
    t.execute(
        "UPDATE dream SET title=$2,about=$3,category=$4 WHERE id=$1",
        &[&dream, &title, &summary, &category],
    )
    .await?;
    t.execute("INSERT INTO listing_details(dream,revision,icon,category_group,content) VALUES($1,$2,$3,$4,$5)
      ON CONFLICT(dream) DO UPDATE SET revision=excluded.revision,icon=excluded.icon,
      category_group=excluded.category_group,content=excluded.content",&[&dream,&(before+1),&icon,&group,&body]).await?;
    Ok(json!({"revision":before+1}))
}

pub(super) async fn reviews(t: &Transaction<'_>, uid: Uuid, data: &Value) -> Res<Value> {
    let dream = id(data, "dream")?;
    Ok(list(
        t.query(
            "SELECT jsonb_build_object('id',r.public_id,'text',r.body,'score',r.score,
   'mine',r.traveler_id=$2,'updated',r.updated,'revision',r.revision,'hidden',r.hidden)
   FROM review r JOIN dream d ON r.dream_id=d.id WHERE d.id=$1 AND NOT d.unlisted
   AND d.current_digest IS NOT NULL AND (NOT r.hidden OR r.traveler_id=$2)
   ORDER BY (r.traveler_id=$2) DESC,r.updated DESC,r.public_id LIMIT 100",
            &[&dream, &uid],
        )
        .await?,
    ))
}
pub(super) async fn review(
    t: &Transaction<'_>,
    uid: Uuid,
    delete: bool,
    data: &Value,
) -> Res<Value> {
    let dream = id(data, "dream")?;
    let rev = match data.get("revision") {
        Some(v) => v.as_i64().filter(|n| *n >= 0).ok_or(INVALID)?,
        None => 0,
    };
    let changed = if delete {
        t.execute(
            "DELETE FROM review WHERE dream_id=$1 AND traveler_id=$2 AND revision=$3",
            &[&dream, &uid, &rev],
        )
        .await?
    } else {
        let score = data["score"]
            .as_i64()
            .filter(|s| (1..=5).contains(s))
            .ok_or(Fault(400, "INVALID_SCORE"))? as i32;
        let body = text(data, "text", 2000)?;
        if rev == 0 {
            t.execute(
                "INSERT INTO review(dream_id,traveler_id,score,body) SELECT id,$2,$3,$4 FROM dream
         WHERE id=$1 AND NOT unlisted AND current_digest IS NOT NULL ON CONFLICT DO NOTHING",
                &[&dream, &uid, &score, &body],
            )
            .await?
        } else {
            t.execute("UPDATE review SET score=$3,body=$4,updated=now(),revision=revision+1
         WHERE dream_id=$1 AND traveler_id=$2 AND revision=$5 AND NOT hidden
         AND EXISTS(SELECT 1 FROM dream WHERE id=$1 AND current_digest IS NOT NULL AND NOT unlisted)",
         &[&dream,&uid,&score,&body,&rev]).await?
        }
    };
    if changed == 0 {
        return Err(Fault(409, "STALE_REVIEW"));
    }
    Ok(json!({"saved":true,"revision":if delete{0}else{rev+1}}))
}
pub(super) async fn report(
    t: &Transaction<'_>,
    uid: Uuid,
    data: &Value,
    studio: bool,
) -> Res<Value> {
    let dream = id(data, "dream")?;
    let kind = field(data, "kind", 10)?;
    let reason = text(data, "reason", 2400)?;
    let review = if data["review"].is_null() {
        None
    } else {
        Some(id(data, "review")?)
    };
    let revision=match (studio,kind,review) {
    (false,"review"|"appeal",Some(r))=>{
        let row=t.query_opt("SELECT traveler_id,hidden,revision FROM review WHERE dream_id=$1 AND public_id=$2 FOR SHARE",&[&dream,&r]).await?.ok_or(MISSING)?;
        let own=row.get::<_,Uuid>(0)==uid;
        if (kind=="appeal")!=own || (!own && row.get::<_,bool>(1)){return Err(MISSING)}
        row.get::<_,i64>(2)
    }
    (false,"dream",None)|(true,"appeal",None)=>{
        t.query_opt("SELECT coalesce(l.revision,0) FROM dream d LEFT JOIN listing_details l ON l.dream=d.id
         WHERE d.id=$1 AND d.current_digest IS NOT NULL AND ((NOT $2 AND NOT d.unlisted) OR
          ($2 AND d.owner_id=$3 AND d.unlisted)) FOR SHARE OF d",&[&dream,&studio,&uid]).await?.ok_or(MISSING)?.get(0)
    }
    _=>return Err(INVALID)
 };
    if t.query_one(
        "SELECT count(*) FROM listing_report WHERE sender=$1 AND created>now()-interval '1 hour'",
        &[&uid],
    )
    .await?
    .get::<_, i64>(0)
        >= 20
    {
        return Err(Fault(429, "REPORT_LIMIT"));
    }
    let case = t
        .query_opt(
            "INSERT INTO listing_report(dream,sender,review_id,kind,reason,subject_revision)
    VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING RETURNING id",
            &[&dream, &uid, &review, &kind, &reason, &revision],
        )
        .await?
        .ok_or(Fault(409, "ALREADY_REPORTED"))?;
    Ok(json!({"id":case.get::<_,Uuid>(0)}))
}
pub(super) async fn queue(t: &Transaction<'_>, uid: Uuid, admin: bool) -> Res<Value> {
    let sql = if admin {
        "SELECT jsonb_build_object('id',p.id,'title',d.title,'kind',p.kind,'created',p.created,
       'reason',p.reason,'review',p.review_id,'body',CASE WHEN p.review_id IS NULL THEN d.about ELSE r.body END,
       'canAct',CASE WHEN p.review_id IS NULL THEN coalesce(l.revision,0)=p.subject_revision ELSE
        coalesce(r.revision=p.subject_revision,false) END,
       'hidden',CASE WHEN p.review_id IS NULL THEN d.unlisted ELSE r.hidden END)
     FROM listing_report p JOIN dream d ON d.id=p.dream
     LEFT JOIN listing_details l ON l.dream=d.id LEFT JOIN review r ON r.public_id=p.review_id
     WHERE p.decision IS NULL AND p.sender<>$1 ORDER BY p.created,p.id LIMIT 100"
    } else {
        "SELECT jsonb_build_object('id',p.id,'title',d.title,'kind',p.kind,'created',p.created,
      'decision',p.decision,'resolution',p.resolution,'resolved',p.resolved)
     FROM listing_report p JOIN dream d ON d.id=p.dream WHERE p.sender=$1 ORDER BY p.created DESC LIMIT 100"
    };
    Ok(list(t.query(sql, &[&uid]).await?))
}
pub(super) async fn decide(t: &Transaction<'_>, uid: Uuid, data: &Value) -> Res<Value> {
    let case = id(data, "id")?;
    let decision = field(data, "decision", 10)?;
    let note = text(data, "resolution", 1200)?;
    let row = t
        .query_opt(
            "SELECT dream,review_id,subject_revision,kind FROM listing_report WHERE id=$1
   AND decision IS NULL AND sender<>$2 FOR UPDATE",
            &[&case, &uid],
        )
        .await?
        .ok_or(STALE)?;
    let app: Uuid = row.get(0);
    let review: Option<Uuid> = row.get(1);
    let rev: i64 = row.get(2);
    let appeal = row.get::<_, String>(3) == "appeal";
    if decision != "dismiss" {
        let hide = match decision {
            "hide" if !appeal => true,
            "restore" if appeal => false,
            _ => return Err(INVALID),
        };
        let changed = if let Some(r) = review {
            t.execute(
                "UPDATE review SET hidden=$3,revision=revision+1 WHERE public_id=$1
       AND revision=$2 AND hidden<>$3 AND traveler_id<>$4",
                &[&r, &rev, &hide, &uid],
            )
            .await?
        } else {
            t.query_opt(
                "SELECT id FROM dream WHERE id=$1 AND owner_id<>$2 FOR UPDATE",
                &[&app, &uid],
            )
            .await?
            .ok_or(STALE)?;
            t.execute(
                "UPDATE dream SET unlisted=$3 WHERE id=$1 AND unlisted<>$3 AND
       coalesce((SELECT revision FROM listing_details WHERE dream=$1),0)=$2",
                &[&app, &rev, &hide],
            )
            .await?
        };
        if changed != 1 {
            return Err(STALE);
        }
    }
    t.execute("UPDATE listing_report SET decision=$2,operator=$3,resolution=$4,resolved=now() WHERE id=$1",&[&case,&decision,&uid,&note]).await?;
    t.execute(
        "INSERT INTO event_log(actor,action,detail) VALUES($1,'moderateListing',$2)",
        &[&uid, &json!({"case":case,"dream":app,"decision":decision})],
    )
    .await?;
    Ok(json!({"resolved":true}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pictures_reencodes_valid_png_and_rejects_svg_or_invalid_headers() {
        let mut png = Vec::new();
        image::codecs::png::PngEncoder::new(&mut png)
            .write_image(&[255u8, 0, 128, 255], 1, 1, image::ExtendedColorType::Rgba8)
            .unwrap();
        let data_url = format!("data:image/png;base64,{}", STANDARD.encode(&png));
        let (icon, imgs) = pictures(json!({
            "icon": data_url,
            "images": [{"src": data_url, "alt": "preview"}]
        }))
        .unwrap();
        assert!(icon.starts_with("data:image/png;base64,"));
        assert_eq!(imgs.len(), 1);
        assert!(imgs[0]["src"].as_str().unwrap().starts_with("data:image/jpeg;base64,"));

        // SVG and external links must always be rejected.
        assert!(
            pictures(json!({
                "icon": "data:image/svg+xml;base64,PHN2Zy8+",
                "images": []
            }))
            .is_err()
        );
        assert!(
            pictures(json!({
                "icon": "",
                "images": [{"src": "https://evil.example/a.png", "alt": "bad"}]
            }))
            .is_err()
        );
    }
}
