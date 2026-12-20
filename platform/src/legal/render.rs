//! Render from reviewed facts. The public projection never includes draft notes,
//! markup is always displayed as text, and an unfilled slot blocks publication.
use super::*;
use std::collections::BTreeSet;

const BASE: [(&str, &str); 13] = [
    ("name", "服务名称"),
    ("operator", "运营主体"),
    ("role", "责任分工"),
    ("address", "联络地址"),
    ("support", "支持联络"),
    ("privacy", "隐私联络"),
    ("region", "适用地域"),
    ("service", "功能与平台"),
    ("age", "年龄与使用资格"),
    ("cost", "收费与配额"),
    ("leave", "退出与导出"),
    ("rights", "权利、举报与申诉渠道"),
    ("minors", "未成年人安排"),
];
const SPECIAL: [(&str, &str); 6] = [
    ("sensitive", "敏感信息"),
    ("public", "公开发布"),
    ("automated", "自动决策"),
    ("cookies", "设备与 Cookie"),
    ("push", "通知"),
    ("ai", "第三方 AI"),
];
const RECEIVERS: [(&str, &str); 2] = [
    ("recipients", "接收方、分工、联络和保障"),
    ("crossBorder", "跨境依据及保障"),
];
const PROCESS: [(&str, &str); 15] = [
    ("code", "用途编号"),
    ("purpose", "处理目的"),
    ("trigger", "触发时机"),
    ("subjects", "信息主体"),
    ("fields", "字段与来源"),
    ("impact", "必要性与拒绝影响"),
    ("basis", "适用依据"),
    ("storage", "位置、区域、公开性与保护方式"),
    ("recipient", "接收方与访问方式"),
    ("start", "留存起点与终止条件"),
    ("expiry", "到期处置与保全例外"),
    ("permissions", "关联权限与敏感性"),
    ("consent", "同意与撤回入口"),
    ("owner", "负责方与权利渠道"),
    ("assessment", "评估与复核依据"),
];

fn template(dream: bool) -> (&'static str, &'static str) {
    if dream {
        (
            include_str!("../../../apps/web/v2/legal/dream-terms.md"),
            include_str!("../../../apps/web/v2/legal/dream-privacy.md"),
        )
    } else {
        (
            include_str!("../../../apps/web/v2/legal/terms.md"),
            include_str!("../../../apps/web/v2/legal/privacy.md"),
        )
    }
}

pub(super) fn editor(dream: bool) -> Value {
    let (terms, privacy) = template(dream);
    json!({"template":{"terms":terms,"privacy":privacy},"fields":([BASE.as_slice(),SPECIAL.as_slice(),RECEIVERS.as_slice()].concat()),"process":PROCESS})
}

fn valid(s: &str, max: usize) -> bool {
    let lower = s.to_ascii_lowercase();
    !s.trim().is_empty()
        && s.len() <= max
        && !s.chars().any(|c| {
            c.is_control() && !matches!(c, '\n' | '\r' | '\t')
                || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
        })
        && ![
            "{{",
            "}}",
            "<",
            ">",
            "![",
            "](",
            "example.com",
            "example.org",
            "example.net",
            ".invalid",
            ".test",
            "待填",
            "占位",
            "todo",
            "tbd",
        ]
        .iter()
        .any(|x| lower.contains(x))
}
fn contact(value: &str) -> bool {
    let Some((local, domain)) = value.trim().split_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.len() <= 64
        && local
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-+_".contains(&c))
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && domain.contains('.')
        && domain.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}
fn block(v: &Value, fields: &[(&str, &str)], missing: &mut Vec<String>) -> String {
    fields
        .iter()
        .map(|&(key, name)| {
            let text = v[key].as_str().unwrap_or("").trim();
            if !valid(text, 2048) || (matches!(key, "support" | "privacy") && !contact(text)) {
                missing.push(name.to_owned());
            }
            format!("{name}　{text}")
        })
        .collect::<Vec<_>>()
        .join("\n")
}
fn substitute(template: &str, required: &[(&str, String)]) -> Option<String> {
    let mut text = template.replace("\r\n", "\n");
    for (token, replacement) in required {
        if text.matches(token).count() != 1 {
            return None;
        }
        text = text.replace(token, replacement);
    }
    valid(&text, 96_000).then_some(text)
}
pub(super) fn render(
    instance: Uuid,
    scope: &str,
    revision: i64,
    prior: Option<&str>,
    draft: &Value,
    context: &Value,
    review_day: &str,
) -> Value {
    let dream = scope != "hotel";
    let (terms_template, privacy_template) = template(dream);
    let custom = draft["mode"] == "custom";
    let mut missing = Vec::new();
    if !custom && draft["mode"] != "default" {
        missing.push("正文类型".into());
    }
    let facts = &draft["facts"];
    let language = draft["language"].as_str().unwrap_or("");
    if language != "zh-CN" && !custom
        || language.len() > 30
        || language.len() < 2
        || !language
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
    {
        missing.push("语言".into());
    }
    let profile = block(facts, &BASE[..7], &mut missing);
    let terms = block(facts, &BASE[7..12], &mut missing);
    let minors = block(facts, &BASE[12..], &mut missing);
    let controls = block(facts, &SPECIAL, &mut missing);
    let recipients = block(facts, &RECEIVERS, &mut missing);
    let signed = if dream {
        format!(
            "\n所属酒店　{}\n已核对的梦境　{} · {}\n发布包摘要　{}",
            context["hotel"].as_str().unwrap_or(""),
            context["dream"].as_str().unwrap_or(""),
            context["version"].as_str().unwrap_or(""),
            context["package"].as_str().unwrap_or("")
        )
    } else {
        String::new()
    };
    let header = format!(
        "{profile}{signed}\n适用酒店编号　{instance}\n版本　{revision} · {language}\n发布及生效日期　{review_day} UTC"
    );
    let mut uses = Vec::new();
    let mut optional = Vec::new();
    let mut seen = BTreeSet::new();
    let processes = draft["uses"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    if processes.is_empty() || processes.len() > 20 {
        missing.push("处理清单（1 至 20 项）".into());
    }
    for (ix, row) in processes.iter().take(20).enumerate() {
        let mut errors = Vec::new();
        let line = block(row, &PROCESS, &mut errors);
        let code = row["code"].as_str().unwrap_or("");
        if code.is_empty()
            || code.len() > 64
            || !code
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            || !seen.insert(code)
        {
            errors.push("唯一用途编号".into());
        }
        let days = row["onlineDays"].as_u64().unwrap_or(0);
        let archive = row["archiveDays"].as_u64().unwrap_or(0);
        if days == 0 || archive < days || archive > 36500 {
            errors.push("在线和副本清理期限".into());
        }
        let choice = match row["optional"].as_bool() {
            Some(true) => {
                optional.push(json!({"code":code,"purpose":row["purpose"],"recipient":row["recipient"],"fields":row["fields"],"impact":row["impact"],"start":row["start"],"onlineDays":days,"archiveDays":archive}));
                "另行选择"
            }
            Some(false) => "必要处理",
            None => {
                errors.push("必要性类型".into());
                ""
            }
        };
        missing.extend(errors.into_iter().map(|e| format!("用途 {} · {e}", ix + 1)));
        uses.push(format!(
            "{line}\n处理类型　{choice}\n在线清理上限　{days} 天\n副本清理上限　{archive} 天"
        ));
    }
    if optional.is_empty() {
        uses.push("无可选处理。".into());
    }
    let flows = context["flows"].as_str().unwrap_or("");
    if draft["reviewedFlows"] != context["flowsDigest"] || flows.is_empty() {
        missing.push("复核实际权限及数据流".into());
    }
    uses.push(format!("经核对的权限与服务\n{flows}"));
    let body = |key: &str, default: &str| {
        if custom {
            draft[key].as_str().unwrap_or("").to_owned()
        } else {
            default.to_owned()
        }
    };
    let name = if dream { "梦境" } else { "酒店" };
    let keys = [
        "信息",
        "服务条件",
        "处理清单",
        "特殊处理说明",
        "接收与跨境说明",
    ]
    .map(|title| format!("{{{{{name}{title}}}}}"));
    let agreement = substitute(
        &body("terms", terms_template),
        &[(&keys[0], header.clone()), (&keys[1], terms)],
    );
    let privacy = substitute(
        &body("privacy", privacy_template),
        &[
            (&keys[0], header),
            (&keys[2], uses.join("\n\n")),
            (&keys[3], format!("{minors}\n{controls}")),
            (&keys[4], recipients),
        ],
    );
    if agreement.is_none() || privacy.is_none() {
        missing.push("正文及必填事实表".into());
    }
    if !missing.is_empty() {
        return json!({"missing":missing});
    }
    let agreement = agreement.unwrap();
    let privacy = privacy.unwrap();
    let mut result = json!({"instance":instance,"scope":scope,"revision":revision,"prior":prior,"language":language,"date":review_day,
 "mode":draft["mode"],"name":facts["name"],"operator":facts["operator"],"contact":facts["privacy"],"rights":facts["rights"],
 "template":digest(format!("{terms_template}\n{privacy_template}").as_bytes()),
 "agreementDigest":digest(agreement.as_bytes()),"privacyDigest":digest(privacy.as_bytes()),
 "terms":agreement,"privacy":privacy,"context":context,"optional":optional});
    result["digest"] = json!(digest(result.to_string().as_bytes()));
    json!({"missing":[],"snapshot":result})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn templates_require_all_facts_and_use_literal_text() {
        assert!(substitute("正文 {{酒店信息}}", &[("{{酒店信息}}", "主体".into())]).is_some());
        for invalid in [
            "正文",
            "{{酒店信息}}{{酒店信息}}",
            "{{酒店信息}} <img>",
            "{{酒店信息}} {{字段}}",
            "{{酒店信息}} ![remote](https://host)",
        ] {
            assert!(substitute(invalid, &[("{{酒店信息}}", "主体".into())]).is_none());
        }
        assert!(!valid("a@example.org", 100));
        assert!(!contact("missing@host"));
        assert!(!contact("hidden@x@host.org"));
        assert!(!valid("ab\u{202e}", 100));
        assert!(!valid("待填", 100));
    }
}
