use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

fn sample() -> Value {
    crate::program::compile(include_bytes!("../../fixtures/programs/points/dream.json")).unwrap()
}

#[test]
fn active_frontend_and_registered_contract_required() {
    let mut p = sample();
    let input = json!({"source":"main","name":"points.claim","actionVersion":1});
    assert!(declared(&p, "functionAccess", &input).is_ok());
    p["layers"]["main"]["allow"] = json!([]);
    assert!(declared(&p, "functionAccess", &input).is_err());
    for (field, value) in [
        ("access", json!("owner")),
        ("classification", json!("private")),
        ("encrypted", json!(true)),
        ("location", json!("local")),
    ] {
        let mut m = sample();
        m["resources"][0][field] = value;
        assert!(validate(&m).is_err());
    }
    let mut m = sample();
    m["actions"][0]["cloud"]["url"] = json!("https://example.com");
    assert!(validate(&m).is_err());
    m["actions"][0]["cloud"] = json!({"operation":"compute"});
    assert!(validate(&m).is_err());
}

#[tokio::test]
#[ignore = "requires the two wasm32-wasip1 fixtures built in platform/ci.sh"]
async fn wasi_reactor_is_confined_to_the_guest_interface() {
    let dir = std::env::var_os("DDH_WASI_FIXTURES").expect("missing WASI fixture directory");
    let mut m = sample();
    for name in ["reactor", "clock"] {
        let path = std::path::Path::new(&dir).join(format!("{name}.wasm"));
        let bytes = std::fs::read(path).unwrap();
        m["layers"]["issuer"]["sha256"] = json!(digest(&bytes));
        m["layers"]["issuer"]["body"] = json!(URL_SAFE_NO_PAD.encode(&bytes));
        let result = engine::execute(&m, &m["actions"][0], json!({"input":{}})).await;
        if name == "clock" {
            assert_eq!(result.unwrap_err().1, "IMPORT_DENIED");
        } else {
            let (value, fuel) = result.unwrap();
            assert_eq!(
                value,
                json!({"amount":10,"awarded":true,"balance":10,"day":"fixture"})
            );
            assert!(fuel > 0);
        }
    }
}

#[tokio::test]
async fn no_network_import_and_bounded_fuel() {
    let mut m = sample();
    let import = b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0\x02\x07\x01\x01m\x01f\0\0";
    // (memory (export "memory") 1)
    // (func (export "ddh_input") (param i32) (result i32) i32.const 0)
    // (func (export "ddh_invoke") (result i64) (loop br 0) i64.const 0)
    let looping=b"\0asm\x01\0\0\0\x01\x0a\x02\x60\x01\x7f\x01\x7f\x60\0\x01\x7e\x03\x03\x02\0\x01\x05\x03\x01\0\x01\x07\x23\x03\x06memory\x02\0\x09ddh_input\0\0\x0addh_invoke\0\x01\x0a\x10\x02\x04\0\x41\0\x0b\x09\0\x03\x40\x0c\0\x0b\x42\0\x0b";
    for (bytes, error) in [
        (import.as_slice(), "IMPORT_DENIED"),
        (looping.as_slice(), "COMPUTE_LIMIT"),
    ] {
        m["layers"]["issuer"]["sha256"] = json!(digest(bytes));
        m["layers"]["issuer"]["body"] = json!(URL_SAFE_NO_PAD.encode(bytes));
        let err = engine::execute(&m, &m["actions"][0], json!({}))
            .await
            .unwrap_err();
        assert_eq!(err.1, error);
    }
}

#[test]
fn daily_cannot_retarget_other_databases_or_read_private_records() {
    let mut manifest = sample();
    let mut private = manifest["resources"][0].clone();
    private["id"] = json!("personal");
    private["classification"] = json!("private");
    private["access"] = json!("owner");
    private["privacy"] = json!({"purpose":"回顾旅途日记","contents":["日记正文内容"],"revision":1});
    let mut encrypted = private.clone();
    encrypted["id"] = json!("encrypted");
    encrypted["encrypted"] = json!(true);
    manifest["resources"]
        .as_array_mut()
        .unwrap()
        .extend([private, encrypted]);
    assert!(validate(&manifest).is_ok());
    for resource in ["personal", "encrypted", "other-app/ledger", "unknown"] {
        let mut declaration = manifest.clone();
        declaration["actions"][0]["cloud"]["resource"] = json!(resource);
        assert_eq!(validate(&declaration).unwrap_err().1, "INVALID_FUNCTION");
    }
    let mut private_ledger = manifest.clone();
    private_ledger["resources"][0]["classification"] = json!("private");
    assert_eq!(validate(&private_ledger).unwrap_err().1, "INVALID_FUNCTION");
    let mut wrapped = manifest.clone();
    wrapped["resources"][0]["encrypted"] = json!(true);
    wrapped["resources"][0]["encryption"] = json!("server_password_wrapped");
    let err = validate(&wrapped).unwrap_err();
    assert_eq!((err.0, err.1), (403, "PASSWORD_WRAPPED_UNREADABLE"));
    // A legitimate function declaration cannot be edited by its caller.
    for key in ["resource", "table", "readers", "owner", "record"] {
        let input = json!({"source":"main","name":"points.claim","actionVersion":1,
                           "input":{}, (key):"personal"});
        assert_eq!(
            declared(&manifest, "callFunction", &input).unwrap_err().1,
            "INVALID_FUNCTION"
        );
    }
}

#[test]
fn own_progress_is_fixed_to_one_personal_cloud_key() {
    let mut m = sample();
    m["actions"][0]["cloud"] = json!({"operation":"readOwn","resource":"ledger","key":"page"});
    m["actions"][0]["sideEffect"] = json!("none");
    m["resources"][0]["access"] = json!("owner");
    validate(&m).unwrap();
    for (field, value) in [
        ("/actions/0/cloud/key", json!("@daily")),
        ("/actions/0/cloud/key", json!("日".repeat(33))),
        ("/actions/0/cloud/key", json!("")),
        ("/actions/0/cloud/resource", json!("unbound")),
        ("/actions/0/sideEffect", json!("write")),
        ("/actions/0/risk", json!("low")),
        ("/actions/0/audience", json!(["ui", "ai"])),
        ("/actions/0/input", json!({"member":"string"})),
        ("/resources/0/access", json!("function")),
        ("/resources/0/location", json!("local")),
        ("/resources/0/schema/kv", json!(false)),
        ("/resources/0/encrypted", json!(true)),
    ] {
        let mut other = m.clone();
        *other.pointer_mut(field).unwrap() = value;
        assert_eq!(
            validate(&other).unwrap_err().1,
            "INVALID_FUNCTION",
            "{field}"
        );
    }
    m["actions"][0]["cloud"]["member"] = json!("self");
    assert_eq!(validate(&m).unwrap_err().1, "INVALID_FUNCTION");
}
