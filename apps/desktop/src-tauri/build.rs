fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-env-changed=TAURI_CONFIG");
        let is_preview = std::env::var_os("CARGO_FEATURE_PREVIEW").is_some();
        let raw = std::env::var("TAURI_CONFIG")
            .ok()
            .filter(|s| !s.trim().is_empty());
        if is_preview {
            let raw = raw.unwrap_or_else(|| {
                panic!(
                    "preview build requires TAURI_CONFIG with identifier org.daydream.hotel.preview"
                )
            });
            let v: serde_json::Value = serde_json::from_str(&raw)
                .unwrap_or_else(|_| panic!("TAURI_CONFIG must be valid JSON for preview builds"));
            assert_eq!(
                v.get("identifier").and_then(|x| x.as_str()),
                Some("org.daydream.hotel.preview"),
                "preview build must use identifier org.daydream.hotel.preview"
            );
        } else if let Some(raw) = raw {
            let v: serde_json::Value = serde_json::from_str(&raw)
                .unwrap_or_else(|_| panic!("TAURI_CONFIG must be valid JSON"));
            if let Some(identifier) = v.get("identifier") {
                assert_eq!(
                    identifier.as_str(),
                    Some("org.daydream.hotel"),
                    "stable build must use identifier org.daydream.hotel"
                );
            }
        }
        tauri_build::build();
    }
}
