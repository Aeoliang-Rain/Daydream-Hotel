fn main() {
    if std::env::var("TARGET").is_ok_and(|s| s.ends_with("windows-msvc")) {
        println!("cargo:rustc-link-arg-bin=daydream=/MANIFEST:EMBED");
        // Activate common controls v6 for the native close/remember dialog.
        println!(
            "cargo:rustc-link-arg-bin=daydream=/MANIFESTDEPENDENCY:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'"
        );
    }
}
