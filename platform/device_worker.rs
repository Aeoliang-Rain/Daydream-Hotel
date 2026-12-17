//! The isolated worker needs WebAssembly. Keep all other documents on their original script policy.
use axum::{
    Router,
    http::{HeaderValue, header},
    routing::get_service,
};
use std::path::Path;
use tower_http::{
    services::{ServeDir, ServeFile},
    set_header::SetResponseHeaderLayer,
};

const POLICY: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

pub(crate) fn assets<S: Clone + Send + Sync + 'static>(
    router: Router<S>,
    root: impl AsRef<Path>,
) -> Router<S> {
    let root = root.as_ref();
    router
        .route(
            "/device/worker.js",
            get_service(ServeFile::new(root.join("device/worker.js"))).layer(
                SetResponseHeaderLayer::overriding(
                    header::CONTENT_SECURITY_POLICY,
                    HeaderValue::from_static(POLICY),
                ),
            ),
        )
        .route(
            "/device/program.worker.js",
            get_service(ServeFile::new(root.join("device/program.worker.js"))).layer(
                SetResponseHeaderLayer::overriding(
                    header::CONTENT_SECURITY_POLICY,
                    HeaderValue::from_static(POLICY),
                ),
            ),
        )
        .route(
            "/device/StudioWorker.js",
            get_service(ServeFile::new(root.join("device/StudioWorker.js"))).layer(
                SetResponseHeaderLayer::overriding(
                    header::CONTENT_SECURITY_POLICY,
                    // A single bundled worker validates and executes guest Wasm.
                    // It has no imports, network access or HTML document privileges.
                    HeaderValue::from_static("default-src 'none'; script-src 'wasm-unsafe-eval'; connect-src 'none'; worker-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"),
                ),
            ),
        )
        .fallback_service(ServeDir::new(root))
}
