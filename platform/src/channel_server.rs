use super::tls_channel::{PROTOCOL, accepts};
use axum::{
    extract::Request,
    http::{Method, StatusCode, Version, header},
    response::Response,
};

pub fn requested(req: &Request) -> bool {
    let h = req.headers();
    req.method() == Method::GET
        && req.version() == Version::HTTP_11
        && req.uri().query().is_none()
        && accepts(h)
        && !h.contains_key(header::TRANSFER_ENCODING)
        && h.get(header::CONTENT_LENGTH).is_none_or(|v| v == "0")
}
pub fn switching() -> Response {
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::UPGRADE, PROTOCOL)
        .header(header::CONNECTION, "Upgrade")
        .body(axum::body::Body::empty())
        .unwrap()
}
