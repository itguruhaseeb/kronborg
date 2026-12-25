//! Serves the console, which is compiled into the binary.

use axum::http::{HeaderValue, Uri, header};
use axum::response::{IntoResponse, Response};

#[derive(rust_embed::RustEmbed)]
#[folder = "../../console/dist"]
struct Assets;

pub async fn serve(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let (path, file) = match Assets::get(path) {
        Some(f) => (path, f),
        // The console does its own routing, so any other page is the same document.
        None if !path.contains('.') => match Assets::get("index.html") {
            Some(f) => ("index.html", f),
            None => return (axum::http::StatusCode::NOT_FOUND, "This build has no console.").into_response(),
        },
        None => return axum::http::StatusCode::NOT_FOUND.into_response(),
    };
    let mut r = file.data.into_owned().into_response();
    let h = r.headers_mut();
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    if let Ok(v) = HeaderValue::from_str(mime.essence_str()) {
        h.insert(header::CONTENT_TYPE, v);
    }
    // Asset names contain a content hash.
    let cache = if path.starts_with("assets/") { "public, max-age=31536000, immutable" } else { "no-cache" };
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    r
}
