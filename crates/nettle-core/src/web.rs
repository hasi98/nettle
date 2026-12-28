// SPDX-License-Identifier: GPL-3.0-or-later
//! Downloads block lists, and tells whole parts of the internet such as `co.uk` from websites.
use std::io::Read;
use std::time::Duration;

/// To connect, and for each pause while reading.
const PATIENCE: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fetched {
    /// The file is still the one with the given ETag.
    NotModified,
    Done { etag: Option<String> },
}

/// Gets a file over HTTPS and gives it to `on_data` in pieces. An error of `on_data` ends the
/// download.
pub fn fetch(
    url: &str,
    etag: Option<&str>,
    on_data: &mut dyn FnMut(&[u8]) -> Result<(), String>,
) -> Result<Fetched, String> {
    use reqwest::{header, StatusCode};
    let client = reqwest::blocking::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::limited(5))
        .user_agent("Nettle")
        .connect_timeout(PATIENCE)
        .timeout(PATIENCE)
        .build()
        .map_err(|e| e.to_string())?;
    let mut request = client.get(url);
    if let Some(etag) = etag {
        request = request.header(header::IF_NONE_MATCH, etag);
    }
    let mut response = request.send().map_err(|e| e.without_url().to_string())?;
    match response.status() {
        StatusCode::OK => {}
        StatusCode::NOT_MODIFIED if etag.is_some() => return Ok(Fetched::NotModified),
        status => return Err(format!("the server answered {status}")),
    }
    let etag = response.headers().get(header::ETAG);
    let etag = etag.and_then(|e| e.to_str().ok()).filter(|e| e.len() <= 256).map(String::from);
    let mut buffer = vec![0; 64 * 1024];
    loop {
        match response.read(&mut buffer) {
            Ok(0) => return Ok(Fetched::Done { etag }),
            Ok(n) => on_data(&buffer[..n])?,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// `com` and `co.uk`, but not `github.io`, which is a part that a company gives away.
pub fn is_public_suffix(name: &str) -> bool {
    psl::suffix(name.as_bytes())
        .is_some_and(|s| s.typ() == Some(psl::Type::Icann) && s.as_bytes().len() == name.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_suffixes() {
        for name in ["com", "co.uk", "com.lk"] {
            assert!(is_public_suffix(name), "{name}");
        }
        for name in ["example.com", "github.io", "blogspot.com", "example.co.uk", ""] {
            assert!(!is_public_suffix(name), "{name}");
        }
    }
}
