// SPDX-License-Identifier: GPL-3.0-or-later
use std::{fmt, net::IpAddr};

const MAX_NAME: usize = 253;

/// A lower case name without a dot at the end, such as `example.com`. It stands for its subdomains
/// too.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Domain(String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadDomain {
    Empty,
    TooLong,
    IpAddress,
    Localhost,
    /// `com` or `co.uk`: this would block a whole part of the internet.
    PublicSuffix,
    /// The caller can convert it first, for example with `new URL()` in the interface.
    NotAscii,
    Invalid,
}

impl fmt::Display for BadDomain {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "Enter a website, for example example.com.",
            Self::TooLong => "This name is too long for a website.",
            Self::IpAddress => "This is an IP address. Enter the name of a website.",
            Self::Localhost => "This is the name of this computer, not a website.",
            Self::PublicSuffix => "This covers too many websites. Add the name before it, for example example.com.",
            Self::NotAscii => "Enter this name in its xn-- form.",
            Self::Invalid => "This is not the name of a website.",
        })
    }
}

impl std::error::Error for BadDomain {}

impl Domain {
    /// Accepts a name or a whole address: `https://www.Example.com/path` gives `example.com`. A
    /// `www.` in front goes away, unless only a public suffix would be left.
    pub fn from_user(input: &str, is_suffix: &dyn Fn(&str) -> bool) -> Result<Self, BadDomain> {
        let mut name = input.trim();
        if let Some((scheme, rest)) = name.split_once("://") {
            if scheme.is_empty() || !scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b)) {
                return Err(BadDomain::Invalid);
            }
            name = rest;
        }
        name = name.split(['/', '?', '#', '\\']).next().unwrap_or_default();
        name = name.rsplit('@').next().unwrap_or_default();
        if name.starts_with('[') || name.parse::<IpAddr>().is_ok() {
            return Err(BadDomain::IpAddress);
        }
        if let Some((host, port)) = name.split_once(':') {
            if !port.bytes().all(|b| b.is_ascii_digit()) {
                return Err(BadDomain::Invalid);
            }
            name = host;
        }
        let name = Self::from_list(name, is_suffix)?;
        Ok(match name.0.strip_prefix("www.") {
            Some(rest) if !too_broad(rest, is_suffix) => Self(rest.into()),
            _ => name,
        })
    }

    /// Accepts only a name, with an optional `*.` in front and a dot at the end. An address with a
    /// path is refused: a list means that one page with it, not the whole website.
    pub(crate) fn from_list(name: &str, is_suffix: &dyn Fn(&str) -> bool) -> Result<Self, BadDomain> {
        let name = name.strip_prefix("*.").unwrap_or(name);
        let name = name.strip_suffix('.').unwrap_or(name);
        if name.is_empty() {
            return Err(BadDomain::Empty);
        }
        if !name.is_ascii() {
            return Err(BadDomain::NotAscii);
        }
        if name.len() > MAX_NAME {
            return Err(BadDomain::TooLong);
        }
        if !is_host_name(name.as_bytes()) {
            return Err(BadDomain::Invalid);
        }
        let name = name.to_ascii_lowercase();
        let last = name.rsplit('.').next().unwrap_or_default();
        // Browsers read `127.1` and `0x7f.1` as addresses too.
        if last.bytes().all(|b| b.is_ascii_digit()) || last.starts_with("0x") {
            return Err(BadDomain::IpAddress);
        }
        if last == "localhost" || name == "localhost.localdomain" {
            return Err(BadDomain::Localhost);
        }
        if too_broad(&name, is_suffix) {
            return Err(BadDomain::PublicSuffix);
        }
        Ok(Self(name))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::borrow::Borrow<str> for Domain {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn too_broad(name: &str, is_suffix: &dyn Fn(&str) -> bool) -> bool {
    !name.contains('.') || is_suffix(name)
}

/// Underscores are not allowed in the name of a website, but they exist.
pub(crate) fn is_host_name(name: &[u8]) -> bool {
    name.len() <= MAX_NAME
        && name.split(|b| *b == b'.').all(|label| {
            (1..=63).contains(&label.len()) && label.iter().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(b))
        })
}

/// A small check without data: `com`, and names like `co.uk`.
pub fn is_public_suffix(name: &str) -> bool {
    match name.split_once('.') {
        None => true,
        Some((second, top)) => {
            top.len() == 2 && ["ac", "co", "com", "edu", "gov", "mil", "net", "org"].contains(&second)
        }
    }
}

/// The name and each name above it, longest first: `a.b.com`, `b.com`, `com`.
pub(crate) fn parents(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), |name| name.split_once('.').map(|(_, rest)| rest))
}
