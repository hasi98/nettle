// SPDX-License-Identifier: GPL-3.0-or-later
//! Blocking websites, ads and trackers: names, block lists, the decision, and the parsers that find
//! the name in network traffic. Pure logic without I/O or a clock. The Windows and Linux copies are
//! identical.
//!
//! **Setting up.** Turn what the user typed into a [`Domain`] with [`Domain::from_user`]. Read a
//! block list with [`ListParser`]: `feed` it pieces of the file, then `finish`. Put both into
//! [`Rules`]. All names include their subdomains. Where a function wants `is_suffix`, pass a check
//! against the public suffix list, or [`is_public_suffix`], a small one.
//!
//! **Deciding.** [`Rules::decide`] takes a name from the network and gives a [`Decision`] with the
//! reason. It does not change anything, so an `Arc<Rules>` can be shared and swapped.
//!
//! **DNS.** [`dns::parse_query`] for a UDP payload, [`dns::parse_tcp`] for a TCP stream. If the
//! decision is to block, send [`dns::Query::refusal`] back to the program (with
//! [`dns::tcp_frame`] for TCP) and drop the query.
//!
//! **TLS.** [`tls::parse`] takes the first bytes that a program sends on a connection. On
//! [`Parse::NeedMore`] add the next segment and call it again, up to [`tls::MAX_HELLO`] bytes.
//!
//! **QUIC.** One [`quic::Initials`] for each connection (addresses and ports). `push` every UDP
//! payload the program sends until the answer is not [`Parse::NeedMore`].
//!
//! [`Parse::Invalid`] means: not what this parser is for, let it pass. No parser panics or keeps
//! more than a fixed amount of memory, whatever it is given.

pub mod dns;
mod domain;
mod list;
pub mod quic;
mod rules;
mod set;
pub mod tls;

pub use domain::{is_public_suffix, BadDomain, Domain};
pub use list::{BlockList, Counts, ListParser, MAX_LINE, MAX_LIST_BYTES};
pub use rules::{Decision, Rules};
pub use set::{DomainSet, MAX_DOMAINS};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parse<T> {
    /// Fine so far, but the end is missing.
    NeedMore,
    Invalid,
    Done(T),
}

/// Reads from the front of a slice.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(head)
    }
    /// A big-endian number of up to 8 bytes.
    fn number(&mut self, len: usize) -> Option<u64> {
        Some(self.take(len)?.iter().fold(0, |n, b| n << 8 | u64::from(*b)))
    }
    /// Bytes that follow their length, which is a number of `len` bytes.
    fn prefixed(&mut self, len: usize) -> Option<&'a [u8]> {
        let n = self.number(len)?;
        self.take(usize::try_from(n).ok()?)
    }
}

#[cfg(test)]
mod tests;
