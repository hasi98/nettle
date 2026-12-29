// SPDX-License-Identifier: GPL-3.0-or-later
use crate::dns;
use crate::domain::{parents, Domain};
use crate::list::BlockList;
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

/// Why a name is blocked or not. The text is the entry or the id of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision<'a> {
    NotListed,
    AllowedByUser(&'a str),
    BlockedByUser(&'a str),
    BlockedByList(&'a str),
    /// A server for encrypted DNS, or the name that Firefox uses to ask whether to use one.
    BlockedEncryptedDns,
}

impl Decision<'_> {
    pub fn is_blocked(&self) -> bool {
        !matches!(self, Self::NotListed | Self::AllowedByUser(_))
    }
}

/// The user's entries win over the lists. Of these the most specific one wins, and between equal
/// ones the allowed one.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    /// True if allowed.
    user: HashMap<Domain, bool>,
    lists: Vec<(String, Arc<BlockList>)>,
    block_encrypted_dns: bool,
}

impl Rules {
    /// `lists` with an id for each. `block_encrypted_dns` also blocks [`dns::ENCRYPTED_DNS`].
    pub fn new(
        blocked: impl IntoIterator<Item = Domain>,
        allowed: impl IntoIterator<Item = Domain>,
        lists: Vec<(String, Arc<BlockList>)>,
        block_encrypted_dns: bool,
    ) -> Self {
        let blocked = blocked.into_iter().map(|name| (name, false));
        let user = blocked.chain(allowed.into_iter().map(|name| (name, true))).collect();
        Self { user, lists, block_encrypted_dns }
    }

    pub fn decide(&self, name: &str) -> Decision<'_> {
        let name = name.strip_suffix('.').unwrap_or(name);
        let name = if name.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        };
        if !self.user.is_empty() {
            for parent in parents(&name) {
                match self.user.get_key_value(parent) {
                    Some((entry, true)) => return Decision::AllowedByUser(entry.as_str()),
                    Some((entry, false)) => return Decision::BlockedByUser(entry.as_str()),
                    None => {}
                }
            }
        }
        if name == dns::FIREFOX_CANARY || self.block_encrypted_dns && dns::is_encrypted_dns(&name) {
            return Decision::BlockedEncryptedDns;
        }
        match self.lists.iter().find(|(_, list)| list.blocks(&name)) {
            Some((id, _)) => Decision::BlockedByList(id),
            None => Decision::NotListed,
        }
    }
}
