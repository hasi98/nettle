// SPDX-License-Identifier: GPL-3.0-or-later
use std::collections::hash_map::DefaultHasher;
use std::hash::Hasher;

/// In one set. It can take in some more before it is full.
pub const MAX_DOMAINS: usize = 2_000_000;
/// With duplicates. The space above the maximum keeps a list from causing a sort for every line.
const MAX_BUFFER: usize = MAX_DOMAINS / 4 * 5;
/// Domains for each entry of the index, on average 4 to 8.
const PER_BUCKET: usize = 8;

/// Many domains, each with its subdomains. Keeps only a 64-bit keyed hash of each name: 8 bytes and
/// up to 1 for the index.
///
/// A name that is not in the set matches by accident with a chance of about `2_000_000 / 2^64`
/// for each of its labels, about 1 in 2 * 10^12 for a name with four. The key must be random and
/// secret, so that nobody can make a name that matches on purpose. The hash can change with the
/// version of Rust: never store it.
#[derive(Debug, Clone, Default)]
pub struct DomainSet {
    key: [u8; 16],
    hashes: Vec<u64>,
    /// Where the hashes start whose top bits are the position here, and one more for the end.
    index: Vec<u32>,
    shift: u32,
}

impl DomainSet {
    /// `name` in lower case, without a dot at the end.
    pub fn contains(&self, name: &str) -> bool {
        !self.hashes.is_empty() && hashes(self.key, name).any(|hash| self.has(hash))
    }

    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    /// Bytes on the heap.
    pub fn memory(&self) -> usize {
        self.hashes.capacity() * 8 + self.index.capacity() * 4
    }

    fn has(&self, hash: u64) -> bool {
        let bucket = (hash >> self.shift) as usize;
        let (from, to) = (self.index[bucket] as usize, self.index[bucket + 1] as usize);
        self.hashes[from..to].contains(&hash)
    }
}

/// The hash of each name in `name`, from the last label to the whole name.
fn hashes(key: [u8; 16], name: &str) -> impl Iterator<Item = u64> + '_ {
    let mut hasher = DefaultHasher::new();
    hasher.write(&key);
    name.rsplit('.').map(move |label| {
        hasher.write(label.as_bytes());
        hasher.write(b".");
        hasher.finish()
    })
}

#[derive(Debug)]
pub(crate) struct Builder {
    key: [u8; 16],
    hashes: Vec<u64>,
}

impl Builder {
    pub fn new(key: [u8; 16]) -> Self {
        Self { key, hashes: Vec::new() }
    }

    /// False if the set is full.
    pub fn add(&mut self, name: &str) -> bool {
        if self.hashes.len() >= MAX_BUFFER {
            self.tidy();
            if self.hashes.len() >= MAX_DOMAINS {
                return false;
            }
        }
        self.hashes.extend(hashes(self.key, name).last());
        true
    }

    fn tidy(&mut self) {
        self.hashes.sort_unstable();
        self.hashes.dedup();
    }

    pub fn build(mut self) -> DomainSet {
        self.tidy();
        let mut hashes = self.hashes;
        hashes.shrink_to_fit();
        // At least two buckets, so that the shift is less than 64.
        let buckets = (hashes.len() / PER_BUCKET).max(2).next_power_of_two();
        let shift = 64 - buckets.trailing_zeros();
        let mut index = Vec::with_capacity(buckets + 1);
        let mut at = 0;
        for bucket in 0..buckets as u64 {
            index.push(at as u32);
            while hashes.get(at).is_some_and(|hash| hash >> shift == bucket) {
                at += 1;
            }
        }
        index.push(at as u32);
        DomainSet { key: self.key, hashes, index, shift }
    }
}
