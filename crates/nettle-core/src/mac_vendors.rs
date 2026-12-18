// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline IEEE MAC assignment lookup. The longest matching prefix wins.
//! A registered assignee may be a chipset or adapter vendor, not the device brand.
const DATA: &[u8] = include_bytes!("../data/mac-vendors.bin");
const RECORD: usize = 14;

fn u32_at(offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        DATA.get(offset..offset + 4)?.try_into().ok()?,
    ))
}
fn key_at(index: usize) -> Option<u64> {
    let offset = 4 + index * RECORD;
    Some(u64::from_le_bytes(
        DATA.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

/// Returns the registered organization for a globally administered unicast MAC.
pub fn manufacturer(mac: &str) -> Option<&'static str> {
    let mut value = 0u64;
    let mut digits = 0;
    for c in mac.bytes() {
        if matches!(c, b':' | b'-' | b'.') {
            continue;
        }
        let nibble = (c as char).to_digit(16)?;
        if digits >= 12 {
            return None;
        }
        value = (value << 4) | u64::from(nibble);
        digits += 1;
    }
    if digits != 12 || (value >> 40) & 3 != 0 {
        return None;
    }
    let count = u32_at(0)? as usize;
    for bits in [36u32, 28, 24] {
        let mask = (1u64 << (48 - bits)) - 1;
        let key = (u64::from(bits) << 48) | (value & !mask);
        let (mut lo, mut hi) = (0, count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match key_at(mid)?.cmp(&key) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    let pos = 4 + mid * RECORD;
                    let offset = u32_at(pos + 8)? as usize;
                    let len =
                        u16::from_le_bytes(DATA.get(pos + 12..pos + 14)?.try_into().ok()?) as usize;
                    let base = 4 + count * RECORD;
                    return std::str::from_utf8(DATA.get(base + offset..base + offset + len)?).ok();
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lookup_and_reject_private_or_invalid() {
        assert_eq!(
            manufacturer("28:6F:B9:00:00:01"),
            Some("Nokia Shanghai Bell Co., Ltd.")
        );
        assert_eq!(
            manufacturer("28-6f-b9-00-00-01"),
            manufacturer("28:6F:B9:00:00:01")
        );
        assert_eq!(manufacturer("02:6F:B9:00:00:01"), None);
        assert_eq!(manufacturer("29:6F:B9:00:00:01"), None);
        assert_eq!(manufacturer("invalid"), None);
    }
    #[test]
    fn matches_medium_and_small_assignments() {
        assert_eq!(manufacturer("C8:5C:E2:70:00:01"), Some("SYNERGY SYSTEMS AND SOLUTIONS"));
        assert_eq!(manufacturer("8C:1F:64:AF:A0:01"), Some("DATA ELECTRONIC DEVICES, INC"));
    }
}
