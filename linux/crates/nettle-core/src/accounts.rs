// SPDX-License-Identifier: GPL-3.0-or-later

//! Users and groups, as the system knows them (also those of a network login).

use std::ffi::{CStr, CString};

use libc::{c_char, c_int, gid_t, uid_t};

/// Members of these can usually become root with their own password.
const ADMIN_GROUPS: [&CStr; 3] = [c"sudo", c"wheel", c"admin"];
const MAX_BUFFER: usize = 1 << 20;

struct User {
    name: CString,
    uid: uid_t,
    gid: gid_t,
}

/// Calls one of the `get..._r` functions with a larger buffer until the answer fits. `call` gets the
/// buffer and returns the error number, and what was found.
fn with_buffer<T>(mut call: impl FnMut(&mut [c_char]) -> (c_int, Option<T>)) -> Option<T> {
    let mut buffer: Vec<c_char> = vec![0; 1024];
    loop {
        match call(&mut buffer) {
            (libc::ERANGE, _) if buffer.len() < MAX_BUFFER => buffer = vec![0; buffer.len() * 4],
            (0, found) => return found,
            _ => return None,
        }
    }
}

/// # Safety
/// `entry` must have been filled by a successful call, and its buffer must still exist.
unsafe fn to_user(entry: &libc::passwd) -> User {
    // SAFETY: the system ends the name with a zero.
    User { name: unsafe { CStr::from_ptr(entry.pw_name) }.to_owned(), uid: entry.pw_uid, gid: entry.pw_gid }
}

fn user_by_id(uid: uid_t) -> Option<User> {
    with_buffer(|buffer| {
        // SAFETY: an all-zero passwd is valid, and every pointer lives during the call.
        unsafe {
            let mut entry: libc::passwd = std::mem::zeroed();
            let mut found = std::ptr::null_mut();
            let error = libc::getpwuid_r(uid, &mut entry, buffer.as_mut_ptr(), buffer.len(), &mut found);
            (error, (error == 0 && !found.is_null()).then(|| to_user(&entry)))
        }
    })
}

fn user_by_name(name: &CStr) -> Option<User> {
    with_buffer(|buffer| {
        // SAFETY: as in `user_by_id`.
        unsafe {
            let mut entry: libc::passwd = std::mem::zeroed();
            let mut found = std::ptr::null_mut();
            let error = libc::getpwnam_r(name.as_ptr(), &mut entry, buffer.as_mut_ptr(), buffer.len(), &mut found);
            (error, (error == 0 && !found.is_null()).then(|| to_user(&entry)))
        }
    })
}

/// The number and the listed members of a group.
fn group(name: &CStr) -> Option<(gid_t, Vec<CString>)> {
    with_buffer(|buffer| {
        // SAFETY: an all-zero group is valid, every pointer lives during the call, and the list of
        // members ends with a null pointer.
        unsafe {
            let mut entry: libc::group = std::mem::zeroed();
            let mut found = std::ptr::null_mut();
            let error = libc::getgrnam_r(name.as_ptr(), &mut entry, buffer.as_mut_ptr(), buffer.len(), &mut found);
            let read = (error == 0 && !found.is_null()).then(|| {
                let mut members = Vec::new();
                let mut next = entry.gr_mem;
                while !next.is_null() && !(*next).is_null() {
                    members.push(CStr::from_ptr(*next).to_owned());
                    next = next.add(1);
                }
                (entry.gr_gid, members)
            });
            (error, read)
        }
    })
}

fn groups_of(user: &User) -> Vec<gid_t> {
    let mut groups: Vec<gid_t> = vec![0; 64];
    loop {
        let mut count = groups.len() as c_int;
        // SAFETY: `count` is the size of the list.
        let fits = unsafe { libc::getgrouplist(user.name.as_ptr(), user.gid, groups.as_mut_ptr(), &mut count) } >= 0;
        if fits || groups.len() >= 65_536 {
            groups.truncate(if fits { count.max(0) as usize } else { 0 });
            return groups;
        }
        groups = vec![0; groups.len() * 4];
    }
}

fn is_admin(user: &User) -> bool {
    let groups = groups_of(user);
    user.uid == 0 || ADMIN_GROUPS.iter().filter_map(|name| group(name)).any(|(gid, _)| groups.contains(&gid))
}

/// Whether this user is root, or in a group that can usually become root.
pub fn is_admin_account(uid: u32) -> bool {
    uid == 0 || user_by_id(uid).is_some_and(|user| is_admin(&user))
}

/// Members of a group who can usually become root, without root itself.
pub fn admins_in(name: &CStr) -> Vec<String> {
    let members = group(name).map(|(_, members)| members).unwrap_or_default();
    members
        .iter()
        .filter_map(|member| user_by_name(member))
        .filter(|user| user.uid != 0 && is_admin(user))
        .map(|user| user.name.to_string_lossy().into_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_users_and_groups_of_this_computer() {
        let root = user_by_id(0).unwrap();
        assert_eq!((root.name.to_str(), root.uid), (Ok("root"), 0));
        assert_eq!(user_by_name(c"root").unwrap().uid, 0);
        assert!(groups_of(&root).contains(&root.gid));
        assert!(is_admin_account(0) && !is_admin_account(u32::MAX - 7));
        assert!(user_by_name(c"no such user").is_none() && group(c"no such group").is_none());
        assert!(admins_in(c"no such group").is_empty());
    }
}
