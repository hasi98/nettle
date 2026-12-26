// SPDX-License-Identifier: GPL-3.0-or-later

//! Read-only checks for the kernel features Nettle depends on.

use std::path::Path;

pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

/// Provisional minimum: Ubuntu 22.04 ships 5.15. Stage 2 confirms it.
const MIN_KERNEL: (u32, u32) = (5, 15);

fn parse_kernel(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.trim().split(|c: char| !c.is_ascii_digit());
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

pub fn run() -> Vec<Check> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    // SAFETY: geteuid has no preconditions and cannot fail.
    let root = unsafe { libc::geteuid() } == 0;
    let exists = |path: &str| (Path::new(path).exists(), path.to_string());
    let (btf, btf_detail) = exists("/sys/kernel/btf/vmlinux");
    let (cgroup, cgroup_detail) = exists("/sys/fs/cgroup/cgroup.controllers");
    vec![
        Check {
            name: "Root permission",
            ok: root,
            detail: if root { "yes" } else { "run with sudo" }.to_string(),
        },
        Check {
            name: "Kernel version",
            ok: parse_kernel(&release).is_some_and(|v| v >= MIN_KERNEL),
            detail: format!("{} (need {}.{}+)", release.trim(), MIN_KERNEL.0, MIN_KERNEL.1),
        },
        Check {
            name: "Kernel type information (BTF)",
            ok: btf,
            detail: btf_detail,
        },
        Check {
            name: "cgroup v2",
            ok: cgroup,
            detail: cgroup_detail,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_distribution_kernel_versions() {
        assert_eq!(parse_kernel("6.8.0-1015-oracle\n"), Some((6, 8)));
        assert_eq!(parse_kernel("5.15.0-300.163.18.el9uek.aarch64"), Some((5, 15)));
        assert_eq!(parse_kernel(""), None);
    }
}
