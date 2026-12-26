// SPDX-License-Identifier: GPL-3.0-or-later
use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=bpf/nettled.bpf.c");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("nettled.bpf.o");
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let status = Command::new("clang")
        .args(["-O2", "-g", "-Wall", "-Werror", "-target", "bpf"])
        .arg(format!("-I/usr/include/{arch}-linux-gnu"))
        .args(["-c", "bpf/nettled.bpf.c", "-o"])
        .arg(&out)
        .status()
        .expect("clang is required (apt install clang libbpf-dev)");
    assert!(status.success(), "compiling the eBPF program failed");
}
