// Copyright 2025 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap();

    if target_os != "linux" && target_os != "android" {
        panic!(
            "This crate only supports Linux and Android. Current target OS: {}",
            target_os
        );
    }
}
