// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Demonstrate `SecurityContext::check_access`. Reads the running
//! process's own context, then asks the policy whether it has
//! `getattr` on its own context for `process` class.
//!
//! Equivalent libselinux idiom: `selinux_check_access(scon, tcon, ...)`.

use rsguard::SecurityContext;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let me = SecurityContext::current()?;
    println!("current context: {}", me);
    let allowed = me.check_access(&me, "process", "getattr")?;
    println!(
        "process getattr on self: {}",
        if allowed { "allowed" } else { "denied" }
    );
    Ok(())
}
