// Copyright 2022 Jeff Kim <hiking90@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//! Example demonstrating the SELinux status monitoring functionality.
//!
//! This example shows how to use the `Status` struct to monitor SELinux
//! kernel status changes including enforcing mode changes and policy reloads.

use rsguard::status::Status;
use std::thread;
use std::time::Duration;

fn main() {
    println!("SELinux Status Monitor Example");
    println!("===============================");

    // Try to open the SELinux status page
    let status = match Status::new() {
        Ok(status) => {
            println!("✓ Successfully opened SELinux status page");
            status
        }
        Err(e) => {
            println!("✗ Failed to open SELinux status page: {}", e);
            println!("  This usually means SELinux is not enabled or you don't have permission");
            return;
        }
    };

    // Show initial status
    println!("\nInitial SELinux Status:");
    println!("-----------------------");

    if status.is_enforcing() {
        println!("✓ SELinux is in ENFORCING mode");
    } else {
        println!("⚠ SELinux is in PERMISSIVE mode");
    }

    println!(
        "📋 Policy has been loaded {} times",
        status.policy_load_count()
    );

    if status.deny_unknown() {
        println!("🚫 deny_unknown is enabled (undefined classes/permissions are denied)");
    } else {
        println!("✅ deny_unknown is disabled (undefined classes/permissions are allowed)");
    }

    // Monitor for changes
    println!("\nMonitoring for SELinux status changes...");
    println!("(Press Ctrl+C to exit)");
    println!("Try changing SELinux mode with: sudo setenforce 0/1");
    println!("Or reload policy with: sudo semodule -R");

    let mut iteration = 0;
    loop {
        iteration += 1;

        let changed = status.updated();
        if changed {
            println!("\n🔄 SELinux status changed! (iteration {})", iteration);

            // Show updated status
            if status.is_enforcing() {
                println!("   Current mode: ENFORCING");
            } else {
                println!("   Current mode: PERMISSIVE");
            }
            println!("   Policy load count: {}", status.policy_load_count());
        } else if iteration % 10 == 0 {
            print!(".");
            use std::io::{self, Write};
            io::stdout().flush().unwrap();
        }

        // Check every 100ms
        thread::sleep(Duration::from_millis(100));
    }
}
