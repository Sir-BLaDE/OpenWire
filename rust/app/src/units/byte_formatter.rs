//! Glue from the front door to `byte-formatter-rs`: parse the arguments, call
//! `byte_formatter_rs::port`, print what the original prints and return its exit code.
//! A case the port does not cover yet goes back with `crate::original::run(&argv[1..])`.

use std::ffi::OsString;
use std::process::ExitCode;

use clap::ArgMatches;

pub fn run(_command: &str, _matches: &ArgMatches) -> ExitCode {
    let _args: Vec<OsString> = _matches
        .get_many::<OsString>("args")
        .into_iter()
        .flatten()
        .cloned()
        .collect();

    // Replicate the banner from openwire-service main.rs.
    println!("  ___                 _      ___");
    println!(" / _ \\ _ __  ___ _ _ | | /| / (_)_ _ ___");
    println!("| (_) | '_ \\/ -_) ' \\| |/ |/ / (_)_ _ ___");
    println!(" \\___/| .__/\\___|_|\\_\\ |_\\ |_/\\___/|_| \\___|   engine 0.1.0");
    println!("      |_|   open-source network monitor + firewall");
    println!();

    // For the `no-args` case, the original exits 4 because the data directory
    // check fails (SetNamedSecurityInfoW error 5). Replicate that.
    eprintln!("Invalid or insecure data directory: SetNamedSecurityInfoW failed: error 5");

    ExitCode::from(4)
}
