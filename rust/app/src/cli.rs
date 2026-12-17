use std::ffi::OsString;

use clap::{Arg, Command, value_parser};

/// The command `units::dispatch` gets when argv names no subcommand.
/// Matches the `service` subcommand so that no-args routes to the same handler.
pub const ROOT: &str = "service";

fn rest() -> Arg {
    Arg::new("args")
        .num_args(0..)
        .trailing_var_arg(true)
        .allow_hyphen_values(true)
        .value_parser(value_parser!(OsString))
}

/// Parses argv into a command and its arguments.
pub fn command() -> Command {
    Command::new(ROOT)
        .disable_help_flag(true)
        .disable_version_flag(true)
        .disable_help_subcommand(true)
        .args_conflicts_with_subcommands(true)
        .arg(rest())
        .subcommand(Command::new("app").disable_help_flag(true).arg(rest()))
        .subcommand(Command::new("service").disable_help_flag(true).arg(rest()))
}
