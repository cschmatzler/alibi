use clap::Args;
use std::ffi::OsString;
use std::io::{self, Write};
use std::process::{Command, ExitCode};

#[derive(Args)]
pub(crate) struct ProjectArgs {
    /// Arguments accepted by the project's pinned Better Auth CLI.
    #[arg(
        value_name = "ARGS",
        trailing_var_arg = true,
        allow_hyphen_values = true
    )]
    arguments: Vec<OsString>,
}

pub(crate) fn run(args: ProjectArgs) -> ExitCode {
    let mut node = Command::new("node");
    node.args([
        "--input-type=module",
        "--eval",
        include_str!("upstream.mjs"),
        "--",
    ])
    .args(args.arguments);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let error = node.exec();
        _ = writeln!(
            io::stderr().lock(),
            "Could not start the Better Auth CLI. {error}"
        );
        ExitCode::from(2)
    }

    #[cfg(not(unix))]
    match node.status() {
        Ok(status) => ExitCode::from(
            status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(1),
        ),
        Err(error) => {
            _ = writeln!(
                io::stderr().lock(),
                "Could not start the Better Auth CLI. {error}"
            );
            ExitCode::from(2)
        }
    }
}
