use crate::selection::{expand_all, list_plugins, select};
use alibi_core::AuthError;
use alibi_core::store::schema_validation::ExpectedTable;
use alibi_sqlx::SqlxPool;
use clap::{Args, Subcommand};
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode};

#[derive(Args)]
pub(crate) struct CheckArgs {
    /// Working directory for resolving database paths.
    #[arg(short, long, global = true, default_value = ".")]
    cwd: OsString,
    /// Path to a Better Auth configuration file. Discovers an auth config when omitted.
    #[arg(long, global = true, conflicts_with = "database_url")]
    config: Option<OsString>,
    /// SQLite or PostgreSQL database URL. Defaults to DATABASE_URL.
    #[arg(long, global = true)]
    database_url: Option<String>,
    /// Comma-separated plugin names or "all".
    #[arg(
        short,
        long,
        global = true,
        value_delimiter = ',',
        value_parser = clap::builder::PossibleValuesParser::new(
            list_plugins().into_iter().chain(["all"])
        )
    )]
    plugins: Vec<String>,
    #[command(subcommand)]
    _command: Option<CheckCommand>,
}

#[derive(Subcommand)]
enum CheckCommand {
    /// Check that the configured schema can hold what Better Auth writes.
    Schema,
}

pub(crate) fn run(args: CheckArgs) -> ExitCode {
    match check(args) {
        Ok(code) => code,
        Err((code, message)) => {
            _ = writeln!(io::stderr().lock(), "{message}");
            ExitCode::from(code)
        }
    }
}

fn check(args: CheckArgs) -> Result<ExitCode, (u8, String)> {
    let cwd = absolute_directory(Path::new(&args.cwd))
        .map_err(|_| (2, "Could not resolve the working directory.".to_owned()))?;
    check_directory(&cwd).map_err(|message| (2, message))?;
    let database_url = args
        .database_url
        .or_else(|| std::env::var("DATABASE_URL").ok())
        .filter(|value| !value.is_empty());
    if let Some(database_url) = database_url.filter(|_| args.config.is_none()) {
        std::env::set_current_dir(&cwd).map_err(|error| (2, directory_error(&cwd, &error)))?;
        check_database(&database_url, args.plugins)?;
        _ = writeln!(
            io::stdout().lock(),
            "Schema check passed against the live database."
        );
        return Ok(ExitCode::SUCCESS);
    }

    let result = Command::new("node")
        .args([
            "--input-type=module",
            "--eval",
            concat!(
                include_str!("check/virtual.mjs"),
                "\n",
                include_str!("check/config.mjs")
            ),
            "--",
        ])
        .arg(&cwd)
        .arg(args.config.unwrap_or_default())
        .status();
    match result {
        Ok(status) => Ok(ExitCode::from(
            status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(2),
        )),
        Err(_) => Err((
            2,
            "Could not load the Better Auth configuration.".to_owned(),
        )),
    }
}

fn check_database(database_url: &str, plugins: Vec<String>) -> Result<(), (u8, String)> {
    let expected = select(&expand_all(plugins))
        .entities()
        .map(|entity| ExpectedTable {
            name: entity.table.to_owned(),
            columns: entity
                .fields
                .into_iter()
                .map(|field| field.column_name.unwrap_or(field.name).to_owned())
                .collect(),
        })
        .collect();
    let failure = || {
        (
            2,
            "Could not validate the schema. Check the auth configuration and database connection."
                .to_owned(),
        )
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| failure())?;
    runtime.block_on(async {
        let pool = SqlxPool::connect(database_url)
            .await
            .map_err(|_| failure())?;
        match pool.check_schema_tables(expected).await {
            Ok(()) => Ok(()),
            Err(AuthError::SchemaMismatch(error)) => Err((1, error.to_string())),
            Err(_) => Err(failure()),
        }
    })
}

fn absolute_directory(path: &Path) -> io::Result<PathBuf> {
    let path = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    let absolute = std::path::absolute(path)?;
    let mut resolved = PathBuf::new();
    for component in absolute.components() {
        if matches!(component, Component::ParentDir) {
            _ = resolved.pop();
        } else {
            resolved.push(component.as_os_str());
        }
    }
    Ok(resolved)
}

fn directory_error(path: &Path, error: &io::Error) -> String {
    let detail = match error.kind() {
        io::ErrorKind::NotADirectory => " (ENOTDIR)",
        io::ErrorKind::PermissionDenied => " (EACCES)",
        _ => "",
    };
    format!(
        "Could not access the directory \"{}\"{detail}.",
        path.display()
    )
}

fn check_directory(path: &Path) -> Result<(), String> {
    match std::fs::metadata(path) {
        Ok(info) if info.is_dir() => Ok(()),
        Ok(_) => Err(format!(
            "The path \"{}\" is not a directory.",
            path.display()
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(format!(
            "The directory \"{}\" does not exist.",
            path.display()
        )),
        Err(error) => Err(directory_error(path, &error)),
    }
}
