mod check;
mod migration;
mod release;
mod seaorm;
mod selection;
mod sqlx;
mod upstream;

use alibi_schema_registry::FieldDef;
use clap::{Parser, Subcommand, ValueEnum};
use seaorm::seaorm_schema;
use selection::{list_plugins, select};
use sqlx::sqlx_schema;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "alibi", about = "CLI tools for Alibi")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// The store backend whose entity definitions are generated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum)]
enum Backend {
    #[default]
    Sqlx,
    Seaorm,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a secret for Better Auth-compatible configuration.
    Secret,
    /// Check that the live database can store the configured auth schema.
    Check(check::CheckArgs),
    /// Run the pinned CLI for a Better Auth TypeScript project.
    #[command(disable_help_flag = true)]
    BetterAuth(upstream::ProjectArgs),
    /// Utilities for preparing release notes and versions.
    Release {
        #[command(subcommand)]
        command: release::Command,
    },
    /// Generate the auth schema file with `SQLx` or `SeaORM` entity definitions.
    ///
    /// By default generates core-only entities. Use --plugins to include
    /// plugin-specific fields (e.g. username, admin ban fields).
    Generate {
        /// Store backend to generate entities for.
        #[arg(short, long, value_enum, default_value_t)]
        backend: Backend,

        /// Write output to a file instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Comma-separated list of plugins whose fields to include.
        /// Use "all" to include every plugin's fields.
        #[arg(
            short,
            long,
            value_delimiter = ',',
            value_parser = clap::builder::PossibleValuesParser::new(
                list_plugins().into_iter().chain(["all"])
            )
        )]
        plugins: Vec<String>,
    },
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Secret => write_secret(),
        Command::Check(args) => return check::run(args),
        Command::BetterAuth(args) => return upstream::run(args),
        Command::Release { command } => release::run(command),
        Command::Generate {
            backend,
            output,
            plugins,
        } => generate(backend, output, plugins),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            _ = writeln!(std::io::stderr().lock(), "{message}");
            ExitCode::FAILURE
        }
    }
}

fn write_secret() -> Result<(), String> {
    let secret: [u8; 32] = rand::random();
    _ = writeln!(
        std::io::stderr().lock(),
        "Add the following to your .env file:"
    );
    let mut output = String::from("BETTER_AUTH_SECRET=");
    use std::fmt::Write as _;
    for byte in secret {
        _ = write!(output, "{byte:02x}");
    }
    writeln!(std::io::stdout().lock(), "{output}")
        .map_err(|error| format!("failed to write stdout: {error}"))
}

fn generate(backend: Backend, output: Option<PathBuf>, plugins: Vec<String>) -> Result<(), String> {
    let schema = generate_schema(&selection::expand_all(plugins), backend);
    write_schema(output.as_deref(), &schema)
}

fn write_schema(output: Option<&Path>, schema: &str) -> Result<(), String> {
    let Some(path) = output else {
        return std::io::stdout()
            .lock()
            .write_all(schema.as_bytes())
            .map_err(|error| format!("failed to write stdout: {error}"));
    };
    if let Some(parent) = path.parent()
        && !parent.exists()
    {
        fs::create_dir_all(parent)
            .map_err(|error| format!("failed to create directory {}: {error}", parent.display()))?;
    }
    fs::write(path, schema)
        .map_err(|error| format!("failed to write {}: {error}", path.display()))?;
    _ = writeln!(
        std::io::stderr().lock(),
        "wrote auth schema to {}",
        path.display()
    );
    Ok(())
}

fn generate_schema(plugins: &[String], backend: Backend) -> String {
    let selection = select(plugins);
    let tokens = match backend {
        Backend::Sqlx => sqlx_schema(&selection),
        Backend::Seaorm => seaorm_schema(&selection),
    };
    #[expect(
        clippy::expect_used,
        reason = "generated from hardcoded registry; parse failure is a bug"
    )]
    let file = syn::parse2(tokens).expect("generated code should be valid syntax");
    prettyplease::unparse(&file)
}

#[expect(
    clippy::panic,
    reason = "type strings come from hardcoded registry; parse failure is a bug"
)]
fn parse_type(field: &FieldDef, ty: &str) -> syn::Type {
    syn::parse_str(ty)
        .unwrap_or_else(|e| panic!("invalid type `{ty}` for field `{}`: {e}", field.name))
}
