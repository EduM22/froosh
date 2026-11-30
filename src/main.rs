use clap::{Parser, Subcommand};
use froosh::db::init_db_tables;
use froosh::logging;
use froosh::server::RunCmd;
use libsql::Builder;

#[derive(Parser, Debug)]
#[command(author, version, about)]
struct Cli {
    /// Path to the local SQLite/libSQL database file (or set FROOSH_DB_PATH)
    #[arg(long, global = true)]
    db_path: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    Run(RunCmd),
}

#[tokio::main]
async fn main() {
    logging::init();

    let cli_args = Cli::parse();
    let db_path = cli_args
        .db_path
        .or_else(|| {
            std::env::var("FROOSH_DB_PATH")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .unwrap_or_else(|| "local.db".to_string());

    let db = match Builder::new_local(&db_path).build().await {
        Ok(db) => db,
        Err(e) => {
            tracing::error!("Failed to initialize database '{}': {}", db_path, e);
            std::process::exit(1);
        }
    };

    if let Err(e) = init_db_tables(&db).await {
        tracing::error!("Failed to initialize database schema: {}", e);
        std::process::exit(1);
    }

    match cli_args.command {
        Command::Run(cmd) => cmd.run(db).await,
    }
}
