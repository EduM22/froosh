mod commands;
use crate::commands::RunCmd;
use clap::{command, Parser, Subcommand};
use libsql::Builder;
use std::path::Path;
use tokio::fs::create_dir_all;

#[derive(Parser, Debug)]
#[command(author, version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    Run(RunCmd),
}

#[tokio::main]
async fn main() {
    let cli_args = Cli::parse();

    let _ = ensure_path_exists("/sboms").await;
    let db = Builder::new_local("local.db").build().await.unwrap();

    match cli_args.command {
        Command::Run(cmd) => cmd.run(db).await,
    }
}

async fn ensure_path_exists(path: &str) -> std::io::Result<()> {
    let path = Path::new(path);
    if !path.exists() {
        create_dir_all(path).await?;
    }
    Ok(())
}
