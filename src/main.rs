mod commands;
use crate::commands::RunCmd;
use clap::{command, Parser, Subcommand};
use libsql::{Builder, Database};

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

    let db = Builder::new_local("local.db").build().await.unwrap();

    init_db_tables(&db).await;

    match cli_args.command {
        Command::Run(cmd) => cmd.run(db).await,
    }
}

async fn init_db_tables(db: &Database) {
    let conn = db.connect().unwrap();

    conn.execute("CREATE TABLE IF NOT EXISTS tasks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        public_id TEXT UNIQUE NOT NULL,
        data TEXT NOT NULL
    );", ()).await.unwrap();
}
