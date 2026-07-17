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
    conn.execute("PRAGMA foreign_keys = ON;", ()).await.unwrap();

    conn.execute(
        "CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL
    );",
        (),
    )
    .await
    .unwrap();

    conn.execute(
        "CREATE TABLE IF NOT EXISTS projects (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        public_id TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        description TEXT,
        prod_task TEXT,
        owner_id INTEGER NOT NULL,
        FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (prod_task) REFERENCES tasks(public_id)
    );",
        (),
    )
    .await
    .unwrap();

    conn.execute(
        "CREATE TABLE IF NOT EXISTS user_projects (
        user_id INTEGER NOT NULL,
        project_id INTEGER NOT NULL,
        PRIMARY KEY (user_id, project_id),
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
    );",
        (),
    )
    .await
    .unwrap();

    conn.execute(
        "CREATE TABLE IF NOT EXISTS tasks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        public_id TEXT UNIQUE NOT NULL,
        project TEXT NOT NULL,
        data TEXT NOT NULL
    );",
        (),
    )
    .await
    .unwrap();
}
