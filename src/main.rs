mod commands;
use crate::commands::RunCmd;
use clap::{Parser, Subcommand};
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

    let db = match Builder::new_local("local.db").build().await {
        Ok(db) => db,
        Err(e) => {
            eprintln!("Failed to initialize database: {}", e);
            std::process::exit(1);
        }
    };

    if let Err(e) = init_db_tables(&db).await {
        eprintln!("Failed to create database schema: {}", e);
        std::process::exit(1);
    }

    match cli_args.command {
        Command::Run(cmd) => cmd.run(db).await,
    }
}

async fn init_db_tables(db: &Database) -> Result<(), libsql::Error> {
    let conn = db.connect()?;
    conn.execute("PRAGMA foreign_keys = ON;", ()).await?;

    conn.execute(
        "CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        must_change_password INTEGER DEFAULT 0
    );",
        (),
    )
    .await?;

    let _ = conn
        .execute("ALTER TABLE users ADD COLUMN must_change_password INTEGER DEFAULT 0;", ())
        .await;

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
    .await?;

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
    .await?;

    conn.execute(
        "CREATE TABLE IF NOT EXISTS tasks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        public_id TEXT UNIQUE NOT NULL,
        project TEXT NOT NULL,
        data TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'COMPLETED',
        error_message TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );",
        (),
    )
    .await?;

    let _ = conn
        .execute("ALTER TABLE tasks ADD COLUMN status TEXT DEFAULT 'COMPLETED';", ())
        .await;

    let _ = conn
        .execute("ALTER TABLE tasks ADD COLUMN error_message TEXT;", ())
        .await;

    let mut stmt = conn.prepare("SELECT COUNT(*) FROM users;").await?;
    let mut rows = stmt.query(()).await?;
    if let Some(row) = rows.next().await? {
        let count: i64 = row.get(0)?;
        if count == 0 {
            if let Ok(password_hash) = crate::commands::utils::hash_password(b"Password1") {
                if let Err(e) = conn
                    .execute(
                        "INSERT INTO users (name, email, password, must_change_password) VALUES (?1, ?2, ?3, 1);",
                        libsql::params!["Admin", "admin@froosh.local", password_hash],
                    )
                    .await
                {
                    eprintln!("Failed to seed default user: {}", e);
                } else {
                    println!("👤 Created default admin user: admin@froosh.local (password: Password1)");
                }
            }
        }
    }

    Ok(())
}

