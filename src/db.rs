use libsql::{Connection, Database};
use serde::Serialize;

#[derive(Serialize, Default, Debug, Clone, PartialEq, Eq)]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

pub fn compute_severity_counts(data: &str) -> (usize, SeverityCounts) {
    let mut severities = SeverityCounts::default();
    let mut vuln_count = 0;

    let Ok(json) = serde_json::from_str::<serde_json::Value>(data) else {
        return (0, severities);
    };

    let tally = |sev: &str, counts: &mut SeverityCounts| match sev.to_lowercase().as_str() {
        "critical" => counts.critical += 1,
        "high" => counts.high += 1,
        "medium" => counts.medium += 1,
        "low" => counts.low += 1,
        _ => {}
    };

    if let Some(matches) = json.get("matches").and_then(|m| m.as_array()) {
        vuln_count = matches.len();
        for match_obj in matches {
            if let Some(sev) = match_obj
                .pointer("/vulnerability/severity")
                .and_then(|s| s.as_str())
            {
                tally(sev, &mut severities);
            }
        }
    } else if let Some(vulns) = json.get("vulnerabilities").and_then(|v| v.as_array()) {
        vuln_count = vulns.len();
        for vuln in vulns {
            let sev = vuln
                .get("severity")
                .and_then(|s| s.as_str())
                .or_else(|| vuln.pointer("/ratings/0/severity").and_then(|s| s.as_str()));
            if let Some(sev) = sev {
                tally(sev, &mut severities);
            }
        }
    }

    (vuln_count, severities)
}

pub async fn connect_db(db: &Database) -> Result<Connection, libsql::Error> {
    let conn = db.connect()?;
    conn.execute("PRAGMA foreign_keys = ON;", ()).await?;
    let _ = conn.query("PRAGMA busy_timeout = 5000;", ()).await;
    Ok(conn)
}

pub async fn init_db_tables(db: &Database) -> Result<(), libsql::Error> {
    let conn = db.connect()?;
    let _ = conn.query("PRAGMA journal_mode = WAL;", ()).await;
    let _ = conn.query("PRAGMA busy_timeout = 5000;", ()).await;
    conn.execute("PRAGMA foreign_keys = ON;", ()).await?;

    conn.execute(
        "CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            must_change_password INTEGER NOT NULL DEFAULT 0,
            is_admin INTEGER NOT NULL DEFAULT 0
        );",
        (),
    )
    .await?;

    // Idempotent column migrations for pre-existing databases
    let _ = conn
        .execute(
            "ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;",
            (),
        )
        .await;
    let _ = conn
        .execute(
            "ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0;",
            (),
        )
        .await;

    conn.execute(
        "CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            public_id TEXT UNIQUE NOT NULL,
            project TEXT NOT NULL,
            data TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'COMPLETED',
            error_message TEXT,
            vuln_count INTEGER NOT NULL DEFAULT 0,
            critical_count INTEGER NOT NULL DEFAULT 0,
            high_count INTEGER NOT NULL DEFAULT 0,
            medium_count INTEGER NOT NULL DEFAULT 0,
            low_count INTEGER NOT NULL DEFAULT 0,
            counts_computed INTEGER NOT NULL DEFAULT 0,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );",
        (),
    )
    .await?;

    conn.execute(
        "CREATE TABLE IF NOT EXISTS projects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            public_id TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            description TEXT,
            prod_task TEXT,
            owner_id INTEGER NOT NULL,
            FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY (prod_task) REFERENCES tasks(public_id) ON DELETE SET NULL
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

    // Idempotent task column migrations for pre-existing databases
    for migration in [
        "ALTER TABLE tasks ADD COLUMN status TEXT NOT NULL DEFAULT 'COMPLETED';",
        "ALTER TABLE tasks ADD COLUMN error_message TEXT;",
        "ALTER TABLE tasks ADD COLUMN vuln_count INTEGER NOT NULL DEFAULT 0;",
        "ALTER TABLE tasks ADD COLUMN critical_count INTEGER NOT NULL DEFAULT 0;",
        "ALTER TABLE tasks ADD COLUMN high_count INTEGER NOT NULL DEFAULT 0;",
        "ALTER TABLE tasks ADD COLUMN medium_count INTEGER NOT NULL DEFAULT 0;",
        "ALTER TABLE tasks ADD COLUMN low_count INTEGER NOT NULL DEFAULT 0;",
        "ALTER TABLE tasks ADD COLUMN counts_computed INTEGER NOT NULL DEFAULT 0;",
    ] {
        let _ = conn.execute(migration, ()).await;
    }

    // Indexes for common join & filter predicates
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_tasks_project ON tasks(project);",
        (),
    )
    .await?;
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_user_projects_project_id ON user_projects(project_id);",
        (),
    )
    .await?;

    // Seed default admin if no users exist; otherwise ensure at least one admin exists when migrating
    let mut stmt = conn.prepare("SELECT COUNT(*) FROM users;").await?;
    let mut rows = stmt.query(()).await?;
    let user_count: i64 = if let Some(row) = rows.next().await? {
        row.get(0)?
    } else {
        0
    };

    if user_count == 0 {
        match crate::auth::hash_password(b"Password1") {
            Ok(password_hash) => {
                conn.execute(
                    "INSERT INTO users (name, email, password, must_change_password, is_admin) VALUES (?1, ?2, ?3, 1, 1);",
                    libsql::params!["Admin", "admin@froosh.local", password_hash],
                )
                .await?;
                tracing::info!(
                    "Created default admin user: admin@froosh.local (password: Password1)"
                );
            }
            Err(e) => {
                tracing::error!("Failed to hash default admin password: {}", e);
            }
        }
    } else {
        let mut admin_rows = conn
            .query("SELECT COUNT(*) FROM users WHERE is_admin = 1;", ())
            .await?;
        let admin_count: i64 = if let Some(row) = admin_rows.next().await? {
            row.get(0).unwrap_or(0)
        } else {
            0
        };
        if admin_count == 0 {
            let updated = conn
                .execute(
                    "UPDATE users SET is_admin = 1 WHERE email = 'admin@froosh.local';",
                    (),
                )
                .await?;
            if updated == 0 {
                let _ = conn
                    .execute(
                        "UPDATE users SET is_admin = 1 WHERE id = (SELECT MIN(id) FROM users);",
                        (),
                    )
                    .await;
            }
        }
    }

    // Backfill precomputed severity counts for any pre-existing COMPLETED tasks
    let mut uncomputed_rows = conn
        .query(
            "SELECT public_id, data FROM tasks WHERE status = 'COMPLETED' AND COALESCE(counts_computed, 0) = 0;",
            (),
        )
        .await?;
    let mut to_update = Vec::new();
    while let Some(row) = uncomputed_rows.next().await? {
        let public_id: String = row.get(0).unwrap_or_default();
        let data: String = row.get(1).unwrap_or_default();
        if !public_id.is_empty() {
            to_update.push((public_id, data));
        }
    }
    for (public_id, data) in to_update {
        let (vuln_count, sev) = compute_severity_counts(&data);
        let _ = conn
            .execute(
                "UPDATE tasks
                 SET vuln_count = ?1, critical_count = ?2, high_count = ?3, medium_count = ?4, low_count = ?5, counts_computed = 1
                 WHERE public_id = ?6;",
                libsql::params![
                    vuln_count as i64,
                    sev.critical as i64,
                    sev.high as i64,
                    sev.medium as i64,
                    sev.low as i64,
                    public_id
                ],
            )
            .await;
    }

    // Recover stale tasks left in PENDING/PROCESSING after an abrupt restart
    let recovered = conn
        .execute(
            "UPDATE tasks
             SET status = 'FAILED', error_message = 'Server restarted while task was in progress'
             WHERE status IN ('PENDING', 'PROCESSING');",
            (),
        )
        .await?;
    if recovered > 0 {
        tracing::warn!(
            "Marked {} interrupted task(s) from a previous run as FAILED",
            recovered
        );
    }

    Ok(())
}
