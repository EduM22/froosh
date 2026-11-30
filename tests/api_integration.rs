use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use froosh::db::{compute_severity_counts, connect_db, init_db_tables, SeverityCounts};
use froosh::routes::build_router;
use froosh::state::{AppState, SbomTask, TaskUpdateEvent};
use http_body_util::BodyExt;
use libsql::Builder;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use tower::ServiceExt;

struct TestApp {
    router: axum::Router,
    db: Arc<libsql::Database>,
    temp_root: PathBuf,
    save_dir: PathBuf,
    _rx: flume::Receiver<SbomTask>,
}

impl Drop for TestApp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.temp_root);
    }
}

async fn setup_app(queue_capacity: usize) -> TestApp {
    let temp_root = std::env::temp_dir().join(format!("froosh-test-{}", nanoid::nanoid!()));
    let save_dir = temp_root.join("sboms");
    std::fs::create_dir_all(&save_dir).expect("create temp save dir");
    let db_path = temp_root.join("test.db");

    let db = Builder::new_local(&db_path)
        .build()
        .await
        .expect("local test db");
    init_db_tables(&db).await.expect("init schema");

    let db = Arc::new(db);
    let (tx, rx) = flume::bounded::<SbomTask>(queue_capacity);
    let (tx_events, _) = tokio::sync::broadcast::channel::<TaskUpdateEvent>(64);

    let state = Arc::new(AppState {
        sender: tx,
        db: Arc::clone(&db),
        jwt_secret: b"test-secret-key-for-integration-tests".to_vec(),
        tx_events,
        save_location: save_dir.clone(),
    });

    TestApp {
        router: build_router(state),
        db,
        temp_root,
        save_dir,
        _rx: rx,
    }
}

async fn send(app: &axum::Router, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, String) {
    let res = app.clone().oneshot(req).await.expect("router oneshot");
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.expect("body").to_bytes();
    let text = String::from_utf8_lossy(&bytes).to_string();
    (status, headers, text)
}

async fn login(app: &axum::Router, email: &str, password: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "email": email, "password": password }).to_string(),
        ))
        .unwrap();
    let (status, _, body) = send(app, req).await;
    let parsed = serde_json::from_str(&body).unwrap_or(Value::String(body));
    (status, parsed)
}

async fn login_and_unlock_admin(app: &axum::Router) -> String {
    let (status, body) = login(app, "admin@froosh.local", "Password1").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["must_change_password"], true);
    assert_eq!(body["is_admin"], true);
    let token = body["token"].as_str().unwrap().to_string();

    let req = Request::builder()
        .method(Method::POST)
        .uri("/users/me/password")
        .header(header::AUTHORIZATION, format!("Bearer {}", token))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "new_password": "AdminNewPassword123!" }).to_string(),
        ))
        .unwrap();
    let (status, _, _) = send(app, req).await;
    assert_eq!(status, StatusCode::OK);
    token
}

fn multipart_sbom_request(uri: &str, token: &str, content: &str) -> Request<Body> {
    let boundary = "----FrooshTestBoundary";
    let body = format!(
        "--{b}\r\nContent-Disposition: form-data; name=\"sbom\"; filename=\"test.json\"\r\nContent-Type: application/json\r\n\r\n{c}\r\n--{b}--\r\n",
        b = boundary,
        c = content
    );
    Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {}", token))
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={}", boundary),
        )
        .body(Body::from(body))
        .unwrap()
}

#[tokio::test]
async fn health_endpoint_reports_database_ok() {
    let app = setup_app(16).await;
    let req = Request::builder().uri("/health").body(Body::empty()).unwrap();
    let (status, _, body) = send(&app.router, req).await;
    assert_eq!(status, StatusCode::OK);
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["database"], "ok");
    assert!(json["grype"].is_boolean());
}

#[tokio::test]
async fn must_change_password_is_enforced_server_side() {
    let app = setup_app(16).await;

    let (status, body) = login(&app.router, "admin@froosh.local", "Password1").await;
    assert_eq!(status, StatusCode::OK);
    let token = body["token"].as_str().unwrap().to_string();

    // Regular API calls must be rejected while must_change_password = 1
    let req = Request::builder()
        .uri("/projects")
        .header(header::AUTHORIZATION, format!("Bearer {}", token))
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = send(&app.router, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Weak passwords must be rejected
    let req = Request::builder()
        .method(Method::POST)
        .uri("/users/me/password")
        .header(header::AUTHORIZATION, format!("Bearer {}", token))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "new_password": "short" }).to_string()))
        .unwrap();
    let (status, _, _) = send(&app.router, req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Valid forced password change unlocks API access immediately
    let req = Request::builder()
        .method(Method::POST)
        .uri("/users/me/password")
        .header(header::AUTHORIZATION, format!("Bearer {}", token))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "new_password": "StrongPassword123" }).to_string(),
        ))
        .unwrap();
    let (status, _, _) = send(&app.router, req).await;
    assert_eq!(status, StatusCode::OK);

    let req = Request::builder()
        .uri("/projects")
        .header(header::AUTHORIZATION, format!("Bearer {}", token))
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = send(&app.router, req).await;
    assert_eq!(status, StatusCode::OK);

    // Voluntary password change must require current_password
    let req = Request::builder()
        .method(Method::POST)
        .uri("/users/me/password")
        .header(header::AUTHORIZATION, format!("Bearer {}", token))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "new_password": "AnotherStrongPassword1" }).to_string(),
        ))
        .unwrap();
    let (status, _, _) = send(&app.router, req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let req = Request::builder()
        .method(Method::POST)
        .uri("/users/me/password")
        .header(header::AUTHORIZATION, format!("Bearer {}", token))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "current_password": "StrongPassword123",
                "new_password": "AnotherStrongPassword1"
            })
            .to_string(),
        ))
        .unwrap();
    let (status, _, _) = send(&app.router, req).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn query_token_rejected_on_non_sse_endpoints() {
    let app = setup_app(16).await;
    let token = login_and_unlock_admin(&app.router).await;

    let req = Request::builder()
        .uri(format!("/projects?token={}", token))
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = send(&app.router, req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn rbac_idor_protection_and_project_sharing() {
    let app = setup_app(16).await;
    let admin_token = login_and_unlock_admin(&app.router).await;

    // Admin creates a non-admin user Jane
    let req = Request::builder()
        .method(Method::POST)
        .uri("/users")
        .header(header::AUTHORIZATION, format!("Bearer {}", admin_token))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "name": "Jane Doe",
                "email": "jane@example.com",
                "password": "TempPassword123"
            })
            .to_string(),
        ))
        .unwrap();
    let (status, _, _) = send(&app.router, req).await;
    assert_eq!(status, StatusCode::CREATED);

    // Jane logs in and sets her password
    let (status, body) = login(&app.router, "jane@example.com", "TempPassword123").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["is_admin"], false);
    let jane_token = body["token"].as_str().unwrap().to_string();

    let req = Request::builder()
        .method(Method::POST)
        .uri("/users/me/password")
        .header(header::AUTHORIZATION, format!("Bearer {}", jane_token))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "new_password": "JanePassword123" }).to_string(),
        ))
        .unwrap();
    let (status, _, _) = send(&app.router, req).await;
    assert_eq!(status, StatusCode::OK);

    // Non-admin Jane cannot create users
    let req = Request::builder()
        .method(Method::POST)
        .uri("/users")
        .header(header::AUTHORIZATION, format!("Bearer {}", jane_token))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "email": "bob@example.com", "password": "BobPassword123" }).to_string(),
        ))
        .unwrap();
    let (status, _, _) = send(&app.router, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Admin creates a project
    let req = Request::builder()
        .method(Method::POST)
        .uri("/projects")
        .header(header::AUTHORIZATION, format!("Bearer {}", admin_token))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "name": "Secret Project", "description": "Owned by admin" }).to_string(),
        ))
        .unwrap();
    let (status, _, body) = send(&app.router, req).await;
    assert_eq!(status, StatusCode::CREATED);
    let project_id = serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Jane cannot access project, tasks, SSE events, upload, or delete it
    let req = Request::builder()
        .uri(format!("/projects/{}", project_id))
        .header(header::AUTHORIZATION, format!("Bearer {}", jane_token))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app.router, req).await.0, StatusCode::NOT_FOUND);

    let req = Request::builder()
        .uri(format!("/projects/{}/tasks", project_id))
        .header(header::AUTHORIZATION, format!("Bearer {}", jane_token))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app.router, req).await.0, StatusCode::NOT_FOUND);

    let req = Request::builder()
        .uri(format!("/projects/{}/events?token={}", project_id, jane_token))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app.router, req).await.0, StatusCode::NOT_FOUND);

    let req = multipart_sbom_request(
        &format!("/upload?project={}&prod=true", project_id),
        &jane_token,
        r#"{"bomFormat":"CycloneDX"}"#,
    );
    assert_eq!(send(&app.router, req).await.0, StatusCode::NOT_FOUND);

    let req = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/projects/{}", project_id))
        .header(header::AUTHORIZATION, format!("Bearer {}", jane_token))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app.router, req).await.0, StatusCode::FORBIDDEN);

    // Admin shares project with Jane
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/projects/{}/members", project_id))
        .header(header::AUTHORIZATION, format!("Bearer {}", admin_token))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "email": "jane@example.com" }).to_string()))
        .unwrap();
    assert_eq!(send(&app.router, req).await.0, StatusCode::CREATED);

    // Jane can now view project, upload SBOM, and list members, but still cannot delete the project
    let req = Request::builder()
        .uri(format!("/projects/{}", project_id))
        .header(header::AUTHORIZATION, format!("Bearer {}", jane_token))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app.router, req).await.0, StatusCode::OK);

    let req = multipart_sbom_request(
        &format!("/upload?project={}&prod=false", project_id),
        &jane_token,
        r#"{"bomFormat":"CycloneDX"}"#,
    );
    assert_eq!(send(&app.router, req).await.0, StatusCode::ACCEPTED);

    let req = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/projects/{}", project_id))
        .header(header::AUTHORIZATION, format!("Bearer {}", jane_token))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app.router, req).await.0, StatusCode::FORBIDDEN);

    // Admin removes Jane from project; Jane loses access again
    let req = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/projects/{}/members/jane@example.com", project_id))
        .header(header::AUTHORIZATION, format!("Bearer {}", admin_token))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app.router, req).await.0, StatusCode::NO_CONTENT);

    let req = Request::builder()
        .uri(format!("/projects/{}", project_id))
        .header(header::AUTHORIZATION, format!("Bearer {}", jane_token))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app.router, req).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn deleting_project_with_prod_task_succeeds_and_cleans_up_disk() {
    let app = setup_app(16).await;
    let admin_token = login_and_unlock_admin(&app.router).await;

    let req = Request::builder()
        .method(Method::POST)
        .uri("/projects")
        .header(header::AUTHORIZATION, format!("Bearer {}", admin_token))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "name": "Prod App", "description": "Has prod task" }).to_string(),
        ))
        .unwrap();
    let (status, _, body) = send(&app.router, req).await;
    assert_eq!(status, StatusCode::CREATED);
    let project_id = serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Seed a completed task referenced by projects.prod_task and an archived SBOM file
    let task_id = "prod-task-123";
    let conn = connect_db(&app.db).await.unwrap();
    conn.execute(
        "INSERT INTO tasks (public_id, project, data, status, counts_computed) VALUES (?1, ?2, '{}', 'COMPLETED', 1);",
        libsql::params![task_id, project_id.clone()],
    )
    .await
    .unwrap();
    conn.execute(
        "UPDATE projects SET prod_task = ?1 WHERE public_id = ?2;",
        libsql::params![task_id, project_id.clone()],
    )
    .await
    .unwrap();

    let prod_file = app.save_dir.join(format!("{}-prod-sbom.json", task_id));
    std::fs::write(&prod_file, b"{}").unwrap();
    assert!(prod_file.exists());

    // Delete must succeed despite prod_task FK reference and remove archived SBOM file
    let req = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/projects/{}", project_id))
        .header(header::AUTHORIZATION, format!("Bearer {}", admin_token))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app.router, req).await.0, StatusCode::NO_CONTENT);
    assert!(!prod_file.exists());

    // Second delete must return 404 Not Found
    let req = Request::builder()
        .method(Method::DELETE)
        .uri(format!("/projects/{}", project_id))
        .header(header::AUTHORIZATION, format!("Bearer {}", admin_token))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app.router, req).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn severity_count_backfill_and_interrupted_task_recovery() {
    let grype_sample = json!({
        "matches": [
            { "vulnerability": { "severity": "Critical" } },
            { "vulnerability": { "severity": "High" } },
            { "vulnerability": { "severity": "High" } },
            { "vulnerability": { "severity": "Medium" } },
            { "vulnerability": { "severity": "Low" } }
        ]
    })
    .to_string();

    let (count, sev) = compute_severity_counts(&grype_sample);
    assert_eq!(count, 5);
    assert_eq!(
        sev,
        SeverityCounts {
            critical: 1,
            high: 2,
            medium: 1,
            low: 1
        }
    );

    let app = setup_app(16).await;
    let admin_token = login_and_unlock_admin(&app.router).await;

    let req = Request::builder()
        .method(Method::POST)
        .uri("/projects")
        .header(header::AUTHORIZATION, format!("Bearer {}", admin_token))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "name": "Migration App", "description": "" }).to_string(),
        ))
        .unwrap();
    let (_, _, body) = send(&app.router, req).await;
    let project_id = serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Insert a legacy uncomputed COMPLETED task and a stale PROCESSING task
    let conn = connect_db(&app.db).await.unwrap();
    conn.execute(
        "INSERT INTO tasks (public_id, project, data, status, counts_computed) VALUES (?1, ?2, ?3, 'COMPLETED', 0);",
        libsql::params!["legacy-task", project_id.clone(), grype_sample],
    )
    .await
    .unwrap();
    conn.execute(
        "INSERT INTO tasks (public_id, project, data, status) VALUES (?1, ?2, '', 'PROCESSING');",
        libsql::params!["stale-task", project_id.clone()],
    )
    .await
    .unwrap();

    // Re-running init_db_tables simulates server startup recovery + backfill
    init_db_tables(&app.db).await.unwrap();

    let req = Request::builder()
        .uri(format!("/projects/{}/tasks", project_id))
        .header(header::AUTHORIZATION, format!("Bearer {}", admin_token))
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = send(&app.router, req).await;
    assert_eq!(status, StatusCode::OK);

    let tasks: Vec<Value> = serde_json::from_str(&body).unwrap();
    let legacy = tasks.iter().find(|t| t["id"] == "legacy-task").unwrap();
    assert_eq!(legacy["vuln_count"], 5);
    assert_eq!(legacy["severities"]["critical"], 1);
    assert_eq!(legacy["severities"]["high"], 2);
    assert_eq!(legacy["severities"]["medium"], 1);
    assert_eq!(legacy["severities"]["low"], 1);

    let stale = tasks.iter().find(|t| t["id"] == "stale-task").unwrap();
    assert_eq!(stale["status"], "FAILED");
    assert!(stale["error_message"]
        .as_str()
        .unwrap()
        .contains("Server restarted"));
}

#[tokio::test]
async fn bounded_queue_returns_503_when_full_and_cleans_up() {
    let app = setup_app(1).await;
    let admin_token = login_and_unlock_admin(&app.router).await;

    let req = Request::builder()
        .method(Method::POST)
        .uri("/projects")
        .header(header::AUTHORIZATION, format!("Bearer {}", admin_token))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "name": "Queue Test", "description": "" }).to_string(),
        ))
        .unwrap();
    let (_, _, body) = send(&app.router, req).await;
    let project_id = serde_json::from_str::<Value>(&body).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // First upload fills the bounded(1) queue
    let req1 = multipart_sbom_request(
        &format!("/upload?project={}", project_id),
        &admin_token,
        r#"{"bomFormat":"CycloneDX"}"#,
    );
    assert_eq!(send(&app.router, req1).await.0, StatusCode::ACCEPTED);

    // Second upload must fail cleanly with 503 Service Unavailable
    let req2 = multipart_sbom_request(
        &format!("/upload?project={}", project_id),
        &admin_token,
        r#"{"bomFormat":"CycloneDX"}"#,
    );
    assert_eq!(
        send(&app.router, req2).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );

    // Only 1 task row and 1 temp file should exist
    let conn = connect_db(&app.db).await.unwrap();
    let mut rows = conn
        .query("SELECT COUNT(*) FROM tasks WHERE project = ?1;", [project_id])
        .await
        .unwrap();
    let count: i64 = rows.next().await.unwrap().unwrap().get(0).unwrap();
    assert_eq!(count, 1);

    let file_count = std::fs::read_dir(&app.save_dir).unwrap().count();
    assert_eq!(file_count, 1);
}
