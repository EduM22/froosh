use axum::{http::StatusCode, routing::post, Router};

#[tokio::main]
async fn main() {
    let app = Router::new().route("/upload", post(upload_sbom));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000")
        .await
        .unwrap();
    axum::serve(listener, app).await.unwrap();
}

async fn upload_sbom() -> Result<StatusCode, (StatusCode, String)> {
    //TODO: add upload to s3 part
    Err((StatusCode::BAD_REQUEST, "No file uploaded".to_string()))
}
