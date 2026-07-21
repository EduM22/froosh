# froosh
froosh - Software Bill of Materials (SBOM) Ingestion & Vulnerability Service

## Quick Start & Run
```bash
cargo run -- run -p 3000
```
Then open [http://127.0.0.1:3000](http://127.0.0.1:3000) in your browser. Default Admin Login:
- **Email**: `admin@froosh.local`
- **Password**: `Password1`

---

## API Usage with `curl`

### 1. Authenticate & Obtain Bearer Token
Send a `POST` request to `/login`:
```bash
TOKEN=$(curl -s -X POST http://127.0.0.1:3000/login \
  -H "Content-Type: application/json" \
  -d '{"email": "admin@froosh.local", "password": "Password1"}' \
  | jq -r '.token')

echo "Your Bearer Token is: $TOKEN"
```

### 2. Invite / Create a New User
```bash
curl -i -X POST http://127.0.0.1:3000/users \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"email": "jane@example.com", "password": "SecurePassword1"}'
```

### 3. List Projects
```bash
curl -s http://127.0.0.1:3000/projects \
  -H "Authorization: Bearer $TOKEN"
```

### 3. Create a New Project
```bash
curl -i -X POST http://127.0.0.1:3000/projects \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name": "Backend Service", "description": "Production API microservice"}'
```

### 4. Upload CycloneDX / SPDX SBOM File
```bash
curl -i -X POST "http://127.0.0.1:3000/upload?project=<PROJECT_ID>&prod=true" \
  -H "Authorization: Bearer $TOKEN" \
  -F "sbom=@sample-sbom.json"
```

### 5. View Project Tasks
```bash
curl -s http://127.0.0.1:3000/projects/<PROJECT_ID>/tasks \
  -H "Authorization: Bearer $TOKEN"
```

### 6. View Task Vulnerability Scan Results
```bash
curl -s http://127.0.0.1:3000/tasks/<TASK_ID> \
  -H "Authorization: Bearer $TOKEN"
```

---

## Container Build
```bash
podman build -f Containerfile -t froosh:latest
```