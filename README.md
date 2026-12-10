# SONiC Monitor
Monitoring and telemetry dashboard for SONiC network switches built with FastAPI and SQLite, featuring optical telemetry caching, historical graphs, configuration switching, and role-based access control (RBAC).
## Features
- **Telemetry & Optical DOM:** Track SONiC switch health, historical sample ranges, and optical transceiver metrics backed by SQLite caching.
- **Snapshots & Diffs:** Capture and compare switch state snapshots over time.
- **Switch Config:** Switch active switch configurations directly from the dashboard.
- **Role-Based Access Control (RBAC):** Supports `admin` and `readonly` roles with backend enforcement and read-only UI restrictions on write/management controls.
- **User Management:** Admins can create users, reset passwords, and delete accounts from the dashboard.
## Stack
- **Backend:** FastAPI, SQLite
- **Auth:** `scrypt` password hashing with HMAC-signed `HttpOnly` cookies
- **Frontend:** HTML, CSS, JavaScript (`app/static/index.html`)
- **Runtime:** Docker & Docker Compose
## Setup
1. Create your local environment file from the example template: `cp .env.example .env`
2. Build and start the container: `docker compose up -d --build`
3. Open `http://localhost:7374` and sign in.
## Repository Layout
- `app/` — FastAPI app (`main.py`) and dashboard UI (`static/index.html`)
- `data/` — SQLite database directory
- `docker-compose.yml`, `Dockerfile`, `requirements.txt` — Container setup and dependencies
- `.env.example`, `.gitignore` — Environment template and ignored paths
