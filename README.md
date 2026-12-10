# SONiC Monitor
Monitoring and telemetry dashboard for SONiC network switches built with FastAPI and SQLite, featuring optical telemetry caching, historical graphs, configuration switching, and role-based access control (RBAC).
## Features
- **Telemetry & Optical DOM:** Track SONiC switch health, historical sample ranges, and optical transceiver metrics backed by SQLite caching.
- **Snapshots & Diffs:** Capture and compare switch state snapshots over time.
- **Switch Config:** Switch active switch configurations directly from the dashboard.
- **Role-Based Access Control (RBAC):** Supports `admin` and `readonly` roles with backend permission checks and UI restrictions on write/management actions (`Snapshots & Diffs`, `Switch Config`, and user management).
- **User Management:** Admins can create accounts, reset passwords, and delete users from the dashboard modal.
## Default Credentials & Authentication
- Initial accounts and secrets are configured via environment variables in `.env` (see `.env.example`), including `admin` and `readonly` role credentials and `SONIC_AUTH_SECRET` for HMAC-signed `HttpOnly` session cookies.
- Check `.env.example` (or your `.env` file) for the initial `admin` and `readonly` usernames/passwords set on first startup.
- Change any default or example passwords immediately after logging in, and generate a strong random `SONIC_AUTH_SECRET` before exposing the dashboard on a network.
## Stack
- **Backend:** FastAPI, SQLite
- **Authentication:** `scrypt` password hashing with HMAC-signed `HttpOnly` cookies
- **Frontend:** HTML, CSS, JavaScript (`app/static/index.html`)
- **Deployment:** Docker & Docker Compose
## Project Structure
- `app/__init__.py` — Python package marker
- `app/main.py` — FastAPI application, telemetry/snapshot/config routes, SQLite store, and RBAC auth
- `app/static/index.html` — Single-page dashboard UI, graphs, user modal, and role permission handling
- `data/` — Local SQLite database storage (`state.db`, ignored by Git)
- `docker-compose.yml` — Service and port configuration (`7374`)
- `Dockerfile` — Container build definition
- `requirements.txt` — Python dependencies
- `.env.example` — Template for environment variables and credentials
- `.gitignore` — Excludes secrets, SQLite files, backups, and build/cache artifacts
## Setup
1. Copy the example environment file and configure your secrets and credentials: `cp .env.example .env`
2. Build and start the container: `docker compose up -d --build`
3. Open `http://localhost:7374` and sign in.
## Notes
- Keep `.env` and `data/*.db` out of version control; configure strong secrets before exposing the dashboard on a network.
