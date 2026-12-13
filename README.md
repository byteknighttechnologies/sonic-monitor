# SONiC Monitor

Monitoring and telemetry dashboard for SONiC network switches built with FastAPI and SQLite, featuring optical telemetry caching, historical graphs, configuration switching, and role-based access control (RBAC).

## Features

- **Telemetry & Optical DOM:** Track SONiC switch health, historical sample ranges, auto-scaling throughput graphs, and optical transceiver metrics with alerting for optics.
- **Snapshots & Diffs:** Capture point-in-time switch state snapshots, inspect diffs, and compare full configurations side by side.
- **Logging & Log Tail:** View and tail application and switch logs directly from the dashboard.
- **SSH Terminal:** Open an interactive browser-based SSH session to a switch from the dashboard with manual authentication (`available to admin users only`) and clean terminal output.
- **Switch Config & Global Settings:** Add, rename, or configure switches, switch the active switch across tabs, and manage global settings including auto-refresh interval, polling frequency, automatic config pull, and retention.
- **Role-Based Access Control (RBAC):** Supports `admin` and `readonly` roles with backend permission checks and UI restrictions on write/management actions (`Snapshots & Diffs`, `Switch Config`, and user management).
- **User Management:** Admins can create accounts, reset passwords, and delete users from the dashboard.

## Screenshots

### Dashboard & Telemetry
![Dashboard & Telemetry](docs/main-screen.png)

### Snapshots & Diffs
![Snapshots & Diffs](docs/snapshots.png)

### Log Tail
![Log Tail](docs/logview.png)

## Default Credentials & Environment Variables

- **Default Admin:** `admin` / `admin123` (`SONIC_ADMIN_USER`, `SONIC_ADMIN_PASS`)
- **Default Read-Only:** `readonly` / `readonly123` (`SONIC_READONLY_USER`, `SONIC_READONLY_PASS`)
- **Session Secret:** `SONIC_AUTH_SECRET` (auto-generated per start if unset; set a fixed value for persistent sessions across restarts)
- **Switch / SNMP Variables:** `SW1_SNMP_COMMUNITY`, `SW1_SNMP_V3_AUTH_PASS`, `SW1_SNMP_V3_PRIV_PASS` (see `.env.example`)
- Change default passwords and set a strong `SONIC_AUTH_SECRET` before exposing the dashboard outside a trusted environment.

## Project Structure

```text
sonic-monitor/
├── app/
│   ├── __init__.py          # Python package marker
│   ├── main.py              # FastAPI app, telemetry/snapshot/config routes, SQLite & RBAC auth
│   └── static/
│       └── index.html       # Dashboard UI, telemetry graphs, user modal & role controls
├── data/                    # SQLite database storage (state.db, ignored in Git)
├── docs/                    # Dashboard and feature screenshots
├── Dockerfile               # Application container definition
├── docker-compose.yml       # Service and port configuration (7374)
├── LICENSE                  # MIT License
├── requirements.txt         # Python dependencies
├── SECURITY.md              # Vulnerability reporting and supported versions policy
├── .env.example             # Environment variable template (SW1_* and SONIC_*)
└── .gitignore               # Ignored secrets, DB files, backups & build artifacts
```

## Setup

1. Copy `.env.example` to `.env` and adjust variables as needed: `cp .env.example .env`
2. Build and start the container: `docker compose up -d --build`
3. Open `http://localhost:7374` and sign in with the default or configured credentials.
