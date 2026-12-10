# SONiC Monitor

Monitoring and telemetry dashboard for SONiC network switches built with FastAPI and SQLite, featuring optical telemetry caching, historical graphs, configuration switching, and role-based access control (RBAC).

## Features

- **Telemetry & Optical DOM:** Track SONiC switch health, historical sample ranges, and optical transceiver metrics backed by SQLite caching.
- **Snapshots & Diffs:** Capture and compare switch state snapshots over time.
- **Switch Config:** Switch active switch configurations directly from the dashboard.
- **Role-Based Access Control (RBAC):** Supports `admin` and `readonly` roles with backend permission checks and UI restrictions on write/management actions (`Snapshots & Diffs`, `Switch Config`, and user management).
- **User Management:** Admins can create accounts, reset passwords, and delete users from the dashboard modal.

## Screenshots

| Dashboard & Telemetry | Sign-In Modal |
| :---: | :---: |
| ![Dashboard & Telemetry](docs/main-screen.png) | ![Sign-In Modal](docs/login.png) |
| **Snapshots & Diffs** | **Log Tail** |
| ![Snapshots & Diffs](docs/snapshots.png) | ![Log Tail](docs/logview.png) |
| **Switch Config** | **Global Switch Settings** |
| ![Switch Config](docs/switch-config.png) | ![Global Switch Settings](docs/global-switch-settings.png) |
| **User Management** | |
| ![User Management](docs/user-management.png) | |

## Default Credentials & Environment Variables

- **Default Admin:** `admin` / `admin123` (`SONIC_ADMIN_USER`, `SONIC_ADMIN_PASS`)
- **Default Read-Only:** `readonly` / `readonly123` (`SONIC_READONLY_USER`, `SONIC_READONLY_PASS`)
- **Session Secret:** `SONIC_AUTH_SECRET` (auto-generated per start if unset; set a fixed value for persistent sessions across restarts)
- **Switch / SNMP Variables:** `SW1_SNMP_COMMUNITY`, `SW1_SNMP_V3_AUTH_PASS`, `SW1_SNMP_V3_PRIV_PASS` (see `.env.example`)
- Change default passwords and set a strong `SONIC_AUTH_SECRET` before exposing the dashboard outside a trusted environment.

## Project Structure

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
    ├── requirements.txt         # Python dependencies
    ├── .env.example             # Environment variable template
    └── .gitignore               # Ignored secrets, DB files, backups & build artifacts

## Setup

1. Copy `.env.example` to `.env` and adjust variables as needed: `cp .env.example .env`
2. Build and start the container: `docker compose up -d --build`
3. Open `http://localhost:7374` and sign in with the default or configured credentials.
