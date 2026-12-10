# SONiC Monitor

Monitoring and telemetry dashboard for SONiC network switches built with FastAPI and SQLite, featuring optical telemetry caching, historical graphs, configuration switching, and role-based access control (RBAC).

## Features

- **Telemetry & Optical DOM:** Track SONiC switch health, historical sample ranges, and optical transceiver metrics backed by SQLite caching.
- **Snapshots & Diffs:** Capture and compare switch state snapshots over time.
- **Switch Config:** Switch active switch configurations directly from the dashboard.
- **Role-Based Access Control (RBAC):** Supports `admin` and `readonly` roles with backend permission checks and UI restrictions on write/management actions (`Snapshots & Diffs`, `Switch Config`, and user management).
- **User Management:** Admins can create accounts, reset passwords, and delete users from the dashboard modal.

## Screenshots

<table>
  <tr>
    <td width="50%" align="center"><img src="docs/main-screen.png" alt="Dashboard and Telemetry" /><br /><sub><b>Dashboard &amp; Telemetry</b></sub></td>
    <td width="50%" align="center"><img src="docs/login.png" alt="Sign-In Modal" /><br /><sub><b>Sign-In Modal</b></sub></td>
  </tr>
  <tr>
    <td width="50%" align="center"><img src="docs/snapshots.png" alt="Snapshots and Diffs" /><br /><sub><b>Snapshots &amp; Diffs</b></sub></td>
    <td width="50%" align="center"><img src="docs/logview.png" alt="Log Tail" /><br /><sub><b>Log Tail</b></sub></td>
  </tr>
  <tr>
    <td width="50%" align="center"><img src="docs/switch-config.png" alt="Switch Config" /><br /><sub><b>Switch Config</b></sub></td>
    <td width="50%" align="center"><img src="docs/global-switch-settings.png" alt="Global Switch Settings" /><br /><sub><b>Global Switch Settings</b></sub></td>
  </tr>
  <tr>
    <td width="50%" align="center"><img src="docs/user-management.png" alt="User Management" /><br /><sub><b>User Management</b></sub></td>
    <td width="50%"></td>
  </tr>
</table>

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
