import asyncio
import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import shlex
import pty
import sqlite3
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

DATA_DIR = Path(os.environ.get("APP_DATA_DIR", "/data"))
DB_PATH = Path(os.environ.get("APP_DB_PATH", str(DATA_DIR / "state.db")))
SNAPSHOTS_DIR = Path(os.environ.get("APP_SNAPSHOTS_DIR", str(DATA_DIR / "snapshots")))
STATIC_DIR = Path(__file__).parent / "static"
MAX_RETENTION_DAYS = 14
DEFAULT_POLL_ENABLED = True
DEFAULT_POLL_INTERVAL_SEC = max(10, int(os.environ.get("SNMP_POLL_INTERVAL_SEC", "60")))
DEFAULT_AUTO_SNAPSHOT_ENABLED = False
DEFAULT_SNAPSHOT_INTERVAL_SEC = max(30, int(os.environ.get("CONFIG_SNAPSHOT_INTERVAL_SEC", "300")))
DEFAULT_RETENTION_DAYS = min(MAX_RETENTION_DAYS, max(1, int(os.environ.get("RETENTION_DAYS", "7"))))

OIDS = {
    "if_descr": "1.3.6.1.2.1.2.2.1.2",
    "if_admin": "1.3.6.1.2.1.2.2.1.7",
    "if_oper": "1.3.6.1.2.1.2.2.1.8",
    "if_in_err": "1.3.6.1.2.1.2.2.1.14",
    "if_out_err": "1.3.6.1.2.1.2.2.1.20",
    "if_hc_in": "1.3.6.1.2.1.31.1.1.1.6",
    "if_hc_out": "1.3.6.1.2.1.31.1.1.1.10",
    "if_high_speed": "1.3.6.1.2.1.31.1.1.1.15",
}

SYS_OIDS = {
    "hr_cpu_load": "1.3.6.1.2.1.25.3.3.1.2",
    "hr_stor_type": "1.3.6.1.2.1.25.2.3.1.2",
    "hr_stor_descr": "1.3.6.1.2.1.25.2.3.1.3",
    "hr_stor_units": "1.3.6.1.2.1.25.2.3.1.4",
    "hr_stor_size": "1.3.6.1.2.1.25.2.3.1.5",
    "hr_stor_used": "1.3.6.1.2.1.25.2.3.1.6",
}

HR_RAM_TYPE_OID = "1.3.6.1.2.1.25.2.1.2"


def collect_host_cpu_mem(sw: sqlite3.Row) -> tuple[float | None, float | None, float | None, float | None]:
    cpu_pct: float | None = None
    mem_pct: float | None = None
    mem_used_mb: float | None = None
    mem_total_mb: float | None = None

    try:
        proc = subprocess.run(
            build_snmpwalk_cmd(sw, SYS_OIDS["hr_cpu_load"]),
            capture_output=True, text=True, timeout=6,
        )
        if proc.returncode == 0:
            loads = [v for v in (to_int(x) for x in parse_snmp_walk(proc.stdout).values()) if v is not None]
            if loads:
                cpu_pct = round(sum(loads) / len(loads), 1)
    except Exception:
        pass

    try:
        stor_walk: dict[str, dict[int, str]] = {}
        for k in ("hr_stor_type", "hr_stor_descr", "hr_stor_units", "hr_stor_size", "hr_stor_used"):
            proc = subprocess.run(
                build_snmpwalk_cmd(sw, SYS_OIDS[k]),
                capture_output=True, text=True, timeout=6,
            )
            if proc.returncode != 0:
                stor_walk = {}
                break
            stor_walk[k] = parse_snmp_walk(proc.stdout)

        if stor_walk:
            ram_idx = None
            for idx, stype in stor_walk["hr_stor_type"].items():
                if HR_RAM_TYPE_OID in stype or "25.2.1.2" in stype:
                    ram_idx = idx
                    break
            if ram_idx is None:
                for idx, descr in stor_walk["hr_stor_descr"].items():
                    if "physical memory" in descr.lower() or descr.strip().lower() == "ram":
                        ram_idx = idx
                        break
            if ram_idx is not None:
                units = to_int(stor_walk["hr_stor_units"].get(ram_idx)) or 0
                total_u = to_int(stor_walk["hr_stor_size"].get(ram_idx)) or 0
                used_u = to_int(stor_walk["hr_stor_used"].get(ram_idx)) or 0
                if units > 0 and total_u > 0 and used_u >= 0:
                    total_bytes = units * total_u
                    used_bytes = units * used_u
                    mem_total_mb = round(total_bytes / (1024 * 1024), 1)
                    mem_used_mb = round(used_bytes / (1024 * 1024), 1)
                    mem_pct = round((used_u / total_u) * 100.0, 1)
    except Exception:
        pass

    return cpu_pct, mem_pct, mem_used_mb, mem_total_mb

ADMIN_MAP = {"1": "up", "2": "down", "3": "testing"}
OPER_MAP = {
    "1": "up",
    "2": "down",
    "3": "testing",
    "4": "unknown",
    "5": "dormant",
    "6": "notPresent",
    "7": "lowerLayerDown",
}

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS monitor_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    polling_enabled INTEGER NOT NULL DEFAULT 1,
    poll_interval_sec INTEGER NOT NULL DEFAULT 60,
    auto_snapshot_enabled INTEGER NOT NULL DEFAULT 0,
    snapshot_interval_sec INTEGER NOT NULL DEFAULT 300,
    retention_days INTEGER NOT NULL DEFAULT 7
);

INSERT OR IGNORE INTO monitor_settings (
    id, polling_enabled, poll_interval_sec, auto_snapshot_enabled, snapshot_interval_sec, retention_days
) VALUES (1, 1, 60, 0, 300, 7);

CREATE TABLE IF NOT EXISTS switches (
    id TEXT PRIMARY KEY,
    display_name TEXT,
    host TEXT NOT NULL,
    ssh_user TEXT NOT NULL DEFAULT 'admin',
    ssh_port INTEGER NOT NULL DEFAULT 22,
    ssh_key_path TEXT,
    ssh_password_ref TEXT,
    snapshot_cmd TEXT NOT NULL DEFAULT 'sonic-cfggen -d --print-data',
    snmp_version TEXT NOT NULL DEFAULT '2c',
    snmp_port INTEGER NOT NULL DEFAULT 161,
    snmp_community_ref TEXT,
    snmp_v3_user TEXT,
    snmp_v3_sec_level TEXT DEFAULT 'authPriv',
    snmp_v3_auth_proto TEXT DEFAULT 'SHA',
    snmp_v3_auth_pass_ref TEXT,
    snmp_v3_priv_proto TEXT DEFAULT 'AES',
    snmp_v3_priv_pass_ref TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_ssh_ok_at TEXT,
    last_snmp_ok_at TEXT,
    last_error TEXT
);

CREATE TABLE IF NOT EXISTS config_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    switch_id TEXT NOT NULL REFERENCES switches(id) ON DELETE CASCADE,
    captured_at TEXT NOT NULL,
    file_path TEXT NOT NULL UNIQUE,
    sha256_hash TEXT NOT NULL,
    changed_from_prev INTEGER NOT NULL DEFAULT 1,
    diff_summary_json TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_snapshots_switch_time
    ON config_snapshots(switch_id, captured_at DESC);

CREATE TABLE IF NOT EXISTS interface_health (
    switch_id TEXT NOT NULL REFERENCES switches(id) ON DELETE CASCADE,
    if_index INTEGER NOT NULL,
    if_name TEXT NOT NULL,
    admin_status TEXT,
    oper_status TEXT,
    speed_mbps INTEGER,
    in_octets INTEGER,
    out_octets INTEGER,
    in_errors INTEGER,
    out_errors INTEGER,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (switch_id, if_index)
);

CREATE TABLE IF NOT EXISTS interface_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    switch_id TEXT NOT NULL REFERENCES switches(id) ON DELETE CASCADE,
    if_index INTEGER NOT NULL,
    if_name TEXT NOT NULL,
    oper_status TEXT,
    in_octets INTEGER,
    out_octets INTEGER,
    in_errors INTEGER,
    out_errors INTEGER,
    sampled_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_samples_switch_if_time
    ON interface_samples(switch_id, if_index, sampled_at DESC);
"""


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H-%M-%SZ")


def cutoff_iso(retention_days: int) -> str:
    clamped = min(MAX_RETENTION_DAYS, max(1, int(retention_days)))
    dt_cut = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=clamped)
    return dt_cut.strftime("%Y-%m-%dT%H-%M-%SZ")


def open_db() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    SNAPSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=10.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA foreign_keys=ON;")

    sw_cols = {r["name"] for r in conn.execute("PRAGMA table_info(switches)").fetchall()}
    if sw_cols and "ssh_password_ref" not in sw_cols:
        conn.execute("ALTER TABLE switches ADD COLUMN ssh_password_ref TEXT;")
    if sw_cols:
        if "cpu_pct" not in sw_cols:
            conn.execute("ALTER TABLE switches ADD COLUMN cpu_pct REAL;")
        if "mem_pct" not in sw_cols:
            conn.execute("ALTER TABLE switches ADD COLUMN mem_pct REAL;")
        if "mem_used_mb" not in sw_cols:
            conn.execute("ALTER TABLE switches ADD COLUMN mem_used_mb REAL;")
        if "mem_total_mb" not in sw_cols:
            conn.execute("ALTER TABLE switches ADD COLUMN mem_total_mb REAL;")

    ms_cols = {r["name"] for r in conn.execute("PRAGMA table_info(monitor_settings)").fetchall()}
    if ms_cols and "auto_snapshot_enabled" not in ms_cols:
        conn.execute("ALTER TABLE monitor_settings ADD COLUMN auto_snapshot_enabled INTEGER NOT NULL DEFAULT 0;")
    if ms_cols and "snapshot_interval_sec" not in ms_cols:
        conn.execute("ALTER TABLE monitor_settings ADD COLUMN snapshot_interval_sec INTEGER NOT NULL DEFAULT 300;")
    sw_cols = {r[1] for r in conn.execute("PRAGMA table_info(switches)").fetchall()}
    if sw_cols and "display_name" not in sw_cols:
        conn.execute("ALTER TABLE switches ADD COLUMN display_name TEXT;")

    conn.executescript(SCHEMA_SQL)
    return conn


def get_settings(conn: sqlite3.Connection) -> dict[str, Any]:
    row = conn.execute(
        """
        SELECT polling_enabled, poll_interval_sec, auto_snapshot_enabled, snapshot_interval_sec, retention_days
        FROM monitor_settings WHERE id = 1
        """
    ).fetchone()
    if not row:
        return {
            "polling_enabled": DEFAULT_POLL_ENABLED,
            "poll_interval_sec": DEFAULT_POLL_INTERVAL_SEC,
            "auto_snapshot_enabled": DEFAULT_AUTO_SNAPSHOT_ENABLED,
            "snapshot_interval_sec": DEFAULT_SNAPSHOT_INTERVAL_SEC,
            "retention_days": DEFAULT_RETENTION_DAYS,
        }
    return {
        "polling_enabled": bool(row["polling_enabled"]),
        "poll_interval_sec": max(10, min(86400, int(row["poll_interval_sec"]))),
        "auto_snapshot_enabled": bool(row["auto_snapshot_enabled"]),
        "snapshot_interval_sec": max(30, min(86400, int(row["snapshot_interval_sec"]))),
        "retention_days": max(1, min(MAX_RETENTION_DAYS, int(row["retention_days"]))),
    }


def prune_expired_data(conn: sqlite3.Connection, retention_days: int) -> dict[str, int]:
    cut = cutoff_iso(retention_days)
    deleted_samples = 0
    deleted_snapshots = 0

    conn.execute("BEGIN IMMEDIATE;")
    try:
        cur_samples = conn.execute(
            "DELETE FROM interface_samples WHERE sampled_at < ?",
            (cut,),
        )
        deleted_samples = cur_samples.rowcount if cur_samples.rowcount is not None else 0

        old_snaps = conn.execute(
            """
            SELECT id, switch_id, file_path
            FROM config_snapshots
            WHERE captured_at < ?
              AND id NOT IN (
                  SELECT id FROM (
                      SELECT id, ROW_NUMBER() OVER (
                          PARTITION BY switch_id ORDER BY captured_at DESC, id DESC
                      ) AS rn
                      FROM config_snapshots
                  ) WHERE rn = 1
              )
            """,
            (cut,),
        ).fetchall()

        for snap in old_snaps:
            Path(snap["file_path"]).unlink(missing_ok=True)
            conn.execute("DELETE FROM config_snapshots WHERE id = ?", (snap["id"],))
            deleted_snapshots += 1

        conn.execute("COMMIT;")
    except Exception:
        conn.execute("ROLLBACK;")
        raise

    return {
        "deleted_samples": deleted_samples,
        "deleted_snapshots": deleted_snapshots,
        "retention_days": min(MAX_RETENTION_DAYS, max(1, int(retention_days))),
    }


def resolve_secret(ref_or_val: str | None) -> str | None:
    if not ref_or_val:
        return None
    if ref_or_val.startswith("env:"):
        var_name = ref_or_val.split(":", 1)[1].strip()
        return os.environ.get(var_name)
    return ref_or_val


def atomic_write_bytes(target_path: Path, data: bytes) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target_path.name}.",
        suffix=".tmp",
        dir=str(target_path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def diff_dicts(old: dict[str, Any], new: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    added: dict[str, Any] = {}
    removed: dict[str, Any] = {}
    changed: dict[str, dict[str, Any]] = {}

    old_keys = set(old.keys())
    new_keys = set(new.keys())

    for k in sorted(new_keys - old_keys):
        path = f"{prefix}.{k}" if prefix else str(k)
        added[path] = new[k]

    for k in sorted(old_keys - new_keys):
        path = f"{prefix}.{k}" if prefix else str(k)
        removed[path] = old[k]

    for k in sorted(old_keys & new_keys):
        path = f"{prefix}.{k}" if prefix else str(k)
        v_old, v_new = old[k], new[k]
        if isinstance(v_old, dict) and isinstance(v_new, dict):
            nested = diff_dicts(v_old, v_new, prefix=path)
            added.update(nested["added"])
            removed.update(nested["removed"])
            changed.update(nested["changed"])
        elif v_old != v_new:
            changed[path] = {"from": v_old, "to": v_new}

    return {"added": added, "removed": removed, "changed": changed}


def build_snmpwalk_cmd(sw: sqlite3.Row, oid: str, timeout: int = 5) -> list[str]:
    version = str(sw["snmp_version"] or "2c")
    target = f"{sw['host']}:{int(sw['snmp_port'] or 161)}"

    if version == "2c":
        community = resolve_secret(sw["snmp_community_ref"])
        if not community:
            raise ValueError("SNMPv2c community is missing or unset in environment")
        return [
            "snmpwalk", "-v2c", "-c", community,
            "-On", "-OQ", "-t", str(timeout), target, oid,
        ]

    if version == "3":
        user = sw["snmp_v3_user"]
        sec_level = sw["snmp_v3_sec_level"] or "authPriv"
        if not user:
            raise ValueError("SNMPv3 username is required")
        cmd = [
            "snmpwalk", "-v3", "-u", user, "-l", sec_level,
            "-On", "-OQ", "-t", str(timeout),
        ]
        if sec_level in ("authNoPriv", "authPriv"):
            auth_pass = resolve_secret(sw["snmp_v3_auth_pass_ref"])
            if not auth_pass:
                raise ValueError("SNMPv3 auth password is missing or unset")
            cmd.extend(["-a", sw["snmp_v3_auth_proto"] or "SHA", "-A", auth_pass])
        if sec_level == "authPriv":
            priv_pass = resolve_secret(sw["snmp_v3_priv_pass_ref"])
            if not priv_pass:
                raise ValueError("SNMPv3 priv password is missing or unset")
            cmd.extend(["-x", sw["snmp_v3_priv_proto"] or "AES", "-X", priv_pass])
        cmd.extend([target, oid])
        return cmd

    raise ValueError(f"Unsupported SNMP version: {version}")


def parse_snmp_walk(output: str) -> dict[int, str]:
    parsed: dict[int, str] = {}
    for line in output.splitlines():
        if "=" not in line:
            continue
        oid_part, val_part = line.split("=", 1)
        idx_part = oid_part.strip().lstrip(".").split(".")[-1]
        if idx_part.isdigit():
            parsed[int(idx_part)] = val_part.strip().strip('"')
    return parsed


def to_int(val: str | None) -> int | None:
    if not val:
        return None
    m = re.search(r"-?\d+", val)
    return int(m.group(0)) if m else None


def run_snmp_poll(conn: sqlite3.Connection, sw: sqlite3.Row) -> int:
    now_ts = utc_now_iso()
    try:
        walked: dict[str, dict[int, str]] = {}
        for key, oid in OIDS.items():
            proc = subprocess.run(
                build_snmpwalk_cmd(sw, oid),
                capture_output=True, text=True, timeout=8,
            )
            if proc.returncode != 0:
                raise RuntimeError(proc.stderr.strip() or f"snmpwalk failed for {key}")
            walked[key] = parse_snmp_walk(proc.stdout)
    except Exception as exc:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute("UPDATE switches SET last_error = ? WHERE id = ?", (str(exc), sw["id"]))
            conn.execute("COMMIT;")
        finally:
            pass
        raise

    indexes = sorted(set(walked["if_descr"]) | set(walked["if_oper"]) | set(walked["if_hc_in"]))
    health_rows = []
    sample_rows = []
    for idx in indexes:
        if_name = walked["if_descr"].get(idx, f"ifIndex-{idx}")
        admin_status = ADMIN_MAP.get(walked["if_admin"].get(idx, ""), walked["if_admin"].get(idx, "") or "unknown")
        oper_status = OPER_MAP.get(walked["if_oper"].get(idx, ""), walked["if_oper"].get(idx, "") or "unknown")
        speed_mbps = to_int(walked["if_high_speed"].get(idx))
        in_octets = to_int(walked["if_hc_in"].get(idx))
        out_octets = to_int(walked["if_hc_out"].get(idx))
        in_errors = to_int(walked["if_in_err"].get(idx))
        out_errors = to_int(walked["if_out_err"].get(idx))

        health_rows.append((
            sw["id"], idx, if_name, admin_status, oper_status,
            speed_mbps, in_octets, out_octets, in_errors, out_errors, now_ts,
        ))
        sample_rows.append((
            sw["id"], idx, if_name, oper_status,
            in_octets, out_octets, in_errors, out_errors, now_ts,
        ))

    settings = get_settings(conn)

    conn.execute("BEGIN IMMEDIATE;")
    try:
        conn.executemany(
            """
            INSERT INTO interface_health (
                switch_id, if_index, if_name, admin_status, oper_status,
                speed_mbps, in_octets, out_octets, in_errors, out_errors, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(switch_id, if_index) DO UPDATE SET
                if_name = excluded.if_name,
                admin_status = excluded.admin_status,
                oper_status = excluded.oper_status,
                speed_mbps = excluded.speed_mbps,
                in_octets = excluded.in_octets,
                out_octets = excluded.out_octets,
                in_errors = excluded.in_errors,
                out_errors = excluded.out_errors,
                updated_at = excluded.updated_at
            """,
            health_rows,
        )
        conn.executemany(
            """
            INSERT INTO interface_samples (
                switch_id, if_index, if_name, oper_status,
                in_octets, out_octets, in_errors, out_errors, sampled_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            sample_rows,
        )
        cpu_pct, mem_pct, mem_used_mb, mem_total_mb = collect_host_cpu_mem(sw)
        conn.execute(
            """
            UPDATE switches
            SET last_snmp_ok_at = ?, last_error = NULL,
                cpu_pct = COALESCE(?, cpu_pct),
                mem_pct = COALESCE(?, mem_pct),
                mem_used_mb = COALESCE(?, mem_used_mb),
                mem_total_mb = COALESCE(?, mem_total_mb)
            WHERE id = ?
            """,
            (now_ts, cpu_pct, mem_pct, mem_used_mb, mem_total_mb, sw["id"]),
        )
        conn.execute("COMMIT;")
    except Exception:
        conn.execute("ROLLBACK;")
        raise

    prune_expired_data(conn, settings["retention_days"])
    return len(health_rows)




def _fmt_num(raw_val: str) -> str:
    try:
        num = float(raw_val)
        return f"{num:.2f}".rstrip("0").rstrip(".")
    except ValueError:
        return raw_val.strip()


def _fmt_num(raw_val: str) -> str:
    try:
        num = float(raw_val)
        return f"{num:.2f}".rstrip("0").rstrip(".")
    except ValueError:
        return raw_val.strip()


def parse_optical_dom(raw_text: str) -> dict[str, dict[str, str]]:
    """Parse transceiver EEPROM and MonitorData DOM values per interface."""
    import re

    metrics_by_if: dict[str, dict[str, str]] = {}
    current_if: str | None = None
    section: str | None = None

    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        header_m = re.match(r"^(Ethernet\d+(?:/\d+)*|PortChannel\d+):\s*(.*)$", line)
        if header_m:
            current_if = header_m.group(1)
            section = None
            entry = metrics_by_if.setdefault(current_if, {})
            rest = header_m.group(2).strip()
            if rest:
                entry.setdefault("eeprom_status", rest)
            continue

        if_match = re.match(r"^(Ethernet\d+(?:/\d+)*|PortChannel\d+)$", line)
        if if_match:
            current_if = if_match.group(1)
            section = None
            metrics_by_if.setdefault(current_if, {})
            continue

        if not current_if:
            continue

        entry = metrics_by_if.setdefault(current_if, {})

        if line.startswith("DOM Capability:"):
            section = "dom_cap"
            continue
        if line.startswith("MonitorData:"):
            section = "monitor"
            continue
        if line.startswith("ThresholdData:"):
            section = "threshold"
            continue

        if not raw_line.startswith((" ", "\t")) and line.endswith(":"):
            section = None
            continue

        if section == "dom_cap":
            if line.startswith("Rx_power_support:"):
                entry["rx_cap"] = line.split(":", 1)[1].strip()
            elif line.startswith("Tx_power_support:"):
                entry["tx_cap"] = line.split(":", 1)[1].strip()
            elif line.startswith("Temp_support:"):
                entry["temp_cap"] = line.split(":", 1)[1].strip()
            continue

        if section == "monitor":
            if line.startswith("Temperature:"):
                m = re.search(r"(-?\d+(?:\.\d+)?)", line.split(":", 1)[1])
                if m:
                    entry["temp_c"] = _fmt_num(m.group(1))
            elif line.startswith("TXPower:"):
                m = re.search(r"(-?\d+(?:\.\d+)?)", line.split(":", 1)[1])
                if m:
                    entry["tx_pwr_dbm"] = _fmt_num(m.group(1))
            elif line.startswith("RXPower:"):
                m = re.search(r"(-?\d+(?:\.\d+)?)", line.split(":", 1)[1])
                if m:
                    entry["rx_pwr_dbm"] = _fmt_num(m.group(1))
            continue

        if section != "threshold":
            if line.startswith("Vendor PN:"):
                entry["vendor_pn"] = line.split(":", 1)[1].strip()
            elif line.startswith("Vendor Name:"):
                entry["vendor_name"] = line.split(":", 1)[1].strip()

    for iface, entry in metrics_by_if.items():
        caps = [entry.get("temp_cap"), entry.get("tx_cap"), entry.get("rx_cap")]
        if any(c == "True" for c in caps):
            entry.setdefault("dom_supported", "Yes")
        elif any(c == "False" for c in caps):
            entry.setdefault("dom_supported", "No")
        elif "Not detected" in entry.get("eeprom_status", ""):
            entry.setdefault("dom_supported", "—")

        pn = entry.get("vendor_pn")
        status = entry.get("eeprom_status", "")
        if pn:
            entry["optic"] = pn
        elif "Not detected" in status:
            entry["optic"] = "None"
        elif status and "optic" not in entry:
            entry["optic"] = status

    return metrics_by_if


def run_ssh_cmd(sw: sqlite3.Row, remote_cmd: str, timeout: int = 20) -> str:
    password = resolve_secret(sw["ssh_password_ref"])
    ssh_cmd = [
        "ssh",
        "-o", "StrictHostKeyChecking=accept-new",
        "-p", str(int(sw["ssh_port"] or 22)),
    ]
    env = os.environ.copy()
    if password:
        ssh_cmd.extend(["-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no"])
        env["SSHPASS"] = password
        cmd = ["sshpass", "-e", *ssh_cmd]
    else:
        ssh_cmd.extend(["-o", "BatchMode=yes"])
        if sw["ssh_key_path"]:
            ssh_cmd.extend(["-i", sw["ssh_key_path"]])
        cmd = ssh_cmd

    cmd.extend([f"{sw['ssh_user'] or 'admin'}@{sw['host']}", remote_cmd])
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip() or "SSH command failed")
    return proc.stdout


def run_config_snapshot(conn: sqlite3.Connection, sw: sqlite3.Row) -> dict[str, Any]:
    now_ts = utc_now_iso()
    try:
        raw_out = run_ssh_cmd(sw, sw["snapshot_cmd"] or "sonic-cfggen -d --print-data")
        parsed = json.loads(raw_out)
        if not isinstance(parsed, dict):
            raise ValueError("Snapshot output is not a JSON object")
    except Exception as exc:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute("UPDATE switches SET last_error = ? WHERE id = ?", (str(exc), sw["id"]))
            conn.execute("COMMIT;")
        finally:
            pass
        raise

    canonical_bytes = (json.dumps(parsed, indent=2, sort_keys=True) + "\n").encode("utf-8")
    digest = hashlib.sha256(canonical_bytes).hexdigest()

    prev = conn.execute(
        """
        SELECT id, file_path, sha256_hash FROM config_snapshots
        WHERE switch_id = ? ORDER BY captured_at DESC, id DESC LIMIT 1
        """,
        (sw["id"],),
    ).fetchone()

    if prev and prev["sha256_hash"] == digest:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute(
                "UPDATE switches SET last_ssh_ok_at = ?, last_error = NULL WHERE id = ?",
                (now_ts, sw["id"]),
            )
            conn.execute("COMMIT;")
        finally:
            pass
        return {"changed": False, "sha256": digest, "file_path": prev["file_path"], "diff": None}

    diff_obj = None
    if prev and Path(prev["file_path"]).exists():
        prev_json = json.loads(Path(prev["file_path"]).read_text(encoding="utf-8"))
        diff_obj = diff_dicts(prev_json, parsed)

    target_file = SNAPSHOTS_DIR / sw["id"] / f"{now_ts}.json"
    atomic_write_bytes(target_file, canonical_bytes)

    conn.execute("BEGIN IMMEDIATE;")
    try:
        conn.execute(
            """
            INSERT INTO config_snapshots (
                switch_id, captured_at, file_path, sha256_hash, changed_from_prev, diff_summary_json
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                sw["id"],
                now_ts,
                str(target_file),
                digest,
                1 if prev else 0,
                json.dumps(diff_obj) if diff_obj is not None else None,
            ),
        )
        conn.execute(
            "UPDATE switches SET last_ssh_ok_at = ?, last_error = NULL WHERE id = ?",
            (now_ts, sw["id"]),
        )
        conn.execute("COMMIT;")
    except Exception:
        conn.execute("ROLLBACK;")
        raise

    settings = get_settings(conn)
    prune_expired_data(conn, settings["retention_days"])
    return {"changed": prev is not None, "sha256": digest, "file_path": str(target_file), "diff": diff_obj}


async def _run_auto_snapshot_for_switch(switch_id: str) -> None:
    def _work() -> None:
        with open_db() as snap_conn:
            sw_row = snap_conn.execute(
                "SELECT * FROM switches WHERE id = ? AND enabled = 1",
                (switch_id,),
            ).fetchone()
            if sw_row:
                run_config_snapshot(snap_conn, sw_row)

    await asyncio.to_thread(_work)


async def _run_auto_snmp_for_switch(switch_id: str) -> None:
    def _work() -> None:
        with open_db() as poll_conn:
            sw_row = poll_conn.execute(
                "SELECT * FROM switches WHERE id = ? AND enabled = 1",
                (switch_id,),
            ).fetchone()
            if sw_row:
                run_snmp_poll(poll_conn, sw_row)

    await asyncio.to_thread(_work)


async def _background_loop() -> None:
    tick_sec = 5
    last_snmp_run = 0.0
    last_snap_run = 0.0

    while True:
        await asyncio.sleep(tick_sec)
        now_mono = asyncio.get_running_loop().time()
        try:
            with open_db() as conn:
                cfg = get_settings(conn)
                prune_expired_data(conn, cfg["retention_days"])
                switch_ids = [
                    r["id"]
                    for r in conn.execute(
                        "SELECT id FROM switches WHERE enabled = 1 ORDER BY id ASC"
                    ).fetchall()
                ]

            if cfg["polling_enabled"] and (now_mono - last_snmp_run >= cfg["poll_interval_sec"]):
                last_snmp_run = now_mono
                for sw_id in switch_ids:
                    try:
                        await _run_auto_snmp_for_switch(sw_id)
                    except Exception as exc:
                        print(f"[auto-snmp] failed for {sw_id}: {exc}", flush=True)

            if cfg["auto_snapshot_enabled"] and (now_mono - last_snap_run >= cfg["snapshot_interval_sec"]):
                last_snap_run = now_mono
                for sw_id in switch_ids:
                    try:
                        await _run_auto_snapshot_for_switch(sw_id)
                    except Exception as exc:
                        print(f"[auto-snapshot] failed for {sw_id}: {exc}", flush=True)
        except Exception as exc:
            print(f"[background-loop] error: {exc}", flush=True)


@contextlib.asynccontextmanager
async def lifespan(_: FastAPI):
    task = asyncio.create_task(_background_loop())
    try:
        yield
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


class SettingsIn(BaseModel):
    polling_enabled: bool = True
    poll_interval_sec: int = Field(60, ge=10, le=86400)
    auto_snapshot_enabled: bool = False
    snapshot_interval_sec: int = Field(300, ge=30, le=86400)
    retention_days: int = Field(7, ge=1, le=MAX_RETENTION_DAYS)


class SwitchIn(BaseModel):
    id: str = Field(..., min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    host: str = Field(..., min_length=1)
    ssh_user: str = "admin"
    ssh_port: int = Field(22, ge=1, le=65535)
    ssh_key_path: str | None = None
    ssh_password_ref: str | None = "env:SW1_SSH_PASS"
    snapshot_cmd: str = "sonic-cfggen -d --print-data"
    snmp_version: str = Field("2c", pattern=r"^(2c|3)$")
    snmp_port: int = Field(161, ge=1, le=65535)
    snmp_community_ref: str | None = "env:SW1_SNMP_COMMUNITY"
    snmp_v3_user: str | None = None
    snmp_v3_sec_level: str | None = "authPriv"
    snmp_v3_auth_proto: str | None = "SHA"
    snmp_v3_auth_pass_ref: str | None = None
    snmp_v3_priv_proto: str | None = "AES"
    snmp_v3_priv_pass_ref: str | None = None
    enabled: bool = True


app = FastAPI(title="SONiC-Monitor", lifespan=lifespan)

# === AUTH & USER MANAGEMENT START ===
import base64 as _b64
import hashlib as _hashlib
import hmac as _hmac
import json as _json
import os as _os
import secrets as _secrets
import time as _time
from fastapi import Request, Response, WebSocket, WebSocketDisconnect

_AUTH_SECRET = _os.environ.get("SONIC_AUTH_SECRET") or _secrets.token_hex(32)
_AUTH_COOKIE = "sonic_session"
_SESSION_TTL = 86400 * 7


def _hash_pw(password: str, salt: str | None = None) -> str:
    salt_hex = salt or _secrets.token_hex(16)
    dk = _hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt_hex.encode("utf-8"),
        n=16384,
        r=8,
        p=1,
    )
    return f"{salt_hex}${_b64.b64encode(dk).decode('ascii')}"


def _verify_pw(password: str, stored: str) -> bool:
    try:
        salt_hex, expected_b64 = stored.split("$", 1)
        dk = _hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt_hex.encode("utf-8"),
            n=16384,
            r=8,
            p=1,
        )
        actual_b64 = _b64.b64encode(dk).decode("ascii")
        return _hmac.compare_digest(actual_b64, expected_b64)
    except Exception:
        return False


def _issue_session_cookie(username: str, role: str) -> str:
    exp = int(_time.time()) + _SESSION_TTL
    payload = _b64.urlsafe_b64encode(
        _json.dumps({"sub": username, "role": role, "exp": exp}).encode("utf-8")
    ).decode("ascii")
    sig = _hmac.new(_AUTH_SECRET.encode("utf-8"), payload.encode("ascii"), _hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def _read_session_cookie(token: str | None) -> dict[str, str] | None:
    if not token or "." not in token:
        return None
    payload, sig = token.rsplit(".", 1)
    expected = _hmac.new(_AUTH_SECRET.encode("utf-8"), payload.encode("ascii"), _hashlib.sha256).hexdigest()
    if not _hmac.compare_digest(sig, expected):
        return None
    try:
        data = _json.loads(_b64.urlsafe_b64decode(payload.encode("ascii")).decode("utf-8"))
        if int(data.get("exp", 0)) < int(_time.time()):
            return None
        role = str(data.get("role") or "")
        sub = str(data.get("sub") or "")
        if role not in ("admin", "readonly") or not sub:
            return None
        return {"username": sub, "role": role}
    except Exception:
        return None


def _ensure_auth_users(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('admin', 'readonly')),
            created_at TEXT NOT NULL
        )
        """
    )
    default_accounts = [
        (
            _os.environ.get("SONIC_ADMIN_USER", "admin"),
            _os.environ.get("SONIC_ADMIN_PASS", "admin123"),
            "admin",
        ),
        (
            _os.environ.get("SONIC_READONLY_USER", "readonly"),
            _os.environ.get("SONIC_READONLY_PASS", "readonly123"),
            "readonly",
        ),
    ]
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
    for uname, pwd, role in default_accounts:
        row = conn.execute("SELECT username FROM users WHERE username = ?", (uname,)).fetchone()
        if not row:
            conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                (uname, _hash_pw(pwd), role, now_iso),
            )


def _get_session_user(request: Request) -> dict[str, str] | None:
    user = _read_session_cookie(request.cookies.get(_AUTH_COOKIE))
    if not user:
        return None
    with open_db() as conn:
        _ensure_auth_users(conn)
        row = conn.execute(
            "SELECT username, role FROM users WHERE username = ?",
            (user["username"],),
        ).fetchone()
        if not row:
            return None
        return {"username": row["username"], "role": row["role"]}


def _require_admin(request: Request) -> dict[str, str]:
    user = _get_session_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Sign in required")
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin role required")
    return user


@app.get("/api/auth/me")
def api_auth_me(request: Request) -> dict[str, Any]:
    user = _get_session_user(request)
    return {"authenticated": bool(user), "user": user}


@app.post("/api/auth/login")
def api_auth_login(payload: dict[str, Any], response: Response) -> dict[str, Any]:
    username = str(payload.get("username") or "").strip()
    password = str(payload.get("password") or "")
    with open_db() as conn:
        _ensure_auth_users(conn)
        row = conn.execute(
            "SELECT username, password_hash, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    if not row or not _verify_pw(password, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token = _issue_session_cookie(row["username"], row["role"])
    response.set_cookie(
        key=_AUTH_COOKIE,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=_SESSION_TTL,
        path="/",
    )
    return {"authenticated": True, "user": {"username": row["username"], "role": row["role"]}}


@app.post("/api/auth/logout")
def api_auth_logout(response: Response) -> dict[str, Any]:
    response.delete_cookie(key=_AUTH_COOKIE, path="/")
    return {"authenticated": False}


@app.get("/api/auth/users")
def api_list_users(request: Request) -> list[dict[str, Any]]:
    _require_admin(request)
    with open_db() as conn:
        _ensure_auth_users(conn)
        rows = conn.execute(
            "SELECT username, role, created_at FROM users ORDER BY username ASC"
        ).fetchall()
    return [dict(r) for r in rows]


@app.post("/api/auth/users")
def api_create_user(request: Request, payload: dict[str, Any]) -> dict[str, Any]:
    _require_admin(request)
    username = str(payload.get("username") or "").strip()
    password = str(payload.get("password") or "")
    role = str(payload.get("role") or "readonly").strip().lower()
    if not username:
        raise HTTPException(status_code=400, detail="Username is required")
    if len(password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters")
    if role not in ("admin", "readonly"):
        raise HTTPException(status_code=400, detail="Role must be admin or readonly")
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
    with open_db() as conn:
        _ensure_auth_users(conn)
        if conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            raise HTTPException(status_code=409, detail="Username already exists")
        conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (username, _hash_pw(password), role, now_iso),
        )
    return {"username": username, "role": role, "created_at": now_iso}


@app.post("/api/auth/users/{username}/reset-password")
def api_reset_password(username: str, request: Request, payload: dict[str, Any]) -> dict[str, Any]:
    _require_admin(request)
    new_password = str(payload.get("password") or "")
    if len(new_password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters")
    with open_db() as conn:
        _ensure_auth_users(conn)
        row = conn.execute("SELECT username FROM users WHERE username = ?", (username,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="User not found")
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE username = ?",
            (_hash_pw(new_password), username),
        )
    return {"username": username, "reset": True}


@app.delete("/api/auth/users/{username}")
def api_delete_user(username: str, request: Request) -> dict[str, Any]:
    admin_user = _require_admin(request)
    if admin_user["username"] == username:
        raise HTTPException(status_code=400, detail="Cannot delete your own active account")
    with open_db() as conn:
        _ensure_auth_users(conn)
        cur = conn.execute("DELETE FROM users WHERE username = ?", (username,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="User not found")
    return {"username": username, "deleted": True}
# === AUTH & USER MANAGEMENT END ===

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


def serialize_switch(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "host": row["host"],
        "ssh_user": row["ssh_user"],
        "ssh_port": row["ssh_port"],
        "ssh_key_path": row["ssh_key_path"],
        "ssh_password_ref": row["ssh_password_ref"],
        "has_ssh_password": bool(resolve_secret(row["ssh_password_ref"])),
        "snapshot_cmd": row["snapshot_cmd"],
        "snmp_version": row["snmp_version"],
        "snmp_port": row["snmp_port"],
        "snmp_community_ref": row["snmp_community_ref"],
        "has_community": bool(resolve_secret(row["snmp_community_ref"])),
        "snmp_v3_user": row["snmp_v3_user"],
        "snmp_v3_sec_level": row["snmp_v3_sec_level"],
        "snmp_v3_auth_proto": row["snmp_v3_auth_proto"],
        "snmp_v3_auth_pass_ref": row["snmp_v3_auth_pass_ref"],
        "has_v3_auth": bool(resolve_secret(row["snmp_v3_auth_pass_ref"])),
        "snmp_v3_priv_proto": row["snmp_v3_priv_proto"],
        "snmp_v3_priv_pass_ref": row["snmp_v3_priv_pass_ref"],
        "has_v3_priv": bool(resolve_secret(row["snmp_v3_priv_pass_ref"])),
        "enabled": bool(row["enabled"]),
        "last_ssh_ok_at": row["last_ssh_ok_at"],
        "last_snmp_ok_at": row["last_snmp_ok_at"],
        "last_error": row["last_error"],
    }


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/settings")
def read_settings() -> dict[str, Any]:
    with open_db() as conn:
        return get_settings(conn)


@app.put("/api/settings")
def update_settings(request: Request, payload: SettingsIn) -> dict[str, Any]:
    _require_admin(request)
    clamped_days = max(1, min(MAX_RETENTION_DAYS, int(payload.retention_days)))
    clamped_interval = max(10, min(86400, int(payload.poll_interval_sec)))
    clamped_snap_interval = max(30, min(86400, int(payload.snapshot_interval_sec)))
    with open_db() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute(
                """
                UPDATE monitor_settings
                SET polling_enabled = ?,
                    poll_interval_sec = ?,
                    auto_snapshot_enabled = ?,
                    snapshot_interval_sec = ?,
                    retention_days = ?
                WHERE id = 1
                """,
                (
                    1 if payload.polling_enabled else 0,
                    clamped_interval,
                    1 if payload.auto_snapshot_enabled else 0,
                    clamped_snap_interval,
                    clamped_days,
                ),
            )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        pruned = prune_expired_data(conn, clamped_days)
        current = get_settings(conn)
        current["prune_result"] = pruned
        return current


@app.get("/api/switches")
def list_switches() -> list[dict[str, Any]]:
    with open_db() as conn:
        rows = conn.execute("SELECT * FROM switches ORDER BY id ASC").fetchall()
        return [serialize_switch(r) for r in rows]


class SwitchNameIn(BaseModel):
    display_name: str | None = Field(default=None, max_length=120)


@app.patch("/api/switches/{switch_id}")
def update_switch_name(request: Request, switch_id: str, payload: SwitchNameIn) -> dict[str, Any]:
    _require_admin(request)
    cleaned = (payload.display_name or "").strip() or None
    with open_db() as conn:
        sw = conn.execute("SELECT id FROM switches WHERE id = ?", (switch_id,)).fetchone()
        if not sw:
            raise HTTPException(status_code=404, detail="Switch not found")
        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute(
                "UPDATE switches SET display_name = ? WHERE id = ?",
                (cleaned, switch_id),
            )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        row = conn.execute("SELECT * FROM switches WHERE id = ?", (switch_id,)).fetchone()
        return serialize_switch(row)


@app.delete("/api/switches/{switch_id}")
def delete_switch(request: Request, switch_id: str) -> dict[str, Any]:
    _require_admin(request)
    with open_db() as conn:
        sw = conn.execute("SELECT id FROM switches WHERE id = ?", (switch_id,)).fetchone()
        if not sw:
            raise HTTPException(status_code=404, detail="Switch not found")
        snap_rows = conn.execute(
            "SELECT file_path FROM config_snapshots WHERE switch_id = ?",
            (switch_id,),
        ).fetchall()
        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute("DELETE FROM switches WHERE id = ?", (switch_id,))
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        for r in snap_rows:
            Path(r["file_path"]).unlink(missing_ok=True)
        return {"deleted": True, "switch_id": switch_id}


@app.post("/api/switches")
def upsert_switch(request: Request, payload: SwitchIn) -> dict[str, Any]:
    _require_admin(request)
    with open_db() as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute(
                """
                INSERT INTO switches (
                    id, host, ssh_user, ssh_port, ssh_key_path, ssh_password_ref, snapshot_cmd,
                    snmp_version, snmp_port, snmp_community_ref,
                    snmp_v3_user, snmp_v3_sec_level, snmp_v3_auth_proto,
                    snmp_v3_auth_pass_ref, snmp_v3_priv_proto, snmp_v3_priv_pass_ref,
                    enabled
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    host = excluded.host,
                    ssh_user = excluded.ssh_user,
                    ssh_port = excluded.ssh_port,
                    ssh_key_path = excluded.ssh_key_path,
                    ssh_password_ref = excluded.ssh_password_ref,
                    snapshot_cmd = excluded.snapshot_cmd,
                    snmp_version = excluded.snmp_version,
                    snmp_port = excluded.snmp_port,
                    snmp_community_ref = excluded.snmp_community_ref,
                    snmp_v3_user = excluded.snmp_v3_user,
                    snmp_v3_sec_level = excluded.snmp_v3_sec_level,
                    snmp_v3_auth_proto = excluded.snmp_v3_auth_proto,
                    snmp_v3_auth_pass_ref = excluded.snmp_v3_auth_pass_ref,
                    snmp_v3_priv_proto = excluded.snmp_v3_priv_proto,
                    snmp_v3_priv_pass_ref = excluded.snmp_v3_priv_pass_ref,
                    enabled = excluded.enabled
                """,
                (
                    payload.id, payload.host, payload.ssh_user, payload.ssh_port,
                    payload.ssh_key_path, payload.ssh_password_ref, payload.snapshot_cmd,
                    payload.snmp_version, payload.snmp_port, payload.snmp_community_ref,
                    payload.snmp_v3_user, payload.snmp_v3_sec_level, payload.snmp_v3_auth_proto,
                    payload.snmp_v3_auth_pass_ref, payload.snmp_v3_priv_proto,
                    payload.snmp_v3_priv_pass_ref, 1 if payload.enabled else 0,
                ),
            )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
        row = conn.execute("SELECT * FROM switches WHERE id = ?", (payload.id,)).fetchone()
        return serialize_switch(row)


@app.post("/api/switches/{switch_id}/poll")
def trigger_poll(request: Request, switch_id: str) -> dict[str, Any]:
    _require_admin(request)
    with open_db() as conn:
        sw = conn.execute("SELECT * FROM switches WHERE id = ?", (switch_id,)).fetchone()
        if not sw:
            raise HTTPException(status_code=404, detail="Switch not found")
        try:
            count = run_snmp_poll(conn, sw)
            return {"switch_id": switch_id, "interfaces_polled": count}
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc))


@app.post("/api/switches/{switch_id}/snapshot")
def trigger_snapshot(request: Request, switch_id: str) -> dict[str, Any]:
    _require_admin(request)
    with open_db() as conn:
        sw = conn.execute("SELECT * FROM switches WHERE id = ?", (switch_id,)).fetchone()
        if not sw:
            raise HTTPException(status_code=404, detail="Switch not found")
        try:
            return run_config_snapshot(conn, sw)
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc))



@app.get("/api/switches/{switch_id}/system")
def get_switch_system(switch_id: str) -> dict[str, Any]:
    with open_db() as conn:
        row = conn.execute(
            "SELECT id, cpu_pct, mem_pct, mem_used_mb, mem_total_mb, last_snmp_ok_at FROM switches WHERE id = ?",
            (switch_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Switch not found")
        return dict(row)

@app.get("/api/switches/{switch_id}/health")
def get_health(switch_id: str) -> list[dict[str, Any]]:
    with open_db() as conn:
        rows = conn.execute(
            "SELECT * FROM interface_health WHERE switch_id = ? ORDER BY if_index ASC",
            (switch_id,),
        ).fetchall()
        return [dict(r) for r in rows]


def _samples_hours(range_str: str | None) -> int:
    v = (range_str or '24h').strip().lower()
    m_map = {'24h': 24, '1d': 24, '7d': 168, '7days': 168, '14d': 336, '14days': 336}
    if v in m_map: return min(m_map[v], 336)
    m = re.match(r'^(\d+)\s*([hd])$', v)
    if m:
        n = int(m.group(1))
        return max(1, min(n if m.group(2) == 'h' else n * 24, 336))
    return 24

@app.get("/api/switches/{switch_id}/samples")
def get_samples(
    switch_id: str,
    if_index: int | None = Query(None),
    range: str = Query("24h"),
    limit: int = Query(120, ge=5, le=2000),
) -> list[dict[str, Any]]:
    from datetime import datetime, timezone, timedelta
    _hrs = _samples_hours(range)
    _cutoff = (datetime.now(timezone.utc) - timedelta(hours=_hrs)).isoformat()
    with open_db() as conn:
        if if_index is not None:
            rows = conn.execute(
                """
                SELECT sampled_at, if_index, if_name, oper_status, in_octets, out_octets, in_errors, out_errors
                FROM interface_samples
                WHERE switch_id = ? AND if_index = ? AND sampled_at >= ?
                ORDER BY sampled_at DESC, id DESC LIMIT ?
                """,
                (switch_id, if_index, _cutoff, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT sampled_at, if_index, if_name, oper_status,
                       SUM(in_octets) AS in_octets,
                       SUM(out_octets) AS out_octets,
                       SUM(in_errors) AS in_errors,
                       SUM(out_errors) AS out_errors
                FROM interface_samples
                WHERE switch_id = ? AND sampled_at >= ?
                GROUP BY sampled_at
                ORDER BY sampled_at DESC LIMIT ?
                """,
                (switch_id, _cutoff, limit),
            ).fetchall()
        return [dict(r) for r in reversed(rows)]


@app.get("/api/switches/{switch_id}/snapshots")
def get_snapshots(switch_id: str) -> list[dict[str, Any]]:
    with open_db() as conn:
        rows = conn.execute(
            """
            SELECT id, switch_id, captured_at, file_path, sha256_hash, changed_from_prev, diff_summary_json
            FROM config_snapshots WHERE switch_id = ? ORDER BY captured_at DESC, id DESC LIMIT 50
            """,
            (switch_id,),
        ).fetchall()
        out = []
        for r in rows:
            item = dict(r)
            item["diff"] = json.loads(r["diff_summary_json"]) if r["diff_summary_json"] else None
            item.pop("diff_summary_json", None)
            out.append(item)
        return out


@app.get("/api/snapshots/{snapshot_id}")
def get_snapshot_content(snapshot_id: int) -> dict[str, Any]:
    with open_db() as conn:
        row = conn.execute(
            "SELECT id, switch_id, captured_at, file_path, sha256_hash FROM config_snapshots WHERE id = ?",
            (snapshot_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Snapshot not found")
        snap_path = Path(row["file_path"]).resolve()
        root_path = SNAPSHOTS_DIR.resolve()
        if root_path not in snap_path.parents or not snap_path.exists():
            raise HTTPException(status_code=404, detail="Snapshot file missing on disk")
        content = snap_path.read_text(encoding="utf-8")
        return {
            "id": row["id"],
            "switch_id": row["switch_id"],
            "captured_at": row["captured_at"],
            "sha256_hash": row["sha256_hash"],
            "content": content,
        }



    pn_map: dict[str, str] = {}
    cur_if: str | None = None
    for raw_line in raw_text.splitlines():
        s = raw_line.strip()
        if not s:
            continue
        m_if = re.match(r"^(Ethernet\d+(?:/\d+)*|PortChannel\d+)(?::.*)?$", s)
        if m_if:
            cur_if = m_if.group(1)
            continue
        if cur_if and "Vendor PN:" in s:
            val = s.split(":", 1)[1].strip()
            if val and val.upper() != "N/A":
                pn_map[cur_if] = val
    return pn_map



def _ensure_optics_cache_table(conn) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS switch_optics_cache (
            switch_id TEXT PRIMARY KEY,
            command TEXT,
            interfaces_json TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )

def _save_optics_cache(switch_id: str, command: str | None, interfaces: dict[str, Any]) -> str:
    from datetime import datetime, timezone
    import json
    ts = datetime.now(timezone.utc).isoformat()
    with open_db() as conn:
        _ensure_optics_cache_table(conn)
        conn.execute(
            """
            INSERT INTO switch_optics_cache (switch_id, command, interfaces_json, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(switch_id) DO UPDATE SET
                command = excluded.command,
                interfaces_json = excluded.interfaces_json,
                updated_at = excluded.updated_at
            """,
            (switch_id, command or "", json.dumps(interfaces), ts),
        )
    return ts

@app.get("/api/switches/{switch_id}/optics/cached")
def get_cached_optical_dom(switch_id: str) -> dict[str, Any]:
    import json
    with open_db() as conn:
        sw = conn.execute("SELECT * FROM switches WHERE id = ?", (switch_id,)).fetchone()
        if not sw:
            raise HTTPException(status_code=404, detail="Switch not found")
        _ensure_optics_cache_table(conn)
        row = conn.execute(
            "SELECT command, interfaces_json, updated_at FROM switch_optics_cache WHERE switch_id = ?",
            (switch_id,),
        ).fetchone()
    if not row:
        return {
            "switch_id": switch_id,
            "command": None,
            "interfaces": {},
            "updated_at": None,
            "cached": False,
            "error": None,
        }
    try:
        ifaces = json.loads(row["interfaces_json"]) if row["interfaces_json"] else {}
    except Exception:
        ifaces = {}
    return {
        "switch_id": switch_id,
        "command": row["command"] or None,
        "interfaces": ifaces,
        "updated_at": row["updated_at"],
        "cached": True,
        "error": None,
    }


@app.get("/api/switches/{switch_id}/optics/parsed")
def get_parsed_optical_dom(
    switch_id: str,
    interface: str | None = Query(None),
) -> dict[str, Any]:
    with open_db() as conn:
        sw = conn.execute("SELECT * FROM switches WHERE id = ?", (switch_id,)).fetchone()
        if not sw:
            raise HTTPException(status_code=404, detail="Switch not found")

    iface_arg = ""
    if interface:
        if not re.fullmatch(r"[A-Za-z0-9_./:-]+", interface):
            raise HTTPException(status_code=400, detail="Invalid interface name")
        iface_arg = f" {shlex.quote(interface)}"

    dom_cmd = f"show interfaces transceiver eeprom --dom{iface_arg}"
    eeprom_cmd = f"show interfaces transceiver eeprom{iface_arg}"

    merged: dict[str, dict[str, str]] = {}
    used_cmds: list[str] = []
    last_err: str | None = None
    raw_outputs: list[str] = []

    try:
        dom_out = run_ssh_cmd(sw, dom_cmd, timeout=20)
        if dom_out.strip():
            used_cmds.append(dom_cmd)
            raw_outputs.append(dom_out)
            for iface, vals in parse_optical_dom(dom_out).items():
                merged.setdefault(iface, {}).update(vals)
        else:
            last_err = f"{dom_cmd} returned empty output"
    except Exception as exc:
        last_err = str(exc)

    try:
        eeprom_out = run_ssh_cmd(sw, eeprom_cmd, timeout=20)
        if eeprom_out.strip():
            used_cmds.append(eeprom_cmd)
            raw_outputs.append(eeprom_out)
            for iface, vals in parse_optical_dom(eeprom_out).items():
                target = merged.setdefault(iface, {})
                for k, v in vals.items():
                    target.setdefault(k, v)
    except Exception as exc:
        if not used_cmds:
            last_err = str(exc)

    for text in raw_outputs:
        cur_if: str | None = None
        for raw_line in text.splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue
            m_if = re.match(r"^(Ethernet\d+(?:/\d+)*|PortChannel\d+)(?::.*)?$", stripped)
            if m_if:
                cur_if = m_if.group(1)
                continue
            if cur_if and stripped.lower().startswith("vendor pn"):
                parts = stripped.split(":", 1)
                if len(parts) == 2:
                    pn = parts[1].strip()
                    if pn and pn.upper() != "N/A":
                        entry = merged.setdefault(cur_if, {})
                        entry["vendor_pn"] = pn
                        entry["optic"] = pn

    def _env_f(name: str, default: float) -> float:
        try:
            v = os.environ.get(name, "").strip()
            return float(v) if v else default
        except Exception:
            return default

    def _extract_eeprom_bounds(texts: list[str]) -> dict[str, dict[str, tuple[float | None, float | None]]]:
        import re as _re
        bounds: dict[str, dict[str, tuple[float | None, float | None]]] = {}
        cur_if: str | None = None
        in_thresh = False
        for txt in texts:
            for raw_ln in txt.splitlines():
                st = raw_ln.strip()
                if not st:
                    continue
                m_if = _re.match(r"^(Ethernet\d+(?:/\d+)*|PortChannel\d+)(?::.*)?$", st)
                if m_if:
                    cur_if = m_if.group(1)
                    in_thresh = False
                    continue
                if not cur_if:
                    continue
                if st.startswith("ThresholdData:"):
                    in_thresh = True
                    continue
                if not raw_ln.startswith((" ", "\t")) and st.endswith(":"):
                    in_thresh = False
                    continue
                if in_thresh and ":" in st:
                    k_part, v_part = st.split(":", 1)
                    kl = k_part.strip().lower()
                    num_m = _re.search(r"(-?\d+(?:\.\d+)?)", v_part)
                    if not num_m:
                        continue
                    fval = float(num_m.group(1))
                    b_if = bounds.setdefault(cur_if, {})
                    for metric_key, tokens in (("temp_c", ("temp",)), ("tx_pwr_dbm", ("txpower", "tx_power", "tx power", "tx")), ("rx_pwr_dbm", ("rxpower", "rx_power", "rx power", "rx"))):
                        if any(tok in kl for tok in tokens):
                            cur_lo, cur_hi = b_if.get(metric_key, (None, None))
                            if "low" in kl or "min" in kl:
                                cur_lo = fval if cur_lo is None else max(cur_lo, fval)
                            elif "high" in kl or "max" in kl:
                                cur_hi = fval if cur_hi is None else min(cur_hi, fval)
                            b_if[metric_key] = (cur_lo, cur_hi)
        return bounds

    _ee_bounds = _extract_eeprom_bounds(raw_outputs)
    _defaults = {
        "temp_c": (_env_f("OPTIC_TEMP_MIN", 0.0), _env_f("OPTIC_TEMP_MAX", 70.0), "Temp"),
        "tx_pwr_dbm": (_env_f("OPTIC_TX_MIN", -8.0), _env_f("OPTIC_TX_MAX", 1.0), "TX power"),
        "rx_pwr_dbm": (_env_f("OPTIC_RX_MIN", -14.0), _env_f("OPTIC_RX_MAX", 0.5), "RX power"),
    }

    def _env_f(name: str, default: float) -> float:
        try:
            v = os.environ.get(name, "").strip()
            return float(v) if v else default
        except Exception:
            return default

    def _extract_eeprom_bounds(texts: list[str]) -> dict[str, dict[str, tuple[float | None, float | None]]]:
        import re as _re
        key_map = {
            "templowwarning": ("temp_c", "lo"),
            "temphighwarning": ("temp_c", "hi"),
            "txpowerlowwarning": ("tx_pwr_dbm", "lo"),
            "txpowerhighwarning": ("tx_pwr_dbm", "hi"),
            "rxpowerlowwarning": ("rx_pwr_dbm", "lo"),
            "rxpowerhighwarning": ("rx_pwr_dbm", "hi"),
        }
        bounds: dict[str, dict[str, tuple[float | None, float | None]]] = {}
        cur_if: str | None = None
        in_thresh = False
        for txt in texts:
            for raw_ln in txt.splitlines():
                st = raw_ln.strip()
                if not st:
                    continue
                m_if = _re.match(r"^(Ethernet\d+(?:/\d+)*|PortChannel\d+)(?::.*)?$", st)
                if m_if:
                    cur_if = m_if.group(1)
                    in_thresh = False
                    continue
                if not cur_if:
                    continue
                if st.startswith("ThresholdData:"):
                    in_thresh = True
                    continue
                if not raw_ln.startswith((" ", "\t")) and st.endswith(":"):
                    in_thresh = False
                    continue
                if in_thresh and ":" in st:
                    k_part, v_part = st.split(":", 1)
                    k_norm = _re.sub(r"[^a-z0-9]", "", k_part.strip().lower())
                    target = key_map.get(k_norm)
                    if not target:
                        continue
                    num_m = _re.search(r"(-?\d+(?:\.\d+)?)", v_part)
                    if not num_m:
                        continue
                    fval = float(num_m.group(1))
                    metric_key, side = target
                    cur_lo, cur_hi = bounds.setdefault(cur_if, {}).get(metric_key, (None, None))
                    if side == "lo":
                        cur_lo = fval
                    else:
                        cur_hi = fval
                    bounds[cur_if][metric_key] = (cur_lo, cur_hi)
        return bounds

    _ee_bounds = _extract_eeprom_bounds(raw_outputs)
    _defaults = {
        "temp_c": (_env_f("OPTIC_TEMP_MIN", 0.0), _env_f("OPTIC_TEMP_MAX", 75.0), "Temp"),
        "tx_pwr_dbm": (_env_f("OPTIC_TX_MIN", -8.2), _env_f("OPTIC_TX_MAX", 0.5), "TX power"),
        "rx_pwr_dbm": (_env_f("OPTIC_RX_MIN", -14.0), _env_f("OPTIC_RX_MAX", -1.0), "RX power"),
    }

    for _if, _entry in merged.items():
        _reasons = []
        _if_b = _ee_bounds.get(_if, {})
        for _k, (_def_lo, _def_hi, _lbl) in _defaults.items():
            _b_lo, _b_hi = _if_b.get(_k, (None, None))
            _lo = _b_lo if _b_lo is not None else _def_lo
            _hi = _b_hi if _b_hi is not None else _def_hi
            _src_tag = "EEPROM" if (_b_lo is not None and _b_hi is not None) else "limit"
            _raw_v = _entry.get(_k)
            if _raw_v not in (None, "", "—", "N/A"):
                try:
                    _fv = float(str(_raw_v).strip())
                    if _fv < _lo or _fv > _hi:
                        _reasons.append(f"{_lbl} {_fv} outside {_lo}..{_hi} ({_src_tag})")
                except ValueError:
                    pass
        if not _entry.get("optic") or _entry.get("optic") == "None":
            _entry["optic_health"] = "NONE"
            _entry["optic_health_reason"] = ""
        elif _reasons:
            _entry["optic_health"] = "WARN"
            _entry["optic_health_reason"] = "; ".join(_reasons)
        else:
            _entry["optic_health"] = "OK"
            _entry["optic_health_reason"] = "Nominal"

    if used_cmds:
        _cmd_str = " + ".join(used_cmds)
        _cached_at = _save_optics_cache(switch_id, _cmd_str, merged)

        return {
            "switch_id": switch_id,
            "command": _cmd_str,
            "interfaces": merged,
            "error": None,
        }

    return {
        "switch_id": switch_id,
        "command": None,
        "interfaces": {},
        "error": last_err or "Optical DOM command failed",
    }


@app.get("/api/switches/{switch_id}/logs")
def get_log_tail(
    switch_id: str,
    lines: int = Query(100, ge=1, le=500),
    process: str | None = Query(None),
) -> dict[str, Any]:
    with open_db() as conn:
        sw = conn.execute("SELECT * FROM switches WHERE id = ?", (switch_id,)).fetchone()
        if not sw:
            raise HTTPException(status_code=404, detail="Switch not found")
        remote_cmd = f"show logging --lines {lines}"
        if process:
            if not re.fullmatch(r"[A-Za-z0-9_.-]+", process):
                raise HTTPException(status_code=400, detail="Invalid process name")
            remote_cmd = f"show logging {shlex.quote(process)} --lines {lines}"
        try:
            output = run_ssh_cmd(sw, remote_cmd, timeout=15)
            return {"switch_id": switch_id, "lines": lines, "process": process, "output": output}
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc))


# === MANUAL-CREDENTIAL ADMIN SSH TERMINAL WEBSOCKET ===
SSH_IDLE_TIMEOUT_SEC = 900


@app.websocket("/ws/ssh/{switch_id}")
async def ws_ssh_terminal(websocket: WebSocket, switch_id: str) -> None:
    token = websocket.cookies.get(_AUTH_COOKIE)
    session_user = _read_session_cookie(token)
    if not session_user:
        await websocket.close(code=4401, reason="Authentication required")
        return
    if session_user.get("role") != "admin":
        await websocket.close(code=4403, reason="Admin role required")
        return

    with open_db() as conn:
        sw = conn.execute("SELECT id, host, ssh_port FROM switches WHERE id = ?", (switch_id,)).fetchone()
    if not sw:
        await websocket.close(code=4404, reason="Switch not found")
        return

    await websocket.accept()
    key_path: str | None = None
    askpass_path: str | None = None
    proc: asyncio.subprocess.Process | None = None
    master_fd: int | None = None
    slave_fd: int | None = None

    try:
        raw_auth = await asyncio.wait_for(websocket.receive_json(), timeout=60)
        if not isinstance(raw_auth, dict) or raw_auth.get("type") != "auth":
            await websocket.send_json({"type": "error", "message": "Expected initial auth payload."})
            await websocket.close(code=4400)
            return

        ssh_user = str(raw_auth.get("username") or "").strip()
        ssh_pass = str(raw_auth.get("password") or "")
        private_key = str(raw_auth.get("private_key") or "").strip()
        passphrase = str(raw_auth.get("passphrase") or "")
        cols = max(20, min(300, int(raw_auth.get("cols") or 120)))
        rows = max(5, min(120, int(raw_auth.get("rows") or 36)))

        if not ssh_user or (not ssh_pass and not private_key):
            await websocket.send_json({"type": "error", "message": "Manual username and password or private key are required."})
            await websocket.close(code=4400)
            return

        master_fd, slave_fd = pty.openpty()
        os.set_blocking(master_fd, False)

        env = os.environ.copy()
        env["TERM"] = "xterm-256color"
        env["COLUMNS"] = str(cols)
        env["LINES"] = str(rows)

        ssh_cmd = [
            "ssh",
            "-tt",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "UserKnownHostsFile=/tmp/sonic_known_hosts",
            "-o", "NumberOfPasswordPrompts=1",
            "-p", str(int(sw["ssh_port"] or 22)),
        ]

        if private_key:
            with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8") as kf:
                os.chmod(kf.name, 0o600)
                kf.write(private_key + ("\n" if not private_key.endswith("\n") else ""))
                key_path = kf.name
            ssh_cmd.extend(["-i", key_path, "-o", "IdentitiesOnly=yes"])
            if passphrase:
                with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8") as ap:
                    os.chmod(ap.name, 0o700)
                    ap.write("#!/bin/sh\necho \"$SSH_ASKPASS_PHRASE\"\n")
                    askpass_path = ap.name
                env["SSH_ASKPASS"] = askpass_path
                env["SSH_ASKPASS_REQUIRE"] = "force"
                env["SSH_ASKPASS_PHRASE"] = passphrase
                env["DISPLAY"] = ":0"
            elif not ssh_pass:
                ssh_cmd.extend(["-o", "BatchMode=yes"])

        if ssh_pass:
            ssh_cmd.extend(["-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no"])
            env["SSHPASS"] = ssh_pass
            cmd = ["sshpass", "-e", *ssh_cmd, f"{ssh_user}@{sw['host']}"]
        else:
            cmd = [*ssh_cmd, f"{ssh_user}@{sw['host']}"]

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=env,
            start_new_session=True,
        )
        os.close(slave_fd)
        slave_fd = None

        loop = asyncio.get_running_loop()
        out_queue: asyncio.Queue[bytes | None] = asyncio.Queue()

        def _on_pty_readable() -> None:
            try:
                data = os.read(master_fd, 4096)
                if data:
                    out_queue.put_nowait(data)
                else:
                    out_queue.put_nowait(None)
            except BlockingIOError:
                pass
            except OSError:
                out_queue.put_nowait(None)

        loop.add_reader(master_fd, _on_pty_readable)

        async def _pump_output() -> None:
            while True:
                chunk = await out_queue.get()
                if chunk is None:
                    break
                await websocket.send_bytes(chunk)

        async def _pump_input() -> None:
            while True:
                try:
                    msg = await asyncio.wait_for(websocket.receive(), timeout=SSH_IDLE_TIMEOUT_SEC)
                except asyncio.TimeoutError:
                    try:
                        await websocket.send_json({"type": "error", "message": "SSH session timed out after 15 minutes of inactivity."})
                        await websocket.close(code=4408, reason="Idle timeout")
                    except Exception:
                        pass
                    break
                if msg.get("type") == "websocket.disconnect":
                    break
                if msg.get("bytes") is not None:
                    os.write(master_fd, msg["bytes"])
                elif msg.get("text") is not None:
                    txt = msg["text"]
                    try:
                        parsed = json.loads(txt)
                    except Exception:
                        parsed = None
                    if isinstance(parsed, dict) and parsed.get("type") == "resize":
                        r_cols = max(20, min(300, int(parsed.get("cols") or 120)))
                        r_rows = max(5, min(120, int(parsed.get("rows") or 36)))
                        try:
                            import fcntl, struct, termios
                            winsize = struct.pack("HHHH", r_rows, r_cols, 0, 0)
                            fcntl.ioctl(master_fd, termios.TIOCSWINSZ, winsize)
                        except Exception:
                            pass
                    else:
                        os.write(master_fd, txt.encode("utf-8", errors="replace"))

        out_task = asyncio.create_task(_pump_output())
        in_task = asyncio.create_task(_pump_input())
        done, pending = await asyncio.wait(
            [out_task, in_task, asyncio.create_task(proc.wait())],
            return_when=asyncio.FIRST_COMPLETED,
        )
        for t in pending:
            t.cancel()
        try:
            loop.remove_reader(master_fd)
        except Exception:
            pass
    except asyncio.TimeoutError:
        try:
            await websocket.send_json({"type": "error", "message": "Login timed out."})
            await websocket.close(code=4408)
        except Exception:
            pass
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        try:
            await websocket.send_json({"type": "error", "message": str(exc)})
            await websocket.close(code=4500)
        except Exception:
            pass
    finally:
        ssh_pass = ""
        private_key = ""
        passphrase = ""
        if slave_fd is not None:
            try:
                os.close(slave_fd)
            except Exception:
                pass
        if proc and proc.returncode is None:
            try:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), timeout=1.5)
            except Exception:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
        if master_fd is not None:
            try:
                os.close(master_fd)
            except Exception:
                pass
        for path_item in (key_path, askpass_path):
            if path_item:
                try:
                    os.remove(path_item)
                except Exception:
                    pass
