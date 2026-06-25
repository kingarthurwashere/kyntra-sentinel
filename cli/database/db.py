"""
Kyntra Sentinel - SQLite Database Layer
"""

import json
import sqlite3
from pathlib import Path
from datetime import datetime
from typing import Optional

DB_PATH = Path.home() / ".kyntra" / "sentinel.db"


def get_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    _init_db(conn)
    return conn


def _init_db(conn: sqlite3.Connection):
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS scans (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            target      TEXT NOT NULL,
            scan_type   TEXT NOT NULL,
            framework   TEXT,
            server      TEXT,
            ip_address  TEXT,
            started_at  TEXT NOT NULL,
            completed_at TEXT,
            findings    TEXT,
            risk_score  INTEGER DEFAULT 0,
            critical    INTEGER DEFAULT 0,
            high        INTEGER DEFAULT 0,
            medium      INTEGER DEFAULT 0,
            low         INTEGER DEFAULT 0,
            info        INTEGER DEFAULT 0,
            report_path TEXT
        );

        CREATE TABLE IF NOT EXISTS signatures (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            name        TEXT NOT NULL,
            version     TEXT,
            updated_at  TEXT
        );
    """)
    conn.commit()


def save_scan(result) -> int:
    from cli.core.engine import ScanResult
    conn = get_connection()
    findings_json = json.dumps([
        {
            "title": f.title,
            "severity": f.severity.value,
            "description": f.description,
            "recommendation": f.recommendation,
            "category": f.category,
            "evidence": f.evidence,
            "cve": f.cve,
            "cvss": f.cvss,
        }
        for f in result.findings
    ])
    cur = conn.execute("""
        INSERT INTO scans
            (target, scan_type, framework, server, ip_address, started_at, completed_at,
             findings, risk_score, critical, high, medium, low, info)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        result.target, result.scan_type, result.framework, result.server, result.ip_address,
        result.started_at.isoformat(),
        result.completed_at.isoformat() if result.completed_at else None,
        findings_json, result.risk_score,
        result.critical_count, result.high_count, result.medium_count,
        result.low_count, result.info_count,
    ))
    conn.commit()
    scan_id = cur.lastrowid
    conn.close()
    return scan_id


def get_history(limit: int = 20) -> list:
    conn = get_connection()
    rows = conn.execute("""
        SELECT id, target, scan_type, started_at, risk_score,
               critical, high, medium, low, info
        FROM scans
        ORDER BY started_at DESC
        LIMIT ?
    """, (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_scan(scan_id: int) -> Optional[dict]:
    conn = get_connection()
    row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    conn.close()
    if row:
        d = dict(row)
        d["findings"] = json.loads(d.get("findings") or "[]")
        return d
    return None


def get_latest_scan() -> Optional[dict]:
    conn = get_connection()
    row = conn.execute("SELECT * FROM scans ORDER BY started_at DESC LIMIT 1").fetchone()
    conn.close()
    if row:
        d = dict(row)
        d["findings"] = json.loads(d.get("findings") or "[]")
        return d
    return None


def update_report_path(scan_id: int, path: str):
    conn = get_connection()
    conn.execute("UPDATE scans SET report_path = ? WHERE id = ?", (path, scan_id))
    conn.commit()
    conn.close()
