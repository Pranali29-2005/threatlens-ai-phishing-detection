import sqlite3
from contextlib import closing
from datetime import datetime

from config import DATABASE_PATH


def get_connection():
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with closing(get_connection()) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                result TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                confidence REAL NOT NULL,
                reasons TEXT NOT NULL,
                osint_json TEXT NOT NULL,
                report_pdf TEXT,
                report_json TEXT,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def save_scan(url, result, risk_score, confidence, reasons, osint_json, report_pdf=None, report_json=None):
    created_at = datetime.utcnow().isoformat(timespec="seconds") + "Z"
    with closing(get_connection()) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (
                url, result, risk_score, confidence, reasons, osint_json,
                report_pdf, report_json, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (url, result, risk_score, confidence, reasons, osint_json, report_pdf, report_json, created_at),
        )
        conn.commit()
        return cursor.lastrowid


def update_report_paths(scan_id, report_pdf, report_json):
    with closing(get_connection()) as conn:
        conn.execute(
            "UPDATE scans SET report_pdf = ?, report_json = ? WHERE id = ?",
            (report_pdf, report_json, scan_id),
        )
        conn.commit()


def get_recent_scans(limit=8):
    with closing(get_connection()) as conn:
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]


def get_scan(scan_id):
    with closing(get_connection()) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return dict(row) if row else None


def get_all_scans():
    with closing(get_connection()) as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
        return [dict(row) for row in rows]

