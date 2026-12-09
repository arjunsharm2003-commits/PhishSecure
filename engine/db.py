"""SQLite storage for caches. One small database file in the data folder.

A new connection is opened for each operation. That is cheap with SQLite and
safe when the API handles requests on several threads.
"""

import json
import sqlite3
import time
from contextlib import closing

from engine import config, scoring

_SCHEMA = """
CREATE TABLE IF NOT EXISTS verdict_cache (
    url      TEXT PRIMARY KEY,
    result   TEXT NOT NULL,      -- the scan result as JSON
    created  REAL NOT NULL       -- Unix time
);
CREATE TABLE IF NOT EXISTS dns_cache (
    host     TEXT PRIMARY KEY,
    status   TEXT NOT NULL,      -- "blocked" or "ok"
    created  REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS explain_cache (
    domain   TEXT NOT NULL,
    verdict  TEXT NOT NULL,
    en       TEXT NOT NULL,
    hi       TEXT NOT NULL,
    created  REAL NOT NULL,
    PRIMARY KEY (domain, verdict)
);
-- Phase 4: what was checked or caught (shown in the app's History tab)
CREATE TABLE IF NOT EXISTS history (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    kind     TEXT NOT NULL,      -- "url", "file" or "message"
    target   TEXT NOT NULL,      -- URL, file path, or "(text not stored)" for messages
    verdict  TEXT NOT NULL,
    score    INTEGER NOT NULL,
    reasons  TEXT NOT NULL,      -- JSON list of reasons
    created  REAL NOT NULL
);
-- VirusTotal answers per file hash (only the hash is ever sent to VirusTotal)
CREATE TABLE IF NOT EXISTS file_cache (
    sha256   TEXT PRIMARY KEY,
    result   TEXT NOT NULL,      -- JSON: {"status": "found"/"not_found", "malicious": n, ...}
    created  REAL NOT NULL
);
-- Files moved to the quarantine folder
CREATE TABLE IF NOT EXISTS quarantine (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256         TEXT NOT NULL,
    original_path  TEXT NOT NULL,
    stored_name    TEXT NOT NULL,  -- file name inside the quarantine folder
    score          INTEGER NOT NULL,
    reasons        TEXT NOT NULL,  -- JSON list of reasons
    status         TEXT NOT NULL,  -- "quarantined", "restored" or "deleted"
    created        REAL NOT NULL
);
-- Hashes the user restored from quarantine: never quarantined again
CREATE TABLE IF NOT EXISTS trusted_files (
    sha256   TEXT PRIMARY KEY,
    created  REAL NOT NULL
);
"""


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(config.data_dir() / "phishsecure.db", timeout=5)
    conn.executescript(_SCHEMA)  # creates tables the first time; does nothing afterwards
    return conn


def _fresh(created: float, max_age_seconds: float) -> bool:
    return time.time() - created < max_age_seconds


# --- Verdict cache ---------------------------------------------------------
def get_verdict(url: str, max_age_seconds: float) -> dict | None:
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT result, created FROM verdict_cache WHERE url = ?", (url,)
        ).fetchone()
    if row and _fresh(row[1], max_age_seconds):
        return json.loads(row[0])
    return None


def save_verdict(url: str, result: dict) -> None:
    with closing(_connect()) as conn, conn:
        conn.execute(
            "INSERT OR REPLACE INTO verdict_cache (url, result, created) VALUES (?, ?, ?)",
            (url, json.dumps(result, ensure_ascii=False), time.time()),
        )


# --- DNS cache -------------------------------------------------------------
def get_dns(host: str, max_age_seconds: float) -> str | None:
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT status, created FROM dns_cache WHERE host = ?", (host,)
        ).fetchone()
    if row and _fresh(row[1], max_age_seconds):
        return row[0]
    return None


def save_dns(host: str, status: str) -> None:
    with closing(_connect()) as conn, conn:
        conn.execute(
            "INSERT OR REPLACE INTO dns_cache (host, status, created) VALUES (?, ?, ?)",
            (host, status, time.time()),
        )


# --- Explanation cache -----------------------------------------------------
def get_explanation(domain: str, verdict: str, max_age_seconds: float) -> dict | None:
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT en, hi, created FROM explain_cache WHERE domain = ? AND verdict = ?",
            (domain, verdict),
        ).fetchone()
    if row and _fresh(row[2], max_age_seconds):
        return {"en": row[0], "hi": row[1]}
    return None


def save_explanation(domain: str, verdict: str, en: str, hi: str) -> None:
    with closing(_connect()) as conn, conn:
        conn.execute(
            "INSERT OR REPLACE INTO explain_cache (domain, verdict, en, hi, created) "
            "VALUES (?, ?, ?, ?, ?)",
            (domain, verdict, en, hi, time.time()),
        )


# --- History (Phase 4) -----------------------------------------------------
def add_history(kind: str, target: str, verdict: str, score: int, reasons: list[dict]) -> None:
    """Record one check. Keeps only the newest HISTORY_MAX_ROWS rows."""
    with closing(_connect()) as conn, conn:
        conn.execute(
            "INSERT INTO history (kind, target, verdict, score, reasons, created) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (kind, target, verdict, score, json.dumps(reasons, ensure_ascii=False), time.time()),
        )
        conn.execute(
            "DELETE FROM history WHERE id NOT IN (SELECT id FROM history ORDER BY id DESC LIMIT ?)",
            (scoring.HISTORY_MAX_ROWS,),
        )


def list_history(limit: int = 200) -> list[dict]:
    with closing(_connect()) as conn:
        rows = conn.execute(
            "SELECT kind, target, verdict, score, reasons, created FROM history "
            "ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        {
            "kind": r[0],
            "target": r[1],
            "verdict": r[2],
            "score": r[3],
            "reasons": json.loads(r[4]),
            "created": r[5],
        }
        for r in rows
    ]


# --- VirusTotal cache ------------------------------------------------------
def get_file_result(sha256: str) -> dict | None:
    """A cached VirusTotal answer, if it is still fresh (found: 24 h, not found: 1 h)."""
    with closing(_connect()) as conn:
        row = conn.execute(
            "SELECT result, created FROM file_cache WHERE sha256 = ?", (sha256,)
        ).fetchone()
    if not row:
        return None
    result = json.loads(row[0])
    max_age = (
        scoring.VT_RESULT_CACHE_SECONDS
        if result.get("status") == "found"
        else scoring.VT_NOT_FOUND_CACHE_SECONDS
    )
    return result if _fresh(row[1], max_age) else None


def save_file_result(sha256: str, result: dict) -> None:
    with closing(_connect()) as conn, conn:
        conn.execute(
            "INSERT OR REPLACE INTO file_cache (sha256, result, created) VALUES (?, ?, ?)",
            (sha256, json.dumps(result), time.time()),
        )


# --- Quarantine index ------------------------------------------------------
def add_quarantine(
    sha256: str, original_path: str, stored_name: str, score: int, reasons: list[dict]
) -> int:
    with closing(_connect()) as conn, conn:
        cursor = conn.execute(
            "INSERT INTO quarantine "
            "(sha256, original_path, stored_name, score, reasons, status, created) "
            "VALUES (?, ?, ?, ?, ?, 'quarantined', ?)",
            (
                sha256,
                original_path,
                stored_name,
                score,
                json.dumps(reasons, ensure_ascii=False),
                time.time(),
            ),
        )
        return int(cursor.lastrowid)


def _quarantine_row(row) -> dict:
    return {
        "id": row[0],
        "sha256": row[1],
        "original_path": row[2],
        "stored_name": row[3],
        "score": row[4],
        "reasons": json.loads(row[5]),
        "status": row[6],
        "created": row[7],
    }


_QUARANTINE_COLUMNS = "id, sha256, original_path, stored_name, score, reasons, status, created"


def list_quarantine() -> list[dict]:
    """Files currently in quarantine, newest first."""
    with closing(_connect()) as conn:
        rows = conn.execute(
            f"SELECT {_QUARANTINE_COLUMNS} FROM quarantine "
            "WHERE status = 'quarantined' ORDER BY id DESC"
        ).fetchall()
    return [_quarantine_row(r) for r in rows]


def get_quarantine(item_id: int) -> dict | None:
    with closing(_connect()) as conn:
        row = conn.execute(
            f"SELECT {_QUARANTINE_COLUMNS} FROM quarantine WHERE id = ?", (item_id,)
        ).fetchone()
    return _quarantine_row(row) if row else None


def set_quarantine_status(item_id: int, status: str) -> None:
    with closing(_connect()) as conn, conn:
        conn.execute("UPDATE quarantine SET status = ? WHERE id = ?", (status, item_id))


# --- Files the user trusts (restored from quarantine) ----------------------
def trust_file(sha256: str) -> None:
    with closing(_connect()) as conn, conn:
        conn.execute(
            "INSERT OR REPLACE INTO trusted_files (sha256, created) VALUES (?, ?)",
            (sha256, time.time()),
        )


def is_trusted_file(sha256: str) -> bool:
    with closing(_connect()) as conn:
        row = conn.execute("SELECT 1 FROM trusted_files WHERE sha256 = ?", (sha256,)).fetchone()
    return row is not None
