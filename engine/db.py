"""SQLite storage for caches. One small database file in the data folder.

A new connection is opened for each operation. That is cheap with SQLite and
safe when the API handles requests on several threads.
"""

import json
import sqlite3
import time
from contextlib import closing

from engine import config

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
