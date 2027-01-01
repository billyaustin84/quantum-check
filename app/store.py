"""Report history in a local SQLite file."""
import json
import os
import sqlite3
from pathlib import Path


class Store:
    def __init__(self, path=None):
        self.db = sqlite3.connect(path or Path(os.environ.get("DATA_DIR", ".")) / "history.db")
        self.db.row_factory = sqlite3.Row
        with self.db:
            self.db.execute("CREATE TABLE IF NOT EXISTS reports (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                            "created_at TEXT, kind TEXT, title TEXT, overall TEXT, targets INTEGER, results TEXT)")

    def update_ratings(self, rate):
        """Once per database: reports saved before rules version 1 could be "ok" with parts that weren't checked."""
        if self.db.execute("PRAGMA user_version").fetchone()[0] >= 1:
            return
        with self.db:
            for row in self.db.execute("SELECT id, results FROM reports WHERE overall = 'ok'").fetchall():
                self.db.execute("UPDATE reports SET overall = ? WHERE id = ?", (rate(json.loads(row["results"])), row["id"]))
            self.db.execute("PRAGMA user_version = 1")

    def add(self, report):
        with self.db:
            return self.db.execute(
                "INSERT INTO reports (created_at, kind, title, overall, targets, results) VALUES (?,?,?,?,?,?)",
                (report["created_at"], report["kind"], report["title"], report["overall"],
                 len(report["results"]), json.dumps(report["results"]))).lastrowid

    def list(self, before=None, limit=200):
        """The newest reports, or the newest of those with an ID below `before`."""
        return [dict(r) for r in self.db.execute(
            "SELECT id, created_at, kind, title, overall, targets FROM reports "
            "WHERE ? IS NULL OR id < ? ORDER BY id DESC LIMIT ?", (before, before, limit))]

    def get(self, report_id):
        row = self.db.execute("SELECT id, created_at, kind, title, overall, results FROM reports WHERE id = ?", (report_id,)).fetchone()
        return dict(row) | {"results": json.loads(row["results"])} if row else None

    def delete(self, report_id):
        with self.db:
            return self.db.execute("DELETE FROM reports WHERE id = ?", (report_id,)).rowcount > 0
