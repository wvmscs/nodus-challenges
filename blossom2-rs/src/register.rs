// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! The register of the server, on disk (SQLite): it survives a restart.
//! - each deposit: blob, depositor key, time, IP address, type of the file; kept for the
//!   legal duration;
//! - the blocked depositor keys (black list): the host or its AI agent changes it;
//! - the blobs in quarantine: no longer served, kept for an authority;
//! - the log of each change of the black list and of the quarantine.
//!
//! Only the host reads the register (the `register` command).

use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection, OptionalExtension};

/// Seconds since 1970.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// One deposit, as the register keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deposit {
    pub sha256: String,
    pub pubkey: String,
    pub at: u64,
    pub ip: String,
    pub deleted_at: Option<u64>,
}

/// The register, shared.
#[derive(Clone)]
pub struct Register {
    db: Arc<Mutex<Connection>>,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS deposits (
    sha256 TEXT NOT NULL, pubkey TEXT NOT NULL, at INTEGER NOT NULL, ip TEXT NOT NULL,
    deleted_at INTEGER
);
CREATE INDEX IF NOT EXISTS deposits_sha ON deposits(sha256);
CREATE INDEX IF NOT EXISTS deposits_key ON deposits(pubkey);
CREATE TABLE IF NOT EXISTS blocked (
    pubkey TEXT PRIMARY KEY, at INTEGER NOT NULL, by TEXT NOT NULL, reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS quarantine (
    sha256 TEXT PRIMARY KEY, at INTEGER NOT NULL, by TEXT NOT NULL, reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS log (
    at INTEGER NOT NULL, by TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
    reason TEXT NOT NULL
);
";

/// A register of an older version gets the columns it lacks.
fn migrate(c: &Connection) -> rusqlite::Result<()> {
    let has_mime = c
        .prepare("SELECT 1 FROM pragma_table_info('deposits') WHERE name = 'mime'")?
        .exists([])?;
    if !has_mime {
        // The type of the file, as the depositor gave it (or as found in its first
        // bytes). NULL: a deposit of an older version.
        c.execute_batch("ALTER TABLE deposits ADD COLUMN mime TEXT")?;
    }
    Ok(())
}

impl Register {
    /// Opens (or creates) the register at `path`.
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let c = Connection::open(path)?;
        c.busy_timeout(std::time::Duration::from_secs(5))?;
        c.pragma_update(None, "journal_mode", "WAL")?;
        c.execute_batch(SCHEMA)?;
        migrate(&c)?;
        Ok(Register {
            db: Arc::new(Mutex::new(c)),
        })
    }

    /// A register in memory (tests).
    #[cfg(test)]
    pub fn in_memory() -> Self {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(SCHEMA).unwrap();
        migrate(&c).unwrap();
        Register {
            db: Arc::new(Mutex::new(c)),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn record_deposit(
        &self,
        sha256: &str,
        pubkey: &str,
        ip: &str,
        mime: &str,
    ) -> rusqlite::Result<()> {
        self.lock().execute(
            "INSERT INTO deposits (sha256, pubkey, at, ip, mime) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![sha256, pubkey, now() as i64, ip, mime],
        )?;
        Ok(())
    }

    /// The type of the blob: the one of its last deposit not deleted (a blob can have
    /// several depositors). `None`: no such deposit, or a deposit of an older version.
    pub fn mime(&self, sha256: &str) -> Option<String> {
        self.lock()
            .query_row(
                "SELECT mime FROM deposits WHERE sha256 = ?1 AND deleted_at IS NULL
                 AND mime IS NOT NULL ORDER BY at DESC, rowid DESC LIMIT 1",
                params![sha256],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }

    /// `pubkey` deposited `sha256` and did not delete it.
    pub fn holds(&self, sha256: &str, pubkey: &str) -> bool {
        self.lock()
            .query_row(
                "SELECT 1 FROM deposits WHERE sha256 = ?1 AND pubkey = ?2 AND deleted_at IS NULL",
                params![sha256, pubkey],
                |_| Ok(()),
            )
            .optional()
            .ok()
            .flatten()
            .is_some()
    }

    /// Another key than `pubkey` deposited `sha256` and did not delete it.
    pub fn others_hold(&self, sha256: &str, pubkey: &str) -> bool {
        self.lock()
            .query_row(
                "SELECT 1 FROM deposits WHERE sha256 = ?1 AND pubkey <> ?2 AND deleted_at IS NULL",
                params![sha256, pubkey],
                |_| Ok(()),
            )
            .optional()
            .ok()
            .flatten()
            .is_some()
    }

    /// The depositor deleted the blob: the line stays, with the time of the deletion.
    pub fn mark_deleted(&self, sha256: &str, pubkey: &str) -> rusqlite::Result<()> {
        self.lock().execute(
            "UPDATE deposits SET deleted_at = ?3 WHERE sha256 = ?1 AND pubkey = ?2 AND deleted_at IS NULL",
            params![sha256, pubkey, now() as i64],
        )?;
        Ok(())
    }

    /// The blobs `pubkey` holds, oldest first, once each: (sha256, time of the deposit).
    pub fn list(&self, pubkey: &str) -> Vec<(String, u64)> {
        let db = self.lock();
        let Ok(mut q) = db.prepare(
            "SELECT sha256, MIN(at) FROM deposits WHERE pubkey = ?1 AND deleted_at IS NULL
             GROUP BY sha256 ORDER BY MIN(at)",
        ) else {
            return Vec::new();
        };
        q.query_map(params![pubkey], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
        })
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }

    /// The lines of the register about a blob (64 hexadecimal characters) or a key.
    pub fn about(&self, target: &str) -> Vec<Deposit> {
        let db = self.lock();
        let Ok(mut q) = db.prepare(
            "SELECT sha256, pubkey, at, ip, deleted_at FROM deposits
             WHERE sha256 = ?1 OR pubkey = ?1 ORDER BY at",
        ) else {
            return Vec::new();
        };
        q.query_map(params![target], |r| {
            Ok(Deposit {
                sha256: r.get(0)?,
                pubkey: r.get(1)?,
                at: r.get::<_, i64>(2)? as u64,
                ip: r.get(3)?,
                deleted_at: r.get::<_, Option<i64>>(4)?.map(|t| t as u64),
            })
        })
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }

    fn log(&self, db: &Connection, by: &str, action: &str, target: &str, reason: &str) {
        let _ = db.execute(
            "INSERT INTO log (at, by, action, target, reason) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![now() as i64, by, action, target, reason],
        );
        tracing::warn!("{by}: {action} {target} ({reason})");
    }

    pub fn is_blocked(&self, pubkey: &str) -> bool {
        self.lock()
            .query_row(
                "SELECT 1 FROM blocked WHERE pubkey = ?1",
                params![pubkey],
                |_| Ok(()),
            )
            .optional()
            .ok()
            .flatten()
            .is_some()
    }

    /// Blocks a depositor key; `by` names who did it (the host, its agent).
    pub fn block(&self, pubkey: &str, by: &str, reason: &str) -> rusqlite::Result<()> {
        let db = self.lock();
        db.execute(
            "INSERT OR REPLACE INTO blocked (pubkey, at, by, reason) VALUES (?1, ?2, ?3, ?4)",
            params![pubkey, now() as i64, by, reason],
        )?;
        self.log(&db, by, "block", pubkey, reason);
        Ok(())
    }

    /// Takes a key off the black list; false: it was not on it.
    pub fn unblock(&self, pubkey: &str, by: &str, reason: &str) -> rusqlite::Result<bool> {
        let db = self.lock();
        let n = db.execute("DELETE FROM blocked WHERE pubkey = ?1", params![pubkey])?;
        if n > 0 {
            self.log(&db, by, "unblock", pubkey, reason);
        }
        Ok(n > 0)
    }

    /// The black list: (key, time, by, reason).
    pub fn blocked(&self) -> Vec<(String, u64, String, String)> {
        let db = self.lock();
        let Ok(mut q) = db.prepare("SELECT pubkey, at, by, reason FROM blocked ORDER BY at") else {
            return Vec::new();
        };
        q.query_map([], |r| {
            Ok((r.get(0)?, r.get::<_, i64>(1)? as u64, r.get(2)?, r.get(3)?))
        })
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }

    pub fn is_quarantined(&self, sha256: &str) -> bool {
        self.lock()
            .query_row(
                "SELECT 1 FROM quarantine WHERE sha256 = ?1",
                params![sha256],
                |_| Ok(()),
            )
            .optional()
            .ok()
            .flatten()
            .is_some()
    }

    pub fn quarantine(&self, sha256: &str, by: &str, reason: &str) -> rusqlite::Result<()> {
        let db = self.lock();
        db.execute(
            "INSERT OR REPLACE INTO quarantine (sha256, at, by, reason) VALUES (?1, ?2, ?3, ?4)",
            params![sha256, now() as i64, by, reason],
        )?;
        self.log(&db, by, "quarantine", sha256, reason);
        Ok(())
    }

    /// The register answers (the metrics).
    pub fn answers(&self) -> bool {
        self.lock()
            .query_row("SELECT COUNT(*) FROM blocked", [], |r| r.get::<_, i64>(0))
            .is_ok()
    }

    /// Counts for the metrics: blocked keys, blobs in quarantine.
    pub fn counts(&self) -> (u64, u64) {
        let db = self.lock();
        let count = |sql: &str| -> u64 {
            db.query_row(sql, [], |r| r.get::<_, i64>(0))
                .map(|n| n as u64)
                .unwrap_or(0)
        };
        (
            count("SELECT COUNT(*) FROM blocked"),
            count("SELECT COUNT(*) FROM quarantine"),
        )
    }

    /// Forgets the deposit lines and the log lines older than `days` days (the legal
    /// duration). The black list and the quarantine stay until the host changes them.
    pub fn purge(&self, days: u64) -> usize {
        let limit = now().saturating_sub(days * 86400) as i64;
        let db = self.lock();
        let a = db
            .execute("DELETE FROM deposits WHERE at < ?1", params![limit])
            .unwrap_or(0);
        let b = db
            .execute("DELETE FROM log WHERE at < ?1", params![limit])
            .unwrap_or(0);
        a + b
    }
}
