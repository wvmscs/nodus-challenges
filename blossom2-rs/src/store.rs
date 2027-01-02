// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! The storage given to blossom-rs, shared with the rules: the rules read the total size,
//! and delete the files kept long enough.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use blossom_rs::db::{DbError, FileStats, UploadRecord, UserRecord};
use blossom_rs::protocol::BlobDescriptor;
use blossom_rs::{BlobBackend, BlobDatabase, FilesystemBackend, MemoryDatabase};

/// The files on disk (`<dir>/<sha256>.blob`), shared.
#[derive(Clone)]
pub struct Files {
    dir: PathBuf,
    inner: Arc<Mutex<FilesystemBackend>>,
}

impl Files {
    pub fn open(dir: &str) -> std::io::Result<Self> {
        Ok(Files {
            dir: PathBuf::from(dir),
            inner: Arc::new(Mutex::new(FilesystemBackend::new(dir)?)),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FilesystemBackend> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The folder takes a write (the metrics): a small file, written then removed.
    pub fn writable(&self) -> bool {
        let probe = self.dir.join(".probe");
        let ok = std::fs::write(&probe, b"probe").is_ok();
        let _ = std::fs::remove_file(&probe);
        ok
    }

    /// Bytes of all the files.
    pub fn used(&self) -> u64 {
        self.lock().total_bytes()
    }

    /// Blobs kept.
    pub fn count(&self) -> u64 {
        self.lock().len() as u64
    }

    /// Where the blob `sha256` is on disk (`sha256`: 64 hexadecimal characters, checked
    /// by the caller).
    pub fn path(&self, sha256: &str) -> PathBuf {
        self.dir.join(format!("{sha256}.blob"))
    }

    /// Bytes of the blob `sha256`, if the server keeps it.
    pub fn size(&self, sha256: &str) -> Option<u64> {
        std::fs::metadata(self.path(sha256)).ok().map(|m| m.len())
    }

    /// Deletes the blob `sha256` (asked by its depositor).
    pub fn remove(&self, sha256: &str) -> bool {
        self.lock().delete(sha256)
    }

    /// Puts the blob `sha256` in quarantine: out of the served folder, into
    /// `<dir>/quarantine/`, kept for an authority. False: the server does not keep it.
    pub fn quarantine(&self, sha256: &str) -> std::io::Result<bool> {
        let from = self.dir.join(format!("{sha256}.blob"));
        if !from.exists() {
            return Ok(false);
        }
        let q = self.dir.join("quarantine");
        std::fs::create_dir_all(&q)?;
        std::fs::rename(&from, q.join(format!("{sha256}.blob")))?;
        // The index of blossom-rs forgets it (the file is already gone).
        self.lock().delete(sha256);
        Ok(true)
    }

    /// Deletes the files that came more than `keep` ago; gives their SHA-256.
    pub fn expired(&self, keep: Duration) -> Vec<String> {
        let now = SystemTime::now();
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut gone = Vec::new();
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let Some(hash) = name.strip_suffix(".blob") else {
                continue;
            };
            let old = e
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| now.duration_since(t).ok())
                .is_some_and(|age| age > keep);
            if old && hash.len() == 64 {
                self.lock().delete(hash);
                gone.push(hash.to_string());
            }
        }
        gone
    }
}

impl BlobBackend for Files {
    fn insert(&mut self, data: Vec<u8>, base_url: &str) -> BlobDescriptor {
        self.lock().insert(data, base_url)
    }
    fn insert_with_hash(
        &mut self,
        data: Vec<u8>,
        hash: &str,
        original_size: u64,
        base_url: &str,
    ) -> BlobDescriptor {
        self.lock()
            .insert_with_hash(data, hash, original_size, base_url)
    }
    fn get(&self, sha256: &str) -> Option<Vec<u8>> {
        self.lock().get(sha256)
    }
    fn exists(&self, sha256: &str) -> bool {
        self.lock().exists(sha256)
    }
    fn delete(&mut self, sha256: &str) -> bool {
        self.lock().delete(sha256)
    }
    fn len(&self) -> usize {
        self.lock().len()
    }
    fn total_bytes(&self) -> u64 {
        self.lock().total_bytes()
    }
    fn insert_stream(
        &mut self,
        reader: &mut dyn std::io::Read,
        size: u64,
        base_url: &str,
    ) -> Result<BlobDescriptor, String> {
        self.lock().insert_stream(reader, size, base_url)
    }
}

/// The records blossom-rs keeps of the uploads, in memory. The durable register of the
/// deposits is [`crate::register::Register`]; the deletions and the lists use it, never
/// these records.
#[derive(Clone, Default)]
pub struct Records {
    inner: Arc<Mutex<MemoryDatabase>>,
}

impl Records {
    fn lock(&self) -> std::sync::MutexGuard<'_, MemoryDatabase> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Forgets the uploads of files deleted.
    pub fn forget(&self, hashes: &[String]) {
        let mut db = self.lock();
        for h in hashes {
            let _ = db.delete_upload(h);
        }
    }
}

fn user(pubkey: &str) -> UserRecord {
    UserRecord {
        pubkey: pubkey.to_string(),
        role: "member".into(),
        quota_bytes: None,
        used_bytes: 0,
    }
}

impl BlobDatabase for Records {
    fn record_upload(&mut self, record: &UploadRecord) -> Result<(), DbError> {
        self.lock().record_upload(record)
    }
    fn get_upload(&self, sha256: &str) -> Result<UploadRecord, DbError> {
        self.lock().get_upload(sha256)
    }
    fn list_uploads_by_pubkey(&self, pubkey: &str) -> Result<Vec<UploadRecord>, DbError> {
        self.lock().list_uploads_by_pubkey(pubkey)
    }
    fn delete_upload(&mut self, sha256: &str) -> Result<bool, DbError> {
        self.lock().delete_upload(sha256)
    }
    fn get_or_create_user(&mut self, pubkey: &str) -> Result<UserRecord, DbError> {
        Ok(user(pubkey))
    }
    fn set_quota(&mut self, _pubkey: &str, _quota_bytes: Option<u64>) -> Result<(), DbError> {
        Ok(())
    }
    fn check_quota(&self, _pubkey: &str, _additional_bytes: u64) -> Result<(), DbError> {
        Ok(())
    }
    fn update_used_bytes(&mut self, _pubkey: &str, _used_bytes: u64) -> Result<(), DbError> {
        Ok(())
    }
    fn record_access(&mut self, sha256: &str, bytes_served: u64) -> Result<(), DbError> {
        self.lock().record_access(sha256, bytes_served)
    }
    fn get_stats(&self, sha256: &str) -> Result<FileStats, DbError> {
        self.lock().get_stats(sha256)
    }
    fn upload_count(&self) -> usize {
        self.lock().upload_count()
    }
    fn user_count(&self) -> usize {
        0
    }
    fn set_role(&mut self, _pubkey: &str, _role: &str) -> Result<(), DbError> {
        Ok(())
    }
    fn get_role(&self, _pubkey: &str) -> String {
        "member".into()
    }
    fn list_users_by_role(&self, _role: &str) -> Result<Vec<UserRecord>, DbError> {
        Ok(Vec::new())
    }
}
