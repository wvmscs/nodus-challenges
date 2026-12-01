// SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
// SPDX-License-Identifier: GPL-3.0-or-later
//! In a container started as root, as the usual images do: the data folder is given to
//! the account of the image (`RUN_AS`, `uid:gid`), then the program runs as that account.
//! Not root, or no `RUN_AS`: nothing changes.

use std::path::Path;

/// The environment variable that names the account: `uid:gid`.
pub const RUN_AS_ENV: &str = "RUN_AS";

fn ids(spec: &str) -> Result<(u32, u32), String> {
    let bad = || format!("{RUN_AS_ENV}={spec:?}: uid:gid expected");
    let (u, g) = spec.trim().split_once(':').ok_or_else(bad)?;
    Ok((
        u.trim().parse().map_err(|_| bad())?,
        g.trim().parse().map_err(|_| bad())?,
    ))
}

/// Gives `path` and what it holds to `uid:gid`, where the owner differs. Symbolic links
/// are not followed.
#[cfg(unix)]
fn give(path: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let m = std::fs::symlink_metadata(path)?;
    if m.uid() != uid || m.gid() != gid {
        std::os::unix::fs::lchown(path, Some(uid), Some(gid))?;
    }
    if m.is_dir() {
        for e in std::fs::read_dir(path)? {
            give(&e?.path(), uid, gid)?;
        }
    }
    Ok(())
}

/// When root and `RUN_AS` is set: gives `data` to that account, then runs as it.
#[cfg(unix)]
pub fn drop_root(data: &Path) -> Result<(), String> {
    let Ok(spec) = std::env::var(RUN_AS_ENV) else {
        return Ok(());
    };
    // SAFETY: geteuid has no argument and cannot fail.
    if spec.trim().is_empty() || unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    let (uid, gid) = ids(&spec)?;
    if data.exists() {
        give(data, uid, gid).map_err(|e| format!("{}: {e}", data.display()))?;
    }
    // SAFETY: plain system calls with numbers; setgroups gets an empty list. glibc applies
    // them to every thread of the process.
    let ok = unsafe {
        libc::setgroups(0, std::ptr::null()) == 0
            && libc::setgid(gid) == 0
            && libc::setuid(uid) == 0
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "{RUN_AS_ENV}={spec}: {}",
            std::io::Error::last_os_error()
        ))
    }
}

/// Not a Unix system: nothing to do.
#[cfg(not(unix))]
pub fn drop_root(_data: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_account_is_uid_and_gid() {
        assert_eq!(ids("1000:1000"), Ok((1000, 1000)));
        assert_eq!(ids(" 10001 : 10002 "), Ok((10001, 10002)));
        assert!(ids("1000").is_err());
        assert!(ids("a:b").is_err());
    }
}
