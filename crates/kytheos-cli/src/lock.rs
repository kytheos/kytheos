//! A lock file that serialises refresh token use between kytheos processes on one computer.
//!
//! Refresh tokens rotate on every use and the console treats a reused one as stolen: it ends the
//! whole sign in (reuse detection). Two kytheos commands started together (a CI matrix, a
//! script that runs checks in parallel) would both send the same refresh token. So the refresh
//! runs under `refresh-<console>.lock` in the config folder, created with `create_new` (atomic on
//! every platform), and the second process reloads the stored sign in after it gets the lock
//! and uses the tokens the first one already received.
//!
//! A lock older than [`STALE_AFTER`] (a process that was killed mid refresh) is taken over.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// A lock older than this is left over from a process that stopped; it is taken over.
pub const STALE_AFTER: Duration = Duration::from_secs(60);
/// How long a process waits for the lock before giving up.
pub const WAIT_FOR: Duration = Duration::from_secs(45);
const POLL: Duration = Duration::from_millis(100);

/// Held while it lives; dropping it removes the lock file.
#[derive(Debug)]
pub struct LockFile {
    path: PathBuf,
}

impl Drop for LockFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The lock file for one console URL, inside `dir`.
pub fn path_for(dir: &Path, console: &str) -> PathBuf {
    let name: String = console
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .take(100)
        .collect();
    dir.join(format!("refresh-{name}.lock"))
}

fn try_create(path: &Path) -> std::io::Result<LockFile> {
    let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
    let _ = writeln!(f, "{}", std::process::id());
    Ok(LockFile {
        path: path.to_path_buf(),
    })
}

fn is_stale(path: &Path, stale_after: Duration) -> bool {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_some_and(|age| age > stale_after)
}

/// Take the lock at `path`, waiting up to `wait` while another process holds it.
pub async fn acquire(
    path: &Path,
    wait: Duration,
    stale_after: Duration,
) -> Result<LockFile, String> {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let started = std::time::Instant::now();
    loop {
        match try_create(path) {
            Ok(lock) => return Ok(lock),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if is_stale(path, stale_after) {
                    let _ = std::fs::remove_file(path);
                    continue;
                }
                if started.elapsed() >= wait {
                    return Err(format!(
                        "Another kytheos command is renewing the sign in. Try again in a moment, or remove {} if no kytheos command is running.",
                        path.display()
                    ));
                }
                tokio::time::sleep(POLL).await;
            }
            Err(e) => return Err(format!("Could not create {}: {e}", path.display())),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "kytheos-lock-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[tokio::test]
    async fn one_holder_at_a_time_and_released_on_drop() {
        let p = path_for(&dir(), "https://app.kytheos.com");
        assert!(p
            .to_string_lossy()
            .ends_with("refresh-https___app_kytheos_com.lock"));
        let first = acquire(&p, WAIT_FOR, STALE_AFTER).await.unwrap();
        let second = acquire(&p, Duration::from_millis(250), STALE_AFTER).await;
        assert!(second.unwrap_err().contains("Another kytheos command"));
        drop(first);
        assert!(!p.exists());
        let again = acquire(&p, Duration::from_millis(250), STALE_AFTER).await;
        assert!(again.is_ok());
    }

    #[tokio::test]
    async fn waits_for_the_holder_then_takes_it() {
        let p = path_for(&dir(), "http://localhost:3370");
        let first = acquire(&p, WAIT_FOR, STALE_AFTER).await.unwrap();
        let waiter = tokio::spawn({
            let p = p.clone();
            async move { acquire(&p, Duration::from_secs(5), STALE_AFTER).await }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(first);
        assert!(waiter.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn takes_over_a_stale_lock() {
        let p = path_for(&dir(), "https://app.kytheos.com");
        std::fs::write(&p, "12345\n").unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let lock = acquire(&p, Duration::from_millis(200), Duration::from_millis(10)).await;
        assert!(lock.is_ok());
    }
}
