//! Where `kytheos login` keeps its sign in.
//!
//! One JSON blob per console (so a local console and app.kytheos.com never mix): the refresh
//! token, the current access token and when it expires, and the organisation it belongs to.
//!
//! - First choice: the OS keychain through the `keyring` crate (macOS Keychain, Windows
//!   Credential Manager, the Secret Service on Linux). Service `kytheos-cli`, account = the
//!   console URL.
//! - When no keychain answers (a headless Linux box, a container, another OS): a file,
//!   `credentials.json` in the user config folder, created with mode 0600 inside a 0700 folder,
//!   with a warning.
//!
//! `KYTHEOS_CREDENTIAL_STORE=file` forces the file and `KYTHEOS_CREDENTIAL_STORE=keychain`
//! forces the keychain (no fallback). `KYTHEOS_CONFIG_DIR` moves the config folder.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

const FILE_NAME: &str = "credentials.json";
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
const SERVICE: &str = "kytheos-cli";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Organisation {
    pub id: String,
    pub name: String,
}

/// A stored sign in. Never printed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credentials {
    pub console_url: String,
    pub refresh_token: String,
    #[serde(default)]
    pub access_token: Option<String>,
    /// Unix seconds.
    #[serde(default)]
    pub access_expires_at: Option<u64>,
    #[serde(default)]
    pub organisation: Option<Organisation>,
    #[serde(default)]
    pub plan: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Where {
    Keychain,
    File,
}

impl Where {
    pub fn describe(self) -> String {
        match self {
            Where::Keychain => "the system keychain".to_string(),
            Where::File => format!("{}", file_path().display()),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Auto,
    FileOnly,
    KeychainOnly,
}

fn mode() -> Result<Mode, String> {
    match std::env::var("KYTHEOS_CREDENTIAL_STORE").as_deref() {
        Err(_) | Ok("") | Ok("auto") => Ok(Mode::Auto),
        Ok("file") => Ok(Mode::FileOnly),
        Ok("keychain") => Ok(Mode::KeychainOnly),
        Ok(other) => Err(format!(
            "KYTHEOS_CREDENTIAL_STORE is {other}; use keychain, file or auto."
        )),
    }
}

/// The user config folder for kytheos.
pub fn config_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("KYTHEOS_CONFIG_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(d);
    }
    let home = || std::env::var_os("HOME").map(PathBuf::from);
    let base = if cfg!(target_os = "windows") {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        home().map(|h| h.join("Library").join("Application Support"))
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .filter(|d| !d.is_empty())
            .map(PathBuf::from)
            .or_else(|| home().map(|h| h.join(".config")))
    };
    base.unwrap_or_else(|| PathBuf::from(".")).join("kytheos")
}

pub fn file_path() -> PathBuf {
    config_dir().join(FILE_NAME)
}

/* ───────────── File store ───────────── */

#[derive(Default, Serialize, Deserialize)]
struct FileStore {
    version: u32,
    logins: BTreeMap<String, Credentials>,
}

fn read_file() -> Result<FileStore, String> {
    match std::fs::read_to_string(file_path()) {
        Ok(text) => serde_json::from_str(&text)
            .map_err(|_| format!("{} is not readable JSON.", file_path().display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(FileStore::default()),
        Err(e) => Err(format!("Could not read {}: {e}", file_path().display())),
    }
}

fn create_dir_private(dir: &std::path::Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)
}

/// Write the whole file through a fresh 0600 temporary file and a rename, so the secret is never
/// readable by others, not even for a moment, and a crash never leaves half a file.
fn write_file(store: &FileStore) -> Result<(), String> {
    let path = file_path();
    let dir = config_dir();
    if store.logins.is_empty() {
        return match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("Could not remove {}: {e}", path.display())),
        };
    }
    create_dir_private(&dir).map_err(|e| format!("Could not create {}: {e}", dir.display()))?;
    let tmp = dir.join(format!(".{FILE_NAME}.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let text = serde_json::to_string_pretty(store).map_err(|e| e.to_string())?;
    let written = opts.open(&tmp).and_then(|mut f| {
        f.write_all(text.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()
    });
    if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, &path)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("Could not write {}: {e}", path.display()));
    }
    Ok(())
}

fn file_load(console: &str) -> Result<Option<Credentials>, String> {
    Ok(read_file()?.logins.get(console).cloned())
}

fn file_save(c: &Credentials) -> Result<(), String> {
    let mut store = read_file().unwrap_or_default();
    store.version = 1;
    store.logins.insert(c.console_url.clone(), c.clone());
    write_file(&store)
}

fn file_delete(console: &str) -> Result<bool, String> {
    let mut store = read_file()?;
    let had = store.logins.remove(console).is_some();
    if had {
        write_file(&store)?;
    }
    Ok(had)
}

/* ───────────── Keychain ───────────── */

/// What the keychain said. `Unavailable` means there is no keychain to talk to here.
enum Kc<T> {
    Ok(T),
    Missing,
    Unavailable(String),
}

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
mod keychain {
    use super::{Kc, SERVICE};
    use std::time::Duration;

    /// The keychain may wait for the person (a macOS access prompt) or, on Linux, for D-Bus. Run
    /// each call on its own thread so it never blocks our async runtime, and give up after a
    /// minute rather than hang.
    fn on_thread<T: Send + 'static>(f: impl FnOnce() -> Kc<T> + Send + 'static) -> Kc<T> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(Duration::from_secs(60))
            .unwrap_or_else(|_| Kc::Unavailable("the keychain did not answer".to_string()))
    }

    fn classify<T>(e: keyring::Error) -> Kc<T> {
        match e {
            keyring::Error::NoEntry => Kc::Missing,
            other => Kc::Unavailable(other.to_string()),
        }
    }

    pub(super) fn get(account: String) -> Kc<String> {
        on_thread(move || match keyring::Entry::new(SERVICE, &account) {
            Ok(e) => match e.get_password() {
                Ok(p) => Kc::Ok(p),
                Err(err) => classify(err),
            },
            Err(err) => classify(err),
        })
    }

    pub(super) fn set(account: String, secret: String) -> Kc<()> {
        on_thread(move || match keyring::Entry::new(SERVICE, &account) {
            Ok(e) => match e.set_password(&secret) {
                Ok(()) => Kc::Ok(()),
                Err(err) => classify(err),
            },
            Err(err) => classify(err),
        })
    }

    pub(super) fn delete(account: String) -> Kc<()> {
        on_thread(move || match keyring::Entry::new(SERVICE, &account) {
            Ok(e) => match e.delete_credential() {
                Ok(()) => Kc::Ok(()),
                Err(err) => classify(err),
            },
            Err(err) => classify(err),
        })
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
mod keychain {
    use super::Kc;
    const NONE: &str = "no keychain support on this system";
    pub(super) fn get(_: String) -> Kc<String> {
        Kc::Unavailable(NONE.to_string())
    }
    pub(super) fn set(_: String, _: String) -> Kc<()> {
        Kc::Unavailable(NONE.to_string())
    }
    pub(super) fn delete(_: String) -> Kc<()> {
        Kc::Unavailable(NONE.to_string())
    }
}

/* ───────────── Public API ───────────── */

/// The stored sign in for this console, and where it was found.
pub fn load(console: &str) -> Result<Option<(Credentials, Where)>, String> {
    let m = mode()?;
    if m != Mode::FileOnly {
        match keychain::get(console.to_string()) {
            Kc::Ok(text) => {
                return serde_json::from_str(&text)
                    .map(|c| Some((c, Where::Keychain)))
                    .map_err(|_| "The sign in in the keychain is not readable. Run kytheos logout, then kytheos login.".to_string());
            }
            Kc::Missing => {}
            Kc::Unavailable(e) if m == Mode::KeychainOnly => {
                return Err(format!("The keychain is not available: {e}"))
            }
            Kc::Unavailable(_) => {}
        }
    }
    if m == Mode::KeychainOnly {
        return Ok(None);
    }
    Ok(file_load(console)?.map(|c| (c, Where::File)))
}

/// Save a sign in. Tries the keychain first unless the file is forced; falls back to the file
/// with a warning on standard error.
pub fn save(c: &Credentials, prefer: Option<Where>) -> Result<Where, String> {
    let m = mode()?;
    let text = serde_json::to_string(c).map_err(|e| e.to_string())?;
    let try_keychain = m != Mode::FileOnly && prefer != Some(Where::File);
    if try_keychain {
        match keychain::set(c.console_url.clone(), text) {
            Kc::Ok(()) => {
                // A login that moved into the keychain leaves no copy in the file.
                let _ = file_delete(&c.console_url);
                return Ok(Where::Keychain);
            }
            Kc::Unavailable(e) if m == Mode::KeychainOnly => {
                return Err(format!("The keychain is not available: {e}"));
            }
            Kc::Unavailable(e) => {
                eprintln!(
                    "No system keychain is available ({e}), so the sign in is kept in {} (readable only by you).",
                    file_path().display()
                );
            }
            Kc::Missing => {}
        }
    }
    file_save(c)?;
    Ok(Where::File)
}

/// Remove the sign in from the keychain and the file. True when something was removed.
pub fn delete(console: &str) -> Result<bool, String> {
    let m = mode()?;
    let mut removed = false;
    if m != Mode::FileOnly {
        if let Kc::Ok(()) = keychain::delete(console.to_string()) {
            removed = true;
        }
    }
    if m != Mode::KeychainOnly {
        removed |= file_delete(console)?;
    }
    Ok(removed)
}
