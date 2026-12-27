//! On-disk AEAD-encrypted session store.
//!
//! Per-user session data is serialized to JSON and encrypted with XChaCha20-Poly1305.
//! New v2 envelopes derive the key from the Proton login password using Argon2id and
//! store a random salt; legacy v1 random-key envelopes remain supported.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::proton::auth::Auth;

const NONCE_LEN: usize = 24;
const SALT_LEN: usize = 16;
const V2_PREFIX: &str = "v2:";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("config dir not found")]
    NoConfigDir,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid client password")]
    BadPassword,
    #[error("decryption error (wrong client password?)")]
    Decrypt,
    #[error("password key derivation failed")]
    Kdf,
    #[error("user not found: {0}")]
    NotFound(String),
}

/// Data persisted on disk, sufficient to reconstruct a Proton session for the bridge.
#[derive(Serialize, Deserialize)]
pub struct CachedSession {
    pub uid: String,
    pub access_token: String,
    pub refresh_token: String,
    pub password_mode: i32,
    pub login_password: String,
    pub mailbox_password: String,
    /// Raw `/keys/salts` response (used to unlock keys later).
    pub key_salts: serde_json::Value,
}

impl Drop for CachedSession {
    fn drop(&mut self) {
        self.uid.zeroize();
        self.access_token.zeroize();
        self.refresh_token.zeroize();
        self.login_password.zeroize();
        self.mailbox_password.zeroize();
    }
}

impl CachedSession {
    pub fn from_auth(auth: &Auth, login_password: String, mailbox_password: String) -> Self {
        CachedSession {
            uid: auth.uid.clone(),
            access_token: auth.access_token.clone(),
            refresh_token: auth.refresh_token.clone(),
            password_mode: auth.password_mode,
            login_password,
            mailbox_password,
            key_salts: serde_json::Value::Null,
        }
    }
}

fn store_path() -> Result<PathBuf, StoreError> {
    let dirs =
        directories::ProjectDirs::from("", "", "thunderbridge").ok_or(StoreError::NoConfigDir)?;
    let dir = dirs.config_dir().to_path_buf();
    fs::create_dir_all(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(dir.join("sessions.json"))
}

fn read_all() -> Result<HashMap<String, String>, StoreError> {
    let path = store_path()?;
    match fs::read_to_string(&path) {
        Ok(s) if !s.trim().is_empty() => Ok(serde_json::from_str(&s)?),
        Ok(_) => Ok(HashMap::new()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HashMap::new()),
        Err(e) => Err(e.into()),
    }
}

fn write_all(map: &HashMap<String, String>) -> Result<(), StoreError> {
    let path = store_path()?;
    let data = serde_json::to_string_pretty(map)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(data.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

/// Derive a session-encryption key from the Proton login password.
fn derive_key(password: &str, salt: &[u8; SALT_LEN]) -> Result<Zeroizing<[u8; 32]>, StoreError> {
    let params = Params::new(19 * 1024, 2, 1, Some(32)).map_err(|_| StoreError::Kdf)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|_| StoreError::Kdf)?;
    Ok(key)
}

/// Encrypt and persist a session as a v1 legacy or v2 password-derived envelope.
fn store_blob(
    username: &str,
    session: &CachedSession,
    key: &[u8; 32],
    salt: Option<&[u8; SALT_LEN]>,
) -> Result<(), StoreError> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce_bytes).map_err(|_| StoreError::Decrypt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| StoreError::BadPassword)?;
    let nonce = XNonce::try_from(&nonce_bytes[..]).map_err(|_| StoreError::Decrypt)?;
    let plaintext = Zeroizing::new(serde_json::to_vec(session)?);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext.as_slice())
        .map_err(|_| StoreError::Decrypt)?;
    let mut blob = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);
    let encoded = match salt {
        Some(salt) => format!("{V2_PREFIX}{}:{}", B64.encode(salt), B64.encode(&blob)),
        None => B64.encode(&blob),
    };
    let mut map = read_all()?;
    map.insert(username.to_string(), encoded);
    write_all(&map)
}

/// Decode both formats. Legacy v1 sessions retain their generated base64 key.
fn decode_envelope(
    value: &str,
    client_password: &str,
) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>, Option<[u8; SALT_LEN]>), StoreError> {
    if let Some(rest) = value.strip_prefix(V2_PREFIX) {
        let (salt_b64, blob_b64) = rest.split_once(':').ok_or(StoreError::Decrypt)?;
        let salt_vec = B64.decode(salt_b64).map_err(|_| StoreError::Decrypt)?;
        let salt: [u8; SALT_LEN] = salt_vec.try_into().map_err(|_| StoreError::Decrypt)?;
        let key = derive_key(client_password, &salt)?;
        let blob = B64.decode(blob_b64).map_err(|_| StoreError::Decrypt)?;
        return Ok((key, blob, Some(salt)));
    }
    let key_bytes = Zeroizing::new(
        B64.decode(client_password.trim())
            .map_err(|_| StoreError::BadPassword)?,
    );
    if key_bytes.len() != 32 {
        return Err(StoreError::BadPassword);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&key_bytes);
    let blob = B64.decode(value).map_err(|_| StoreError::Decrypt)?;
    Ok((key, blob, None))
}

/// New sessions are sealed with a key derived from the actual Proton login password.
pub fn encrypt_and_save_with_password(
    username: &str,
    session: &CachedSession,
    proton_password: &str,
) -> Result<(), StoreError> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|_| StoreError::Decrypt)?;
    let key = derive_key(proton_password, &salt)?;
    store_blob(username, session, &key, Some(&salt))
}

/// Legacy v1 writer retained solely to test backward compatibility.
#[cfg(test)]
fn encrypt_and_save_legacy(username: &str, session: &CachedSession) -> Result<String, StoreError> {
    let key = Zeroizing::new({
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).map_err(|_| StoreError::Decrypt)?;
        key
    });
    store_blob(username, session, &key, None)?;
    Ok(B64.encode(&*key))
}

/// Persist rotated tokens without changing the envelope format or password.
#[allow(dead_code)]
pub fn save_with_password(
    username: &str,
    session: &CachedSession,
    client_password: &str,
) -> Result<(), StoreError> {
    let map = read_all()?;
    let existing = map
        .get(username)
        .ok_or_else(|| StoreError::NotFound(username.to_string()))?;
    let (key, _, salt) = decode_envelope(existing, client_password)?;
    store_blob(username, session, &key, salt.as_ref())
}

/// Decrypt either a new Proton-password v2 session or a legacy v1 session.
#[allow(dead_code)]
pub fn load(username: &str, client_password: &str) -> Result<CachedSession, StoreError> {
    let map = read_all()?;
    let encoded = map
        .get(username)
        .ok_or_else(|| StoreError::NotFound(username.to_string()))?;
    let (key, blob, _) = decode_envelope(encoded, client_password)?;
    if blob.len() <= NONCE_LEN {
        return Err(StoreError::Decrypt);
    }
    let cipher = XChaCha20Poly1305::new_from_slice(&*key).map_err(|_| StoreError::BadPassword)?;
    let nonce = XNonce::try_from(&blob[..NONCE_LEN]).map_err(|_| StoreError::Decrypt)?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(&nonce, &blob[NONCE_LEN..])
            .map_err(|_| StoreError::Decrypt)?,
    );
    Ok(serde_json::from_slice(plaintext.as_slice())?)
}

pub fn list_usernames() -> Result<Vec<String>, StoreError> {
    Ok(read_all()?.into_keys().collect())
}

pub fn remove(username: &str) -> Result<bool, StoreError> {
    let mut map = read_all()?;
    let existed = map.remove(username).is_some();
    write_all(&map)?;
    Ok(existed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;
    use zeroize::Zeroizing;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct RestoreXdgConfig(Option<std::ffi::OsString>);

    impl Drop for RestoreXdgConfig {
        fn drop(&mut self) {
            // Tests run serially for this process; restore the caller's environment.
            unsafe {
                if let Some(value) = self.0.take() {
                    std::env::set_var("XDG_CONFIG_HOME", value);
                } else {
                    std::env::remove_var("XDG_CONFIG_HOME");
                }
            }
        }
    }

    #[test]
    fn session_store_encrypts_secrets_and_uses_private_file_modes() {
        let _guard = ENV_LOCK.lock().expect("lock XDG environment");
        let old_xdg = std::env::var_os("XDG_CONFIG_HOME");
        let _restore = RestoreXdgConfig(old_xdg);

        let root =
            std::env::temp_dir().join(format!("thunderbridge-store-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create temporary XDG config root");
        unsafe {
            std::env::set_var("XDG_CONFIG_HOME", &root);
        }

        let session = CachedSession {
            uid: "test-uid".to_string(),
            access_token: "access-secret-should-not-appear".to_string(),
            refresh_token: "refresh-secret-should-not-appear".to_string(),
            password_mode: 1,
            login_password: "login-secret-should-not-appear".to_string(),
            mailbox_password: "mailbox-secret-should-not-appear".to_string(),
            key_salts: serde_json::json!({"key": "salt"}),
        };
        let bridge_password = Zeroizing::new(
            encrypt_and_save_legacy("test-user", &session).expect("save legacy session"),
        );

        let config_dir = root.join("thunderbridge");
        let session_file = config_dir.join("sessions.json");
        let disk = fs::read_to_string(&session_file).expect("read encrypted session file");
        for secret in [
            "access-secret-should-not-appear",
            "refresh-secret-should-not-appear",
            "login-secret-should-not-appear",
            "mailbox-secret-should-not-appear",
        ] {
            assert!(
                !disk.contains(secret),
                "plaintext secret leaked to disk: {secret}"
            );
        }

        assert_eq!(
            fs::metadata(&config_dir)
                .expect("config directory metadata")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&session_file)
                .expect("session file metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let loaded = load("test-user", bridge_password.as_str()).expect("decrypt session");
        assert_eq!(loaded.uid, "test-uid");
        assert_eq!(loaded.login_password, "login-secret-should-not-appear");
        assert_eq!(loaded.mailbox_password, "mailbox-secret-should-not-appear");
        assert!(load("test-user", "incorrect-bridge-password").is_err());

        drop(loaded);
        let proton_password = "synthetic-proton-password";
        encrypt_and_save_with_password("v2-user", &session, proton_password)
            .expect("save v2 session");
        let v2_disk = fs::read_to_string(&session_file).expect("read v2 session file");
        assert!(v2_disk.contains("v2:"));
        assert!(!v2_disk.contains(proton_password));
        let mut v2_loaded = load("v2-user", proton_password).expect("load with Proton password");
        assert_eq!(v2_loaded.uid, "test-uid");
        assert!(load("v2-user", "incorrect-proton-password").is_err());
        v2_loaded.refresh_token = "rotated-refresh-token".into();
        save_with_password("v2-user", &v2_loaded, proton_password).expect("persist rotated token");
        let rotated = load("v2-user", proton_password).expect("load after token rotation");
        assert_eq!(rotated.refresh_token, "rotated-refresh-token");
        assert!(load("v2-user", "wrong-password").is_err());
        drop(rotated);
        drop(v2_loaded);
        drop(session);
        drop(bridge_password);
        fs::remove_dir_all(&root).expect("remove temporary session store");
    }
}