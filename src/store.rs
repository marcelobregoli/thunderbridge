//! On-disk AEAD-encrypted session store.
//!
//! Per-user session data (UID, tokens, passwords, key salts) is serialized to JSON and
//! encrypted with a random 32-byte key using XChaCha20-Poly1305. The independent bridge
//! password is used only to authenticate local IMAP/SMTP clients; the session encryption
//! key is stored in the operating system's native credential store.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::proton::auth::Auth;

const NONCE_LEN: usize = 24;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("config dir not found")]
    NoConfigDir,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid bridge password")]
    BadPassword,
    #[error("decryption error (wrong bridge password?)")]
    Decrypt,
    #[error("user not found: {0}")]
    NotFound(String),
    #[error("secure credential store: {0}")]
    Keyring(String),
    #[error("unsupported session-store version: {0}")]
    InvalidVersion(u8),
}

/// A versioned encrypted session record. The bridge password is stored only as a
/// SHA-256 hash; the independent encryption key lives in the OS credential store.
#[derive(Serialize, Deserialize)]
struct StoredSessionRecord {
    version: u8,
    bridge_password_hash: String,
    blob: String,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum StoredRecord {
    Current(StoredSessionRecord),
    Legacy(String),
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
    #[cfg(test)]
    if let Some(test_dir) = std::env::var_os("THUNDERBRIDGE_TEST_CONFIG_DIR") {
        let dir = PathBuf::from(test_dir);
        crate::platform_fs::ensure_private_dir(&dir)?;
        return Ok(dir.join("sessions.json"));
    }

    let dirs =
        directories::ProjectDirs::from("", "", "thunderbridge").ok_or(StoreError::NoConfigDir)?;
    let dir = dirs.config_dir().to_path_buf();
    crate::platform_fs::ensure_private_dir(&dir)?;
    Ok(dir.join("sessions.json"))
}

fn read_all() -> Result<HashMap<String, StoredRecord>, StoreError> {
    let path = store_path()?;
    match fs::read_to_string(&path) {
        Ok(s) if !s.trim().is_empty() => Ok(serde_json::from_str(&s)?),
        Ok(_) => Ok(HashMap::new()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HashMap::new()),
        Err(e) => Err(e.into()),
    }
}

fn write_all(map: &HashMap<String, StoredRecord>) -> Result<(), StoreError> {
    let path = store_path()?;
    let data = serde_json::to_string_pretty(map)?;
    let mut file = crate::platform_fs::open_private_file(&path)?;
    file.write_all(data.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn random_key() -> Result<Zeroizing<[u8; 32]>, StoreError> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|_| StoreError::Decrypt)?;
    Ok(Zeroizing::new(key))
}

fn random_bridge_password() -> Result<Zeroizing<String>, StoreError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| StoreError::Decrypt)?;
    let encoded = Zeroizing::new(B64.encode(bytes));
    bytes.zeroize();
    Ok(encoded)
}

fn bridge_password_hash(bridge_password: &str) -> String {
    hex::encode(Sha256::digest(bridge_password.trim().as_bytes()))
}

fn verify_bridge_password(
    record: &StoredSessionRecord,
    bridge_password: &str,
) -> Result<(), StoreError> {
    let expected =
        hex::decode(&record.bridge_password_hash).map_err(|_| StoreError::BadPassword)?;
    let actual = Sha256::digest(bridge_password.trim().as_bytes());
    if expected.len() != actual.len()
        || expected.as_slice().ct_eq(actual.as_slice()).unwrap_u8() != 1
    {
        return Err(StoreError::BadPassword);
    }
    Ok(())
}

fn legacy_key(bridge_password: &str) -> Result<Zeroizing<[u8; 32]>, StoreError> {
    let bytes = Zeroizing::new(
        B64.decode(bridge_password.trim())
            .map_err(|_| StoreError::BadPassword)?,
    );
    if bytes.len() != 32 {
        return Err(StoreError::BadPassword);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// Encrypts a session with an independent 32-byte key and returns its encoded blob.
fn encrypt_blob(session: &CachedSession, key: &[u8; 32]) -> Result<String, StoreError> {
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
    Ok(B64.encode(&blob))
}

fn decrypt_blob(blob_b64: &str, key: &[u8; 32]) -> Result<CachedSession, StoreError> {
    let blob = B64.decode(blob_b64).map_err(|_| StoreError::Decrypt)?;
    if blob.len() <= NONCE_LEN {
        return Err(StoreError::Decrypt);
    }

    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| StoreError::Decrypt)?;
    let nonce = XNonce::try_from(&blob[..NONCE_LEN]).map_err(|_| StoreError::Decrypt)?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(&nonce, &blob[NONCE_LEN..])
            .map_err(|_| StoreError::Decrypt)?,
    );
    Ok(serde_json::from_slice(plaintext.as_slice())?)
}

/// Creates a new session with a separate client password and OS-stored encryption key.
pub fn encrypt_and_save(username: &str, session: &CachedSession) -> Result<String, StoreError> {
    let key = random_key()?;
    let bridge_password = random_bridge_password()?;
    let blob = encrypt_blob(session, &key)?;
    let record = StoredSessionRecord {
        version: 2,
        bridge_password_hash: bridge_password_hash(&bridge_password),
        blob,
    };

    let mut map = read_all()?;
    map.insert(username.to_string(), StoredRecord::Current(record));

    let previous_key = crate::platform_secrets::get_session_key(username).ok();
    crate::platform_secrets::set_session_key(username, &key).map_err(StoreError::Keyring)?;
    if let Err(error) = write_all(&map) {
        if let Some(previous_key) = previous_key {
            let _ = crate::platform_secrets::set_session_key(username, &previous_key);
        } else {
            let _ = crate::platform_secrets::delete_session_key(username);
        }
        return Err(error);
    }

    Ok(bridge_password.to_string())
}

/// Re-saves with the existing bridge password (for refresh-token rotation).
/// Legacy records are migrated to an independent OS-stored encryption key on first save.
#[allow(dead_code)] // used by serve
pub fn save_with_password(
    username: &str,
    session: &CachedSession,
    bridge_password: &str,
) -> Result<(), StoreError> {
    let mut map = read_all()?;
    let record = map
        .get(username)
        .ok_or_else(|| StoreError::NotFound(username.to_string()))?;

    match record {
        StoredRecord::Current(record) => {
            if record.version != 2 {
                return Err(StoreError::InvalidVersion(record.version));
            }
            verify_bridge_password(record, bridge_password)?;
            let key =
                crate::platform_secrets::get_session_key(username).map_err(StoreError::Keyring)?;
            let blob = encrypt_blob(session, &key)?;
            map.insert(
                username.to_string(),
                StoredRecord::Current(StoredSessionRecord {
                    version: 2,
                    bridge_password_hash: record.bridge_password_hash.clone(),
                    blob,
                }),
            );
            write_all(&map)
        }
        StoredRecord::Legacy(old_blob) => {
            let old_key = legacy_key(bridge_password)?;
            // Decrypt first to validate the legacy password before migrating the record.
            let _legacy_session = decrypt_blob(old_blob, &old_key)?;
            let key = random_key()?;
            let blob = encrypt_blob(session, &key)?;
            let record = StoredSessionRecord {
                version: 2,
                bridge_password_hash: bridge_password_hash(bridge_password),
                blob,
            };
            crate::platform_secrets::set_session_key(username, &key)
                .map_err(StoreError::Keyring)?;
            map.insert(username.to_string(), StoredRecord::Current(record));
            if let Err(error) = write_all(&map) {
                let _ = crate::platform_secrets::delete_session_key(username);
                return Err(error);
            }
            Ok(())
        }
    }
}

/// Decrypts a user's session after validating the local bridge password.
#[allow(dead_code)] // used by serve
pub fn load(username: &str, bridge_password: &str) -> Result<CachedSession, StoreError> {
    let map = read_all()?;
    let record = map
        .get(username)
        .ok_or_else(|| StoreError::NotFound(username.to_string()))?;

    match record {
        StoredRecord::Current(record) => {
            if record.version != 2 {
                return Err(StoreError::InvalidVersion(record.version));
            }
            verify_bridge_password(record, bridge_password)?;
            let key =
                crate::platform_secrets::get_session_key(username).map_err(StoreError::Keyring)?;
            decrypt_blob(&record.blob, &key)
        }
        StoredRecord::Legacy(blob) => {
            let key = legacy_key(bridge_password)?;
            decrypt_blob(blob, &key)
        }
    }
}

pub fn list_usernames() -> Result<Vec<String>, StoreError> {
    Ok(read_all()?.into_keys().collect())
}

pub fn remove(username: &str) -> Result<bool, StoreError> {
    let mut map = read_all()?;
    let existed = map.remove(username).is_some();
    write_all(&map)?;
    crate::platform_secrets::delete_session_key(username).map_err(StoreError::Keyring)?;
    Ok(existed)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;
    use zeroize::Zeroizing;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct RestoreTestConfig(Option<std::ffi::OsString>);

    impl Drop for RestoreTestConfig {
        fn drop(&mut self) {
            // Tests run serially for this process; restore the caller's environment.
            unsafe {
                if let Some(value) = self.0.take() {
                    std::env::set_var("THUNDERBRIDGE_TEST_CONFIG_DIR", value);
                } else {
                    std::env::remove_var("THUNDERBRIDGE_TEST_CONFIG_DIR");
                }
            }
        }
    }

    #[test]
    fn session_store_encrypts_secrets_and_uses_private_file_modes() {
        let _guard = ENV_LOCK.lock().expect("lock test config environment");
        let old_config = std::env::var_os("THUNDERBRIDGE_TEST_CONFIG_DIR");
        let _restore = RestoreTestConfig(old_config);

        let root =
            std::env::temp_dir().join(format!("thunderbridge-store-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create temporary test config root");
        unsafe {
            std::env::set_var("THUNDERBRIDGE_TEST_CONFIG_DIR", &root);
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
        let bridge_password =
            Zeroizing::new(encrypt_and_save("test-user", &session).expect("save session"));

        let config_dir = root.clone();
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
        let records: HashMap<String, StoredRecord> =
            serde_json::from_str(&disk).expect("parse stored records");
        let StoredRecord::Current(record) = records.get("test-user").expect("stored user") else {
            panic!("new session must use the current record format");
        };
        assert_eq!(record.version, 2);
        assert_ne!(record.bridge_password_hash, bridge_password.as_str());
        let session_key =
            crate::platform_secrets::get_session_key("test-user").expect("session key");
        assert_ne!(B64.encode(&*session_key), bridge_password.as_str());

        #[cfg(unix)]
        {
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
        }

        let loaded = load("test-user", bridge_password.as_str()).expect("decrypt session");
        assert_eq!(loaded.uid, "test-uid");
        assert_eq!(loaded.login_password, "login-secret-should-not-appear");
        assert_eq!(loaded.mailbox_password, "mailbox-secret-should-not-appear");
        assert!(load("test-user", "incorrect-bridge-password").is_err());

        drop(loaded);
        assert!(remove("test-user").expect("remove session"));
        assert!(crate::platform_secrets::get_session_key("test-user").is_err());
        drop(session);
        drop(bridge_password);
        fs::remove_dir_all(&root).expect("remove temporary session store");
    }

    #[test]
    fn legacy_session_migrates_to_os_key_store_on_save() {
        let _guard = ENV_LOCK.lock().expect("lock test config environment");
        let old_config = std::env::var_os("THUNDERBRIDGE_TEST_CONFIG_DIR");
        let _restore = RestoreTestConfig(old_config);

        let root = std::env::temp_dir().join(format!(
            "thunderbridge-legacy-store-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create temporary test config root");
        unsafe {
            std::env::set_var("THUNDERBRIDGE_TEST_CONFIG_DIR", &root);
        }

        let legacy_session = CachedSession {
            uid: "legacy-uid".to_string(),
            access_token: "legacy-access".to_string(),
            refresh_token: "legacy-refresh".to_string(),
            password_mode: 1,
            login_password: "legacy-login".to_string(),
            mailbox_password: "legacy-mailbox".to_string(),
            key_salts: serde_json::json!({"legacy": "salt"}),
        };
        let legacy_key = random_key().expect("legacy key");
        let legacy_password = Zeroizing::new(B64.encode(&*legacy_key));
        let legacy_blob = encrypt_blob(&legacy_session, &legacy_key).expect("legacy blob");
        let mut records = HashMap::new();
        records.insert("legacy-user".to_string(), StoredRecord::Legacy(legacy_blob));
        write_all(&records).expect("write legacy record");

        let loaded = load("legacy-user", &legacy_password).expect("load legacy record");
        assert_eq!(loaded.uid, "legacy-uid");
        drop(loaded);

        let refreshed_session = CachedSession {
            uid: "legacy-uid".to_string(),
            access_token: "rotated-access".to_string(),
            refresh_token: "rotated-refresh".to_string(),
            password_mode: 1,
            login_password: "legacy-login".to_string(),
            mailbox_password: "legacy-mailbox".to_string(),
            key_salts: serde_json::json!({"legacy": "salt"}),
        };
        save_with_password("legacy-user", &refreshed_session, &legacy_password)
            .expect("migrate legacy session");

        let migrated = read_all().expect("read migrated store");
        let Some(StoredRecord::Current(record)) = migrated.get("legacy-user") else {
            panic!("legacy session was not migrated");
        };
        assert_eq!(record.version, 2);
        let reloaded = load("legacy-user", &legacy_password).expect("load migrated session");
        assert_eq!(reloaded.access_token, "rotated-access");
        assert!(remove("legacy-user").expect("remove migrated session"));
        assert!(crate::platform_secrets::get_session_key("legacy-user").is_err());

        drop(reloaded);
        drop(refreshed_session);
        drop(legacy_session);
        drop(legacy_password);
        fs::remove_dir_all(&root).expect("remove temporary legacy session store");
    }
}
