//! Native credential-store adapter.
//!
//! Production builds use the OS credential store: Windows Credential Manager,
//! macOS Keychain, and Linux Secret Service. Tests use an in-memory backend so
//! they never depend on or write to the developer's desktop keychain.

use zeroize::Zeroizing;

#[cfg(not(test))]
const SERVICE: &str = "org.thunderbridge.local-bridge";

#[cfg(test)]
use keyring as _;

#[cfg(test)]
mod backend {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    static KEYS: OnceLock<Mutex<HashMap<String, Vec<u8>>>> = OnceLock::new();

    fn keys() -> &'static Mutex<HashMap<String, Vec<u8>>> {
        KEYS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub fn set(username: &str, secret: &[u8]) -> Result<(), String> {
        keys()
            .lock()
            .map_err(|e| e.to_string())?
            .insert(username.to_string(), secret.to_vec());
        Ok(())
    }

    pub fn get(username: &str) -> Result<Vec<u8>, String> {
        keys()
            .lock()
            .map_err(|e| e.to_string())?
            .get(username)
            .cloned()
            .ok_or_else(|| "session key not found in test credential store".to_string())
    }

    pub fn delete(username: &str) -> Result<(), String> {
        keys().lock().map_err(|e| e.to_string())?.remove(username);
        Ok(())
    }
}

#[cfg(not(test))]
mod backend {
    use super::SERVICE;
    use keyring::Entry;

    pub fn set(username: &str, secret: &[u8]) -> Result<(), String> {
        let entry = Entry::new(SERVICE, username).map_err(|e| e.to_string())?;
        entry.set_secret(secret).map_err(|e| e.to_string())
    }

    pub fn get(username: &str) -> Result<Vec<u8>, String> {
        let entry = Entry::new(SERVICE, username).map_err(|e| e.to_string())?;
        entry.get_secret().map_err(|e| e.to_string())
    }

    pub fn delete(username: &str) -> Result<(), String> {
        let entry = Entry::new(SERVICE, username).map_err(|e| e.to_string())?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

pub fn set_session_key(username: &str, key: &[u8; 32]) -> Result<(), String> {
    backend::set(username, key)
}

pub fn get_session_key(username: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let secret = Zeroizing::new(backend::get(username)?);
    if secret.len() != 32 {
        return Err("stored session key has an invalid length".to_string());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(secret.as_slice());
    Ok(Zeroizing::new(key))
}

pub fn delete_session_key(username: &str) -> Result<(), String> {
    backend::delete(username)
}
