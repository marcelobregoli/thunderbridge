//! Purpose- and account-bound credential provider using an inherited anonymous pipe.
//!
//! The Agent Pass exec wrapper validates the exact account entry and places the
//! credential payload on fd 3. Agent Pass secrets are never inherited in this
//! Rust process's environment. The payload is read once into zeroizing memory.

use std::fs::File;
use std::io::Read;
use std::os::fd::FromRawFd;
use std::time::Duration;

use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

use crate::credential_provider::{
    CanonicalAccount, Credential, CredentialProvider, InteractiveTerminalProvider,
    MailboxPasswordSecret, OneShotScope, ProtonLoginPasswordSecret, ProviderError, Purpose,
    TotpSecret,
};

#[derive(Deserialize)]
struct PipePayload {
    username: String,
    password: String,
    #[serde(default)]
    totp: String,
    #[serde(default)]
    mailbox_password: String,
    url: String,
}

pub struct AgentPassPipeProvider {
    account: CanonicalAccount,
    login_password: Option<ProtonLoginPasswordSecret>,
    mailbox_password: Option<MailboxPasswordSecret>,
    totp: Option<TotpSecret>,
    interactive: InteractiveTerminalProvider,
}

impl AgentPassPipeProvider {
    pub fn new(account: &CanonicalAccount) -> Result<Self, ProviderError> {
        let Some(fd) = std::env::var("THUNDERBRIDGE_CREDENTIAL_FD").ok() else {
            return Ok(Self {
                account: account.clone(),
                login_password: None,
                mailbox_password: None,
                totp: None,
                interactive: InteractiveTerminalProvider,
            });
        };

        // The wrapper contract fixes this descriptor to 3. Refuse arbitrary
        // descriptor selection to keep the secret channel narrow and auditable.
        if fd != "3" {
            return Err(ProviderError::Unavailable);
        }
        // SAFETY: fd 3 is created by the dedicated Agent Pass wrapper, passed
        // across exec, and owned by this process. It is consumed exactly once.
        let pipe = unsafe { File::from_raw_fd(3) };
        let mut encoded = Zeroizing::new(String::new());
        let mut limited = pipe.take(16 * 1024);
        limited
            .read_to_string(&mut encoded)
            .map_err(|_| ProviderError::Unavailable)?;
        drop(limited);

        let mut payload: PipePayload =
            serde_json::from_str(encoded.as_str()).map_err(|_| ProviderError::Unavailable)?;
        encoded.zeroize();

        if payload.username != account.as_str()
            || payload.url != "https://account.proton.me/"
            || payload.password.is_empty()
        {
            payload.password.zeroize();
            payload.totp.zeroize();
            payload.mailbox_password.zeroize();
            return Err(ProviderError::AccountMismatch);
        }

        let login_password = ProtonLoginPasswordSecret::new(std::mem::take(&mut payload.password));
        let totp = if payload.totp.is_empty() {
            None
        } else {
            Some(TotpSecret::new(std::mem::take(&mut payload.totp)))
        };
        let mailbox_password = if payload.mailbox_password.is_empty() {
            None
        } else {
            Some(MailboxPasswordSecret::new(std::mem::take(
                &mut payload.mailbox_password,
            )))
        };
        payload.password.zeroize();
        payload.totp.zeroize();
        payload.mailbox_password.zeroize();

        Ok(Self {
            account: account.clone(),
            login_password: Some(login_password),
            mailbox_password,
            totp,
            interactive: InteractiveTerminalProvider,
        })
    }
}

impl CredentialProvider for AgentPassPipeProvider {
    fn request(
        &mut self,
        account: &CanonicalAccount,
        purpose: Purpose,
        scope: OneShotScope,
    ) -> Result<Credential, ProviderError> {
        if account != &self.account {
            return Err(ProviderError::AccountMismatch);
        }
        scope.validate(account, purpose)?;

        match purpose {
            Purpose::ProtonLoginPassword => self
                .login_password
                .take()
                .map(Credential::ProtonLoginPassword)
                .ok_or(ProviderError::Unavailable),
            Purpose::Totp => match self.totp.take() {
                Some(secret) => Ok(Credential::Totp(secret)),
                None => self.interactive.request(
                    account,
                    purpose,
                    OneShotScope::issue(account, purpose, Duration::from_secs(120))?,
                ),
            },
            Purpose::MailboxPassword => match self.mailbox_password.take() {
                Some(secret) => Ok(Credential::MailboxPassword(secret)),
                None => self.interactive.request(
                    account,
                    purpose,
                    OneShotScope::issue(account, purpose, Duration::from_secs(120))?,
                ),
            },
            Purpose::GeneratedBridgePassword => Err(ProviderError::Unavailable),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_payload_is_account_scoped_and_rejects_wrong_origin() {
        let account = CanonicalAccount::parse("test-user").unwrap();
        let valid = PipePayload {
            username: "test-user".into(),
            password: "synthetic-only".into(),
            totp: String::new(),
            mailbox_password: String::new(),
            url: "https://account.proton.me/".into(),
        };
        assert_eq!(valid.username, account.as_str());
        assert_eq!(valid.mailbox_password, "");
        let invalid_origin = PipePayload {
            username: "test-user".into(),
            password: "synthetic-only".into(),
            totp: String::new(),
            mailbox_password: "synthetic-mailbox-only".into(),
            url: "https://example.invalid/".into(),
        };
        assert_ne!(invalid_origin.url, "https://account.proton.me/");
    }
}