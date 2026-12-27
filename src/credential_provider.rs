//! Interactive terminal credential prompts for the Proton login flow.

use std::fmt;
use std::marker::PhantomData;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

/// Exact Proton username supplied to the CLI. It need not contain a domain.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CanonicalAccount(String);

impl CanonicalAccount {
    pub fn parse(value: &str) -> Result<Self, ProviderError> {
        if value.is_empty() || value.trim() != value || value.chars().any(char::is_whitespace) {
            return Err(ProviderError::InvalidAccount);
        }
        Ok(Self(value.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for CanonicalAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CanonicalAccount").field(&self.0).finish()
    }
}

pub trait SecretPurpose: 'static {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Purpose {
    ProtonLoginPassword,
    Totp,
    MailboxPassword,
    GeneratedBridgePassword,
}

pub enum ProtonLoginPassword {}
pub enum Totp {}
pub enum MailboxPassword {}

impl SecretPurpose for ProtonLoginPassword {}
impl SecretPurpose for Totp {}
impl SecretPurpose for MailboxPassword {}

/// A zeroizing, purpose-specific secret. Formatting never reveals its contents.
pub struct Secret<P: SecretPurpose> {
    value: Zeroizing<String>,
    purpose: PhantomData<P>,
}

impl<P: SecretPurpose> Secret<P> {
    pub(crate) fn new(value: String) -> Self {
        Self {
            value: Zeroizing::new(value),
            purpose: PhantomData,
        }
    }

    pub fn expose_secret(&self) -> &str {
        &self.value
    }
}

impl<P: SecretPurpose> fmt::Debug for Secret<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

pub type ProtonLoginPasswordSecret = Secret<ProtonLoginPassword>;
pub type TotpSecret = Secret<Totp>;
pub type MailboxPasswordSecret = Secret<MailboxPassword>;

#[derive(Debug, PartialEq, Eq)]
pub struct OneShotScope {
    account: ScopeAccount,
    purpose: Purpose,
    expires_at: Instant,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ScopeAccount {
    Bound(CanonicalAccount),
}

impl OneShotScope {
    /// Issue one non-renewable scope, bound to one account and purpose.
    pub fn issue(
        account: &CanonicalAccount,
        purpose: Purpose,
        lifetime: Duration,
    ) -> Result<Self, ProviderError> {
        if lifetime.is_zero() {
            return Err(ProviderError::ExpiredScope);
        }
        let now = Instant::now();
        let expires_at = now
            .checked_add(lifetime)
            .ok_or(ProviderError::ExpiredScope)?;
        Ok(Self {
            account: ScopeAccount::Bound(account.clone()),
            purpose,
            expires_at,
        })
    }

    pub(crate) fn validate(
        self,
        account: &CanonicalAccount,
        purpose: Purpose,
    ) -> Result<(), ProviderError> {
        if Instant::now() >= self.expires_at {
            return Err(ProviderError::ExpiredScope);
        }
        let ScopeAccount::Bound(bound_account) = self.account;
        if bound_account != *account {
            return Err(ProviderError::AccountMismatch);
        }
        if self.purpose != purpose {
            return Err(ProviderError::PurposeMismatch);
        }
        if purpose == Purpose::GeneratedBridgePassword {
            return Err(ProviderError::Unavailable);
        }
        Ok(())
    }
}

pub enum Credential {
    ProtonLoginPassword(ProtonLoginPasswordSecret),
    Totp(TotpSecret),
    MailboxPassword(MailboxPasswordSecret),
}

impl Credential {
    pub fn purpose(&self) -> Purpose {
        match self {
            Self::ProtonLoginPassword(_) => Purpose::ProtonLoginPassword,
            Self::Totp(_) => Purpose::Totp,
            Self::MailboxPassword(_) => Purpose::MailboxPassword,
        }
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Credential")
            .field(&self.purpose())
            .field(&"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProviderError {
    #[error("invalid Proton username")]
    InvalidAccount,
    #[error("credential scope expired")]
    ExpiredScope,
    #[error("credential scope account mismatch")]
    AccountMismatch,
    #[error("credential scope purpose mismatch")]
    PurposeMismatch,
    #[error("credential unavailable")]
    Unavailable,
}

pub trait CredentialProvider {
    /// Each request names its canonical account and purpose, and consumes a
    /// one-shot scope bound to exactly that account and purpose.
    fn request(
        &mut self,
        account: &CanonicalAccount,
        purpose: Purpose,
        scope: OneShotScope,
    ) -> Result<Credential, ProviderError>;
}

/// Provider that reads secrets only from hidden terminal prompts.
pub struct InteractiveTerminalProvider;

impl CredentialProvider for InteractiveTerminalProvider {
    fn request(
        &mut self,
        account: &CanonicalAccount,
        purpose: Purpose,
        scope: OneShotScope,
    ) -> Result<Credential, ProviderError> {
        scope.validate(account, purpose)?;
        let prompt = match purpose {
            Purpose::ProtonLoginPassword => "Password: ",
            Purpose::Totp => "2FA TOTP code: ",
            Purpose::MailboxPassword => "Mailbox password: ",
            Purpose::GeneratedBridgePassword => return Err(ProviderError::Unavailable),
        };
        let value = rpassword::prompt_password(prompt).map_err(|_| ProviderError::Unavailable)?;
        Ok(match purpose {
            Purpose::ProtonLoginPassword => Credential::ProtonLoginPassword(Secret::new(value)),
            Purpose::Totp => Credential::Totp(Secret::new(value)),
            Purpose::MailboxPassword => Credential::MailboxPassword(Secret::new(value)),
            Purpose::GeneratedBridgePassword => unreachable!(),
        })
    }
}

/// Metadata-only audit schema; intentionally not emitted or persisted by this provider.
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditResult {
    Issued,
    Denied,
}

#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEvent {
    pub account: CanonicalAccount,
    pub purpose: Purpose,
    pub result: AuditResult,
}

#[allow(dead_code)]
impl AuditEvent {
    pub fn issued(account: CanonicalAccount, purpose: Purpose) -> Self {
        Self {
            account,
            purpose,
            result: AuditResult::Issued,
        }
    }

    pub fn denied(account: CanonicalAccount, purpose: Purpose) -> Self {
        Self {
            account,
            purpose,
            result: AuditResult::Denied,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const FAKE_LOGIN: &str = "FAKE-ONLY-login-credential-not-valid";
    const FAKE_TOTP: &str = "000000";
    const FAKE_MAILBOX: &str = "FAKE-ONLY-mailbox-credential-not-valid";

    struct DummyProvider {
        fixture: HashMap<(CanonicalAccount, Purpose), String>,
    }

    impl DummyProvider {
        fn new() -> Self {
            let account = CanonicalAccount::parse("dummy@example.invalid").unwrap();
            Self {
                fixture: [
                    (
                        (account.clone(), Purpose::ProtonLoginPassword),
                        FAKE_LOGIN.to_owned(),
                    ),
                    ((account.clone(), Purpose::Totp), FAKE_TOTP.to_owned()),
                    (
                        (account.clone(), Purpose::MailboxPassword),
                        FAKE_MAILBOX.to_owned(),
                    ),
                ]
                .into_iter()
                .collect(),
            }
        }
    }

    impl CredentialProvider for DummyProvider {
        fn request(
            &mut self,
            account: &CanonicalAccount,
            purpose: Purpose,
            scope: OneShotScope,
        ) -> Result<Credential, ProviderError> {
            scope.validate(account, purpose)?;
            let value = self
                .fixture
                .get(&(account.clone(), purpose))
                .cloned()
                .ok_or(ProviderError::Unavailable)?;
            Ok(match purpose {
                Purpose::ProtonLoginPassword => Credential::ProtonLoginPassword(Secret::new(value)),
                Purpose::Totp => Credential::Totp(Secret::new(value)),
                Purpose::MailboxPassword => Credential::MailboxPassword(Secret::new(value)),
                Purpose::GeneratedBridgePassword => return Err(ProviderError::Unavailable),
            })
        }
    }

    fn scope(account: &CanonicalAccount, purpose: Purpose) -> OneShotScope {
        OneShotScope::issue(account, purpose, Duration::from_secs(30)).unwrap()
    }

    #[test]
    fn dummy_provider_returns_fake_values_and_redacts_debug() {
        let account = CanonicalAccount::parse("dummy@example.invalid").unwrap();
        let mut provider = DummyProvider::new();
        for (purpose, fake) in [
            (Purpose::ProtonLoginPassword, FAKE_LOGIN),
            (Purpose::Totp, FAKE_TOTP),
            (Purpose::MailboxPassword, FAKE_MAILBOX),
        ] {
            let credential = provider
                .request(&account, purpose, scope(&account, purpose))
                .unwrap();
            assert_eq!(credential.purpose(), purpose);
            assert!(!format!("{credential:?}").contains(fake));
            match credential {
                Credential::ProtonLoginPassword(s) => assert_eq!(s.expose_secret(), fake),
                Credential::Totp(s) => assert_eq!(s.expose_secret(), fake),
                Credential::MailboxPassword(s) => assert_eq!(s.expose_secret(), fake),
            }
        }
    }

    #[test]
    fn account_purpose_and_expiry_are_enforced() {
        let account = CanonicalAccount::parse("dummy@example.invalid").unwrap();
        let other = CanonicalAccount::parse("other@example.invalid").unwrap();
        let mut provider = DummyProvider::new();
        assert_eq!(
            provider
                .request(&other, Purpose::Totp, scope(&account, Purpose::Totp))
                .err(),
            Some(ProviderError::AccountMismatch)
        );
        assert_eq!(
            provider
                .request(
                    &account,
                    Purpose::MailboxPassword,
                    scope(&account, Purpose::Totp)
                )
                .err(),
            Some(ProviderError::PurposeMismatch)
        );
        let expired = OneShotScope {
            account: ScopeAccount::Bound(account.clone()),
            purpose: Purpose::Totp,
            expires_at: Instant::now(),
        };
        assert_eq!(
            provider.request(&account, Purpose::Totp, expired).err(),
            Some(ProviderError::ExpiredScope)
        );
    }

    #[test]
    fn scope_is_consumed_by_request_and_audit_shape_has_no_secret_field() {
        let account = CanonicalAccount::parse("dummy@example.invalid").unwrap();
        let mut provider = DummyProvider::new();
        let one_shot = scope(&account, Purpose::Totp);
        assert!(provider.request(&account, Purpose::Totp, one_shot).is_ok());
        let issued = AuditEvent::issued(account.clone(), Purpose::Totp);
        let denied = AuditEvent::denied(account, Purpose::Totp);
        assert_eq!(issued.result, AuditResult::Issued);
        assert_eq!(denied.result, AuditResult::Denied);
        assert!(!format!("{issued:?} {denied:?}").contains(FAKE_TOTP));
    }

    #[test]
    fn account_identifier_preserves_proton_username_without_domain() {
        assert!(CanonicalAccount::parse("Dummy").is_ok());
        assert!(CanonicalAccount::parse(" dummy").is_err());
        assert_eq!(CanonicalAccount::parse("MixedCase").unwrap().0, "MixedCase");
    }
}