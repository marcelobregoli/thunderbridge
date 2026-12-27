//! thunderbridge — a local bridge that connects a ProtonMail account to Thunderbird.
//!
//! The `auth` command logs in via SRP, clears the `9001` human-verification wall with
//! a CAPTCHA (browser) or an email/sms code, stores the session encrypted on disk, and
//! prints the bridge password to enter into Thunderbird.

mod agent_pass_provider;
mod credential_provider;
mod imap;
mod proton;
mod session;
mod smtp;
mod store;
mod tls;
mod uidmap;

use std::time::Duration;
use std::{io::Write, process::Stdio};
use zeroize::Zeroizing;

use clap::{Parser, Subcommand};

use proton::client::ApiError;
use proton::{Client, humanverify};

#[derive(Parser)]
#[command(name = "thunderbridge", about = "ProtonMail ↔ Thunderbird bridge")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Log in to a ProtonMail account and save the session.
    Auth {
        /// ProtonMail username (the part before @ in the email).
        username: String,
        /// Store the generated bridge password in Agent Pass instead of displaying it.
        #[arg(long)]
        store_bridge_password: bool,
    },
    /// List saved sessions.
    Status,
    /// Remove a saved session.
    Logout { username: String },
    /// Start the IMAP server (Thunderbird connects to 127.0.0.1:1143).
    Imap {
        username: String,
        #[arg(long, default_value_t = 1143)]
        port: u16,
    },
    /// Start the SMTP server (Thunderbird sends via 127.0.0.1:1025).
    Smtp {
        username: String,
        #[arg(long, default_value_t = 1025)]
        port: u16,
    },
    /// Run IMAP + SMTP together (TLS-only listeners when --tls is supplied).
    Serve {
        username: String,
        #[arg(long, default_value_t = 1143)]
        imap_port: u16,
        #[arg(long, default_value_t = 1025)]
        smtp_port: u16,
        /// Also open TLS (self-signed) ports.
        #[arg(long)]
        tls: bool,
        /// Expose IMAP only and reject all STORE flag mutations.
        #[arg(long)]
        read_only: bool,
        #[arg(long, default_value_t = 1993)]
        imaps_port: u16,
        #[arg(long, default_value_t = 1465)]
        smtps_port: u16,
    },
    /// Install and enable the systemd user service (starts automatically at login).
    InstallService {
        username: String,
        /// Also open TLS ports.
        #[arg(long)]
        tls: bool,
    },
    /// Trust the bridge's self-signed TLS certificate in Thunderbird (NSS), so the
    /// SSL/TLS ports connect without a certificate error. Quit Thunderbird first.
    TrustThunderbird,
    /// Write a PEM copy of the self-signed TLS certificate (to trust in other clients).
    ExportCert {
        /// Output path for the PEM file (default: next to the DER cert).
        #[arg(long)]
        out: Option<String>,
    },
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Auth {
            username,
            store_bridge_password,
        } => cmd_auth(&username, store_bridge_password).await,
        Command::Status => cmd_status(),
        Command::Logout { username } => cmd_logout(&username),
        Command::Imap { username, port } => imap::serve(username, port).await,
        Command::Smtp { username, port } => smtp::serve(username, port).await,
        Command::Serve {
            username,
            imap_port,
            smtp_port,
            tls,
            read_only,
            imaps_port,
            smtps_port,
        } => {
            run_serve(
                username, imap_port, smtp_port, tls, read_only, imaps_port, smtps_port,
            )
            .await
        }
        Command::InstallService { username, tls } => cmd_install_service(&username, tls),
        Command::TrustThunderbird => cmd_trust_thunderbird(),
        Command::ExportCert { out } => cmd_export_cert(out),
    };
    if let Err(e) = result {
        eprintln!("\nerror: {e}");
        std::process::exit(1);
    }
}

/// Writes and enables the systemd user service.
fn cmd_install_service(username: &str, tls: bool) -> anyhow::Result<()> {
    let exe = std::env::current_exe()?;
    let dirs =
        directories::BaseDirs::new().ok_or_else(|| anyhow::anyhow!("home directory not found"))?;
    let unit_dir = dirs.config_dir().join("systemd/user");
    std::fs::create_dir_all(&unit_dir)?;
    let unit_path = unit_dir.join("thunderbridge.service");

    let tls_flag = if tls { " --tls" } else { "" };
    let unit = format!(
        "[Unit]\n\
         Description=thunderbridge ProtonMail bridge\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         ExecStart={exe} serve {username}{tls_flag}\n\
         Restart=on-failure\n\
         RestartSec=5\n\n\
         [Install]\n\
         WantedBy=default.target\n",
        exe = exe.display(),
    );
    std::fs::write(&unit_path, unit)?;
    println!("✓ Service written: {}", unit_path.display());
    println!("\nTo enable it:");
    println!("  systemctl --user daemon-reload");
    println!("  systemctl --user enable --now thunderbridge");
    println!("\nStatus: systemctl --user status thunderbridge");
    println!("Logs:   journalctl --user -u thunderbridge -f");
    Ok(())
}

/// Trusts the self-signed TLS certificate in every local Thunderbird profile.
///
/// Thunderbird's account-setup wizard rejects a self-signed cert outright ("Can't find
/// a server") instead of offering the security-exception dialog, so the reliable fix is
/// to import the cert into each profile's NSS store (`cert9.db`) with CA+peer SSL trust.
fn cmd_trust_thunderbird() -> anyhow::Result<()> {
    if !certutil_available() {
        anyhow::bail!(
            "`certutil` not found — install the NSS tools and re-run:\n  \
             Arch: sudo pacman -S nss   Debian/Ubuntu: sudo apt install libnss3-tools   Fedora: sudo dnf install nss-tools"
        );
    }
    let cert = tls::cert_der_path()?;
    let profiles = thunderbird_profiles();
    if profiles.is_empty() {
        anyhow::bail!(
            "no Thunderbird profile found (looked under ~/.thunderbird, ~/.config/thunderbird, \
             and the Flatpak path). Start Thunderbird once so it creates a profile, then re-run."
        );
    }
    if thunderbird_running() {
        println!(
            "⚠  Thunderbird looks like it is running. Quit it completely first — NSS may otherwise overwrite this change."
        );
    }
    const NICK: &str = "thunderbridge (local)";
    let mut trusted = 0usize;
    for p in &profiles {
        let db = format!("sql:{}", p.display());
        // Never delete an existing trust entry. If this nickname already exists,
        // certutil will fail safely and the user can inspect the profile first.
        let status = std::process::Command::new("certutil")
            .args(["-A", "-d", &db, "-n", NICK, "-t", "CP,,", "-i"])
            .arg(&cert)
            .status()?;
        if status.success() {
            println!("✓ trusted in {}", p.display());
            trusted += 1;
        } else {
            eprintln!("✗ could not import into {}", p.display());
        }
    }
    if trusted == 0 {
        anyhow::bail!("failed to trust the certificate in any profile");
    }
    println!(
        "\n✓ Done ({trusted} profile(s)). Start Thunderbird and use the TLS ports:\n  \
         IMAP 127.0.0.1:1993 (SSL/TLS)   SMTP 127.0.0.1:1465 (SSL/TLS)"
    );
    Ok(())
}

/// Writes a PEM copy of the self-signed certificate for trusting in other mail clients.
fn cmd_export_cert(out: Option<String>) -> anyhow::Result<()> {
    let der_path = tls::cert_der_path()?;
    let out_path = match out {
        Some(p) => std::path::PathBuf::from(p),
        None => der_path.with_file_name("tls-cert.pem"),
    };
    std::fs::write(&out_path, tls::cert_pem()?)?;
    println!("✓ PEM certificate written: {}", out_path.display());
    println!("  (DER original:           {})", der_path.display());
    println!(
        "\nImport it as a trusted certificate in your mail client to use the TLS ports without a warning.\n\
         Thunderbird: `thunderbridge trust-thunderbird` does this automatically."
    );
    Ok(())
}

/// Whether the NSS `certutil` binary is available on PATH.
fn certutil_available() -> bool {
    std::process::Command::new("certutil")
        .arg("-H")
        .output()
        .is_ok()
}

/// Best-effort check for a running Thunderbird (via `pgrep`); false if `pgrep` is absent.
fn thunderbird_running() -> bool {
    std::process::Command::new("pgrep")
        .args(["-x", "thunderbird"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Finds Thunderbird profile directories (any dir containing `prefs.js`) across the
/// standard and Flatpak locations.
fn thunderbird_profiles() -> Vec<std::path::PathBuf> {
    let mut roots: Vec<std::path::PathBuf> = Vec::new();
    if let Some(dirs) = directories::BaseDirs::new() {
        let home = dirs.home_dir();
        roots.push(home.join(".thunderbird"));
        roots.push(home.join(".config/thunderbird"));
        roots.push(home.join(".var/app/org.mozilla.Thunderbird/.thunderbird"));
    }
    let mut profiles = Vec::new();
    for root in roots {
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for e in entries.flatten() {
            let path = e.path();
            if path.is_dir() && path.join("prefs.js").exists() {
                profiles.push(path);
            }
        }
    }
    profiles
}

/// Runs IMAP + SMTP concurrently; --tls selects encrypted-only listeners.
async fn run_serve(
    username: String,
    imap_port: u16,
    smtp_port: u16,
    tls: bool,
    read_only: bool,
    imaps_port: u16,
    smtps_port: u16,
) -> anyhow::Result<()> {
    let mut tasks: Vec<tokio::task::JoinHandle<anyhow::Result<()>>> = Vec::new();
    if tls {
        // TLS mode must not also expose the plaintext IMAP/SMTP listeners.
        let acceptor = tls::acceptor()?;
        if read_only {
            let (u, acc) = (username.clone(), acceptor.clone());
            tasks.push(tokio::spawn(async move {
                imap::serve_tls_read_only(u, imaps_port, acc).await
            }));
        } else {
            let (u, acc) = (username.clone(), acceptor.clone());
            tasks.push(tokio::spawn(async move {
                imap::serve_tls(u, imaps_port, acc).await
            }));
            let (u, acc) = (username.clone(), acceptor.clone());
            tasks.push(tokio::spawn(async move {
                smtp::serve_tls(u, smtps_port, acc).await
            }));
        }
    } else if read_only {
        let u = username.clone();
        tasks.push(tokio::spawn(async move {
            imap::serve_read_only(u, imap_port).await
        }));
    } else {
        let u = username.clone();
        tasks.push(tokio::spawn(async move { imap::serve(u, imap_port).await }));
        let u = username.clone();
        tasks.push(tokio::spawn(async move { smtp::serve(u, smtp_port).await }));
    }
    // Stop on the first error/exit.
    for t in tasks {
        t.await??;
    }
    Ok(())
}

async fn cmd_auth(username: &str, store_bridge_password: bool) -> anyhow::Result<()> {
    if store_bridge_password
        && store::list_usernames()?
            .iter()
            .any(|saved| saved == username)
    {
        anyhow::bail!(
            "a session already exists for this account; refusing to replace it in Agent Pass mode"
        );
    }
    let mut client = Client::new()?;
    use credential_provider::{
        CanonicalAccount, Credential, CredentialProvider, OneShotScope, Purpose,
    };

    let account = CanonicalAccount::parse(username)?;
    let mut provider = agent_pass_provider::AgentPassPipeProvider::new(&account)?;
    let password = match provider.request(
        &account,
        Purpose::ProtonLoginPassword,
        OneShotScope::issue(
            &account,
            Purpose::ProtonLoginPassword,
            Duration::from_secs(300),
        )?,
    )? {
        Credential::ProtonLoginPassword(secret) => secret,
        _ => anyhow::bail!("credential provider returned the wrong purpose"),
    };

    // Prepare the SRP proof.
    let prepared = client
        .prepare_auth(username, password.expose_secret())
        .await?;

    // Send /auth; on 9001, resolve human-verification and retry once.
    let auth = match client.submit_auth(&prepared, None).await {
        Ok(auth) => auth,
        Err(ApiError::HumanVerification(hv)) => {
            let headers = humanverify::resolve(&client, &hv).await?;
            client.submit_auth(&prepared, Some(&headers)).await?
        }
        Err(e) => return Err(e.into()),
    };

    // Second factor (TOTP).
    if auth.two_factor.enabled != 0 {
        if auth.two_factor.totp != 1 {
            anyhow::bail!("only TOTP 2FA is supported");
        }
        let code = match provider.request(
            &account,
            Purpose::Totp,
            OneShotScope::issue(&account, Purpose::Totp, Duration::from_secs(300))?,
        )? {
            Credential::Totp(secret) => secret,
            _ => anyhow::bail!("credential provider returned the wrong purpose"),
        };
        client.auth_totp(code.expose_secret()).await?;
    }

    // Mailbox password: the login password in single-password mode, asked separately
    // in two-password mode.
    let mailbox_password = if auth.password_mode == 1 {
        Zeroizing::new(password.expose_secret().to_owned())
    } else {
        match provider.request(
            &account,
            Purpose::MailboxPassword,
            OneShotScope::issue(&account, Purpose::MailboxPassword, Duration::from_secs(300))?,
        )? {
            Credential::MailboxPassword(secret) => {
                Zeroizing::new(secret.expose_secret().to_owned())
            }
            _ => anyhow::bail!("credential provider returned the wrong purpose"),
        }
    };

    // Fetch the key salts (needed to unlock keys later); if it fails, still save the session.
    let mut session = store::CachedSession::from_auth(
        &auth,
        password.expose_secret().to_owned(),
        mailbox_password.to_string(),
    );
    match client.get_json::<serde_json::Value>("/keys/salts").await {
        Ok(v) => session.key_salts = v,
        Err(e) => eprintln!("warning: could not fetch key salts ({e}); will retry later"),
    }

    let bridge_password = Zeroizing::new(store::encrypt_and_save(username, &session)?);

    if store_bridge_password {
        if let Err(error) = store_bridge_password_in_agent_pass(username, bridge_password.as_str())
        {
            match store::remove(username) {
                Ok(true) => return Err(error),
                Ok(false) => anyhow::bail!(
                    "Agent Pass storage failed and the new session was not found for rollback: {error}"
                ),
                Err(rollback_error) => anyhow::bail!(
                    "Agent Pass storage failed ({error}); session rollback also failed ({rollback_error})"
                ),
            }
        }
        println!("\n  Bridge password stored in Agent Pass; its value was not displayed.");
    } else {
        println!("\n  Bridge password (enter this in Thunderbird, NOT your real Proton password):");
        println!("      {}", bridge_password.as_str());
    }
    println!("\n✓ Login successful. Session saved encrypted.");
    println!("\n  Thunderbird settings (when started with ./run.sh <username>):");
    println!("      IMAP  127.0.0.1:1993   SSL/TLS   user: {username}   password: bridge password");
    println!("      SMTP  127.0.0.1:1465   SSL/TLS   user: {username}   password: bridge password");
    if store_bridge_password {
        println!(
            "      Use the locally stored Agent Pass bridge password; never use your Proton login password."
        );
    } else {
        println!("      Use the bridge password above, never your Proton login password.");
    }
    Ok(())
}

#[derive(serde::Serialize)]
struct AgentPassBridgePayload<'a> {
    username: &'a str,
    password: &'a str,
    url: &'static str,
    notes: &'static str,
}

fn bridge_agent_pass_label(username: &str) -> anyhow::Result<String> {
    if username.is_empty()
        || username.len() > 64
        || !username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
    {
        anyhow::bail!("invalid Proton username for Agent Pass label")
    }
    Ok(format!("proton/bridge/{username}"))
}

/// Stores only the locally generated Thunderbird bridge password. Proton login
/// credentials remain on the existing interactive terminal authentication path.
/// The secret payload is sent to Agent Pass over stdin, never argv or environment.
fn store_bridge_password_in_agent_pass(username: &str, password: &str) -> anyhow::Result<()> {
    let label = bridge_agent_pass_label(username)?;
    let payload = Zeroizing::new(serde_json::to_vec(&AgentPassBridgePayload {
        username,
        password,
        url: "imaps://127.0.0.1:1996",
        notes: "Thunderbridge generated per-account bridge credential; never use as the Proton login password.",
    })?);

    let mut child = std::process::Command::new(std::env::var_os("AGENT_PASS_BIN").unwrap_or_else(|| "agent-pass".into()))
        .arg("add")
        .arg(&label)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow::anyhow!("Agent Pass stdin was unavailable"))?;
    stdin.write_all(payload.as_slice())?;
    drop(stdin);

    let status = child.wait()?;
    if !status.success() {
        anyhow::bail!(
            "Agent Pass rejected the bridge credential; existing entries were not overwritten"
        );
    }
    println!("  Stored encrypted credential: {label}");
    Ok(())
}

#[cfg(test)]
mod agent_pass_bridge_tests {
    use super::bridge_agent_pass_label;

    #[test]
    fn bridge_labels_are_account_scoped_without_a_fixed_account_allowlist() {
        assert_eq!(
            bridge_agent_pass_label("test-user").unwrap(),
            "proton/bridge/test-user"
        );
        assert_eq!(
            bridge_agent_pass_label("second-user").unwrap(),
            "proton/bridge/second-user"
        );
        assert_eq!(
            bridge_agent_pass_label("third-user").unwrap(),
            "proton/bridge/third-user"
        );
        assert_eq!(
            bridge_agent_pass_label("another-proton-user").unwrap(),
            "proton/bridge/another-proton-user"
        );
        assert!(bridge_agent_pass_label("../outside").is_err());
        assert!(bridge_agent_pass_label("").is_err());
    }
}

fn cmd_status() -> anyhow::Result<()> {
    let users = store::list_usernames()?;
    if users.is_empty() {
        println!("No saved sessions.");
    } else {
        println!("Saved sessions:");
        for u in users {
            println!("  - {u}");
        }
    }
    Ok(())
}

fn cmd_logout(username: &str) -> anyhow::Result<()> {
    if store::remove(username)? {
        println!("Session removed: {username}");
    } else {
        println!("No such session: {username}");
    }
    Ok(())
}