//! Self-signed TLS certificate generation/loading and the TlsAcceptor.
//! The certificate is saved in the config directory and stays stable across restarts
//! (trust the certificate once in Thunderbird → permanent).

use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

fn config_dir() -> Option<PathBuf> {
    let d = directories::ProjectDirs::from("", "", "thunderbridge")?
        .config_dir()
        .to_path_buf();
    crate::platform_fs::ensure_private_dir(&d).ok()?;
    Some(d)
}

fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = crate::platform_fs::open_private_file(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn load_or_generate() -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let d = config_dir().ok_or_else(|| anyhow::anyhow!("no config directory"))?;
    let cert_path = d.join("tls-cert.der");
    let key_path = d.join("tls-key.der");
    if let (Ok(c), Ok(k)) = (std::fs::read(&cert_path), std::fs::read(&key_path))
        && !c.is_empty()
        && !k.is_empty()
    {
        crate::platform_fs::set_public_file(&cert_path)?;
        crate::platform_fs::set_private_file(&key_path)?;
        return Ok((c, k));
    }
    let ck =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])?;
    let cert_der = ck.cert.der().to_vec();
    let key_der = ck.signing_key.serialize_der();
    std::fs::write(&cert_path, &cert_der)?;
    crate::platform_fs::set_public_file(&cert_path)?;
    write_private(&key_path, &key_der)?;
    Ok((cert_der, key_der))
}

/// Path to the self-signed certificate (DER), generating it on first call.
pub fn cert_der_path() -> anyhow::Result<PathBuf> {
    let d = config_dir().ok_or_else(|| anyhow::anyhow!("no config directory"))?;
    load_or_generate()?; // ensure the cert/key exist on disk
    Ok(d.join("tls-cert.der"))
}

/// The self-signed certificate as PEM text, generating it on first call.
pub fn cert_pem() -> anyhow::Result<String> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as B64;
    let (cert_der, _key) = load_or_generate()?;
    let b64 = B64.encode(&cert_der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk)?);
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    Ok(out)
}

pub fn acceptor() -> anyhow::Result<TlsAcceptor> {
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    let (cert_der, key_der) = load_or_generate()?;
    let certs = vec![CertificateDer::from(cert_der)];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}
