//! The one choice of TLS cryptography: rustls over aws-lc-rs, agreeing
//! keys by X25519MLKEM768 with every peer that can, so that a session
//! recorded today stays closed to whoever breaks X25519 later, and by
//! X25519 or a NIST curve with the rest.
//!
//! A caller names [`provider`] rather than taking the process default:
//! more than one is linked into the binaries, and rustls refuses to guess
//! between them.

use std::sync::Arc;

use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::{ClientConfig, RootCertStore};

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

/// A client of the public web: Mozilla's roots, HTTP/1.1, and no
/// certificate of its own.
pub fn web_client() -> ClientConfig {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("the provider supports the default versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}
