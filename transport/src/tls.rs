// Build and validate both configurations before publishing either. A socket
// that has begun its handshake retains its original credentials.
use crate::{config::Limits, h3_server};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    server::WebPkiClientVerifier,
    RootCertStore, ServerConfig,
};
use std::sync::{Arc, RwLock};
use tokio_rustls::TlsAcceptor;

#[derive(Clone)]
pub struct Files {
    pub cert: String,
    pub key: String,
    pub ca: Option<String>,
}

fn certificates(path: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    CertificateDer::pem_file_iter(path)
        .map_err(|e| format!("cannot open TLS certificate chain: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid TLS certificate: {e}"))
}

impl Files {
    pub fn load(&self) -> Result<(ServerConfig, ServerConfig), String> {
        let chain = certificates(&self.cert)?;
        let key = PrivateKeyDer::from_pem_file(&self.key)
            .map_err(|e| format!("cannot read TLS private key: {e}"))?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_auth = match &self.ca {
            None => WebPkiClientVerifier::no_client_auth(),
            Some(path) => {
                let mut roots = RootCertStore::empty();
                for cert in certificates(path)? {
                    roots
                        .add(cert)
                        .map_err(|e| format!("invalid client CA: {e}"))?;
                }
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                    .build()
                    .map_err(|e| format!("invalid client CA: {e}"))?
            }
        };
        let config = |versions: &[&'static rustls::SupportedProtocolVersion]| {
            ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(versions)
                .map_err(|e| e.to_string())?
                .with_client_cert_verifier(client_auth.clone())
                .with_single_cert(chain.clone(), key.clone_key())
                .map_err(|e| format!("invalid TLS certificate or mismatched private key: {e}"))
        };
        let mut tls = config(&[&rustls::version::TLS13, &rustls::version::TLS12])?;
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        tls.max_early_data_size = 0;
        let quic = config(&[&rustls::version::TLS13])?;
        Ok((tls, quic))
    }
}

pub struct Live {
    pub files: Files,
    pub tcp: RwLock<TlsAcceptor>,
    pub quic: quinn::Endpoint,
}

impl Live {
    pub fn reload(&self, limits: Limits) -> Result<String, String> {
        let (tcp, quic) = self.files.load()?;
        let config = h3_server::config(quic, limits)?;
        let mut current = self
            .tcp
            .write()
            .map_err(|_| "TLS configuration unavailable")?;
        self.quic.set_server_config(Some(config));
        *current = TlsAcceptor::from(Arc::new(tcp));
        Ok(String::new())
    }
}
