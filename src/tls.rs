// SPDX-License-Identifier: GPL-3.0-or-later
//! Yerel sunucu ve giden bağlantılar için TLS: Windows'ta schannel, diğer sistemlerde rustls.
#[cfg(windows)]
mod platform {
    use schannel::cert_context::CertContext;
    use schannel::schannel_cred::{Direction, Protocol, SchannelCred};
    use schannel::tls_stream;
    use std::io::{Read, Result, Write};

    /// Sunucu kimliği. Özel anahtar Windows deposunda kalır; süreç belleğine alınmaz.
    #[derive(Clone)]
    pub struct Identity(SchannelCred);

    impl Identity {
        pub fn new(cert: CertContext) -> std::result::Result<Self, String> {
            SchannelCred::builder()
                .enabled_protocols(&[Protocol::Tls12])
                .cert(cert)
                .acquire(Direction::Inbound)
                .map(Identity)
                .map_err(|e| e.to_string())
        }
    }

    pub struct Stream<S>(tls_stream::TlsStream<S>);

    impl<S: Read + Write> Stream<S> {
        pub fn accept(identity: Identity, stream: S) -> Result<Self> {
            tls_stream::Builder::new().accept(identity.0, stream).map(Stream).map_err(|_| std::io::ErrorKind::InvalidData.into())
        }
        /// Sunucu sertifikasını ve adını Windows deposuna göre doğrular.
        pub fn connect(host: &str, stream: S) -> Result<Self> {
            let credential = SchannelCred::builder().enabled_protocols(&[Protocol::Tls12]).acquire(Direction::Outbound)?;
            tls_stream::Builder::new()
                .domain(host)
                .connect(credential, stream)
                .map(Stream)
                .map_err(|_| std::io::ErrorKind::InvalidData.into())
        }
        pub fn get_mut(&mut self) -> &mut S {
            self.0.get_mut()
        }
        pub fn shutdown(&mut self) {
            let _ = self.0.shutdown();
        }
    }

    impl<S: Read + Write> Read for Stream<S> {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
            self.0.read(buf)
        }
    }
    impl<S: Read + Write> Write for Stream<S> {
        fn write(&mut self, buf: &[u8]) -> Result<usize> {
            self.0.write(buf)
        }
        fn flush(&mut self) -> Result<()> {
            self.0.flush()
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
    use std::io::{Error, ErrorKind, Read, Result, Write};
    use std::sync::Arc;

    /// ring kuantum sonrası anahtar değişimi sunmadığı için "deprecated" işaretli; yerel bağlantıda gerekmez.
    #[allow(deprecated)]
    fn provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::ring::default_provider())
    }

    #[derive(Clone)]
    pub struct Identity(Arc<ServerConfig>);

    impl Identity {
        pub fn new(cert: Vec<u8>, pkcs8: Vec<u8>) -> std::result::Result<Self, String> {
            ServerConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .with_no_client_auth()
                .with_single_cert(vec![CertificateDer::from(cert)], PrivatePkcs8KeyDer::from(pkcs8).into())
                .map(|c| Identity(Arc::new(c)))
                .map_err(|e| e.to_string())
        }
    }

    pub enum Stream<S: Read + Write> {
        Server(Box<StreamOwned<ServerConnection, S>>),
        Client(Box<StreamOwned<ClientConnection, S>>),
    }

    macro_rules! each {
        ($stream:expr, $s:ident => $body:expr) => {
            match $stream {
                Stream::Server($s) => $body,
                Stream::Client($s) => $body,
            }
        };
    }

    impl<S: Read + Write> Stream<S> {
        fn handshake(mut self) -> Result<Self> {
            each!(&mut self, s => while s.conn.is_handshaking() {
                if s.conn.complete_io(&mut s.sock)? == (0, 0) {
                    return Err(ErrorKind::UnexpectedEof.into());
                }
            });
            Ok(self)
        }
        pub fn accept(identity: Identity, stream: S) -> Result<Self> {
            let connection = ServerConnection::new(identity.0).map_err(Error::other)?;
            Stream::Server(Box::new(StreamOwned::new(connection, stream))).handshake()
        }
        /// Sunucu sertifikasını ve adını işletim sisteminin güvendiği köklere göre doğrular.
        pub fn connect(host: &str, stream: S) -> Result<Self> {
            let mut roots = RootCertStore::empty();
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            let config = ClientConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .map_err(Error::other)?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let name = ServerName::try_from(host.to_string()).map_err(Error::other)?;
            let connection = ClientConnection::new(Arc::new(config), name).map_err(Error::other)?;
            Stream::Client(Box::new(StreamOwned::new(connection, stream))).handshake()
        }
        pub fn get_mut(&mut self) -> &mut S {
            each!(self, s => &mut s.sock)
        }
        pub fn shutdown(&mut self) {
            each!(&mut *self, s => s.conn.send_close_notify());
            let _ = self.flush();
        }
    }

    impl<S: Read + Write> Read for Stream<S> {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
            each!(self, s => s.read(buf))
        }
    }
    impl<S: Read + Write> Write for Stream<S> {
        fn write(&mut self, buf: &[u8]) -> Result<usize> {
            each!(self, s => s.write(buf))
        }
        fn flush(&mut self) -> Result<()> {
            each!(self, s => s.flush())
        }
    }
}

pub use platform::{Identity, Stream};
