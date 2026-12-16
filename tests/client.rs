use embedded_io_async::{BufRead, Write};
use reqwless::client::HttpClient;
use reqwless::headers::ContentType;
use reqwless::request::{Method, RequestBody, RequestBuilder};
use reqwless::response::Status;
use std::sync::Once;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

mod connection;

use connection::*;

static INIT: Once = Once::new();

fn setup() {
    INIT.call_once(|| {
        env_logger::init();
    });
}

static TCP: TokioTcp = TokioTcp;
static LOOPBACK_DNS: LoopbackDns = LoopbackDns;
static PUBLIC_DNS: StdDns = StdDns;

#[tokio::test]
async fn test_request_response_notls() {
    setup();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (tx, rx) = oneshot::channel();
    let t = tokio::spawn(async move {
        tokio::select! {
            _ = serve_echo(listener) => {}
            _ = rx => {}
        }
    });

    let url = format!("http://127.0.0.1:{}", addr.port());
    let mut client = HttpClient::new(&TCP, &LOOPBACK_DNS);
    let mut rx_buf = [0; 4096];
    for _ in 0..2 {
        let mut request = client
            .request(Method::POST, &url)
            .await
            .unwrap()
            .body(b"PING".as_slice())
            .content_type(ContentType::TextPlain);
        let response = request.send(&mut rx_buf).await.unwrap();
        let body = response.body().read_to_end().await;
        assert_eq!(body.unwrap(), b"PING");
    }

    tx.send(()).unwrap();
    t.await.unwrap();
}

#[tokio::test]
async fn test_resource_notls() {
    setup();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (tx, rx) = oneshot::channel();
    let t = tokio::spawn(async move {
        tokio::select! {
            _ = serve_echo(listener) => {}
            _ = rx => {}
        }
    });

    let url = format!("http://127.0.0.1:{}", addr.port());
    let mut client = HttpClient::new(&TCP, &LOOPBACK_DNS);
    let mut rx_buf = [0; 4096];
    let mut resource = client.resource(&url).await.unwrap();
    for _ in 0..2 {
        let response = resource
            .post("/")
            .body(b"PING".as_slice())
            .content_type(ContentType::TextPlain)
            .send(&mut rx_buf)
            .await
            .unwrap();
        let body = response.body().read_to_end().await;
        assert_eq!(body.unwrap(), b"PING");
    }

    tx.send(()).unwrap();
    t.await.unwrap();
}

#[tokio::test]
async fn test_resource_notls_bufread() {
    setup();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (tx, rx) = oneshot::channel();
    let t = tokio::spawn(async move {
        tokio::select! {
            _ = serve_echo(listener) => {}
            _ = rx => {}
        }
    });

    let url = format!("http://127.0.0.1:{}", addr.port());
    let mut client = HttpClient::new(&TCP, &LOOPBACK_DNS);
    let mut rx_buf = [0; 4096];
    let mut resource = client.resource(&url).await.unwrap();
    for _ in 0..2 {
        let response = resource
            .post("/")
            .body(b"PING".as_slice())
            .content_type(ContentType::TextPlain)
            .send(&mut rx_buf)
            .await
            .unwrap();
        let mut body_reader = response.body().reader();

        let mut body = vec![];
        loop {
            let buf = body_reader.fill_buf().await.unwrap();
            if buf.is_empty() {
                break;
            }
            body.extend_from_slice(buf);
            let buf_len = buf.len();
            body_reader.consume(buf_len);
        }

        assert_eq!(body, b"PING");
    }

    tx.send(()).unwrap();
    t.await.unwrap();
}

#[tokio::test]
#[cfg(feature = "webpki")]
async fn test_resource_rustls() {
    setup();
    let (port, shutdown, server) = spawn_rustls_echo("server-chain-cert.pem", "server-key.pem").await;

    post_over_tls(port, include_bytes!("certs/ca-cert.der")).await.unwrap();

    let _ = shutdown.send(());
    server.await.unwrap();
}

/// The server's certificate is issued by an intermediate CA, which the server sends along, and
/// the client trusts only the root CA.
#[tokio::test]
#[cfg(feature = "webpki")]
async fn test_resource_rustls_intermediate_ca() {
    setup();
    let (port, shutdown, server) =
        spawn_rustls_echo("intermediate-server-chain-cert.pem", "intermediate-server-key.pem").await;

    post_over_tls(port, include_bytes!("certs/root-ca-cert.der"))
        .await
        .unwrap();

    let _ = shutdown.send(());
    server.await.unwrap();
}

/// The server's certificate is signed with the key of the client certificate, which the trusted
/// CA issued but which is not a CA itself. Accepting it would let anyone holding a certificate
/// from the CA impersonate any server.
#[tokio::test]
#[cfg(feature = "webpki")]
async fn test_resource_rustls_forged_chain_is_rejected() {
    setup();
    let (port, shutdown, server) = spawn_rustls_echo("forged-server-chain-cert.pem", "forged-server-key.pem").await;

    let result = post_over_tls(port, include_bytes!("certs/client-ca-cert.der")).await;
    assert!(matches!(result, Err(reqwless::Error::Tls(_))), "{result:?}");

    let _ = shutdown.send(());
    server.await.unwrap();
}

/// Serves one connection with the echo service over TLS 1.3 on a local port, with the certificate
/// chain and private key from `tests/certs`. A failed handshake is ignored, because the
/// forged-chain test makes it fail on purpose. The server stops when the returned sender fires or
/// the connection ends, so sending on it may fail if the client has already hung up.
#[cfg(feature = "webpki")]
async fn spawn_rustls_echo(chain: &str, key: &str) -> (u16, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use tokio_rustls::{TlsAcceptor, rustls};

    let certs_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("certs");
    let certs = load_certs(&certs_dir.join(chain));
    let privkey = load_private_key(&certs_dir.join(key));

    let versions = &[&rustls::version::TLS13];
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, privkey)
        .unwrap();
    let acceptor = TlsAcceptor::from(std::sync::Arc::new(config));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let (tx, rx) = oneshot::channel();
    let t = tokio::spawn(async move {
        tokio::select! {
            _ = async move {
                let (stream, _) = listener.accept().await.unwrap();
                if let Ok(stream) = acceptor.accept(stream).await {
                    http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(TokioIo::new(stream), service_fn(echo))
                        .await
                        .unwrap();
                }
            } => {}
            _ = rx => {}
        }
    });

    (port, tx, t)
}

/// Connects to `https://localhost:<port>` trusting `ca`, and posts twice on one connection.
#[cfg(feature = "webpki")]
async fn post_over_tls(port: u16, ca: &[u8]) -> Result<(), reqwless::Error> {
    use reqwless::client::{TlsConfig, TlsVerify};

    let mut tls_read_buf: [u8; 16384] = [0; 16384];
    let mut tls_write_buf: [u8; 16384] = [0; 16384];
    let url = format!("https://localhost:{port}");
    let mut client = HttpClient::new_with_tls(
        &TCP,
        &LOOPBACK_DNS,
        TlsConfig::new(
            &mut tls_read_buf,
            &mut tls_write_buf,
            TlsVerify::Certificate {
                ca,
                cert: None,
                key: None,
            },
        ),
    );
    let mut rx_buf = [0; 4096];
    let mut resource = client.resource(&url).await?;
    for _ in 0..2 {
        let response = resource
            .post("/")
            .body(b"PING".as_slice())
            .content_type(ContentType::TextPlain)
            .send(&mut rx_buf)
            .await?;
        let body = response.body().read_to_end().await?;
        assert_eq!(body, b"PING");
    }
    Ok(())
}

#[ignore]
#[tokio::test]
#[cfg(feature = "embedded-tls")]
async fn test_resource_drogue_cloud_sandbox() {
    use reqwless::client::{TlsConfig, TlsVerify};

    setup();
    let mut tls_read_buf: [u8; 16384] = [0; 16384];
    let mut tls_write_buf: [u8; 16384] = [0; 16384];
    let mut client = HttpClient::new_with_tls(
        &TCP,
        &PUBLIC_DNS,
        TlsConfig::new(&mut tls_read_buf, &mut tls_write_buf, TlsVerify::None),
    );
    let mut rx_buf = [0; 4096];

    // The server must support TLS1.3
    // Also, if requests on embedded platforms fail with Error::Dns, then try to
    // enable the `rsa` feature to offer RSA signature algorithms.
    let mut resource = client.resource("https://http.sandbox.drogue.cloud/v1").await.unwrap();

    for _ in 0..2 {
        let response = resource
            .post("/testing")
            .content_type(ContentType::TextPlain)
            .body(b"PING".as_slice())
            .send(&mut rx_buf)
            .await
            .unwrap();
        assert_eq!(Status::Forbidden, response.status);
        assert_eq!(76, response.body().discard().await.unwrap());
    }
}

#[ignore]
#[tokio::test]
#[cfg(feature = "embedded-tls")]
async fn test_request_response_tls_chunked() {
    use core::str;
    use std::fs;

    use reqwless::client::{TlsConfig, TlsVerify};

    setup();
    let mut tls_read_buf: [u8; 16384] = [0; 16384];
    let mut tls_write_buf: [u8; 16384] = [0; 16384];
    let mut client = HttpClient::new_with_tls(
        &TCP,
        &PUBLIC_DNS,
        TlsConfig::new(&mut tls_read_buf, &mut tls_write_buf, TlsVerify::None),
    );
    let mut rx_buf = [0; 8192];

    // The server must support TLS1.3
    // Also, if requests on embedded platforms fail with Error::Dns, then try to
    // enable the `rsa` feature to offer RSA signature algorithms.
    let mut request = client
        .request(Method::GET, "https://api.dictionaryapi.dev/api/v2/entries/en/orange")
        .await
        .unwrap();

    let response = request.send(&mut rx_buf).await.unwrap();

    let body = str::from_utf8(response.body().read_to_end().await.unwrap()).unwrap();
    fs::write("tests/orange-actual.json", body).unwrap();

    let expected = std::fs::read_to_string("tests/orange.json").unwrap();
    assert_eq!(expected, body);
}

#[tokio::test]
async fn test_request_response_notls_buffered() {
    setup();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (tx, rx) = oneshot::channel();
    let t = tokio::spawn(async move {
        tokio::select! {
            _ = serve_echo(listener) => {}
            _ = rx => {}
        }
    });

    let url = format!("http://127.0.0.1:{}", addr.port());
    let mut client = HttpClient::new(&TCP, &LOOPBACK_DNS);
    let mut tx_buf = [0; 4096];
    let mut rx_buf = [0; 4096];
    let mut request = client
        .request(Method::POST, &url)
        .await
        .unwrap()
        .into_buffered(&mut tx_buf)
        .body(b"PING".as_slice())
        .content_type(ContentType::TextPlain);
    let response = request.send(&mut rx_buf).await.unwrap();
    let body = response.body().read_to_end().await;
    assert_eq!(body.unwrap(), b"PING");

    tx.send(()).unwrap();
    t.await.unwrap();
}

struct ChunkedBody(&'static [&'static [u8]]);

impl RequestBody for ChunkedBody {
    fn len(&self) -> Option<usize> {
        None // Unknown length: triggers chunked body
    }

    async fn write<W: Write>(&self, writer: &mut W) -> Result<(), W::Error> {
        for chunk in self.0 {
            writer.write_all(chunk).await?;
        }
        Ok(())
    }
}

#[tokio::test]
async fn test_request_response_notls_buffered_chunked() {
    setup();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (tx, rx) = oneshot::channel();
    let t = tokio::spawn(async move {
        tokio::select! {
            _ = serve_echo(listener) => {}
            _ = rx => {}
        }
    });

    let url = format!("http://127.0.0.1:{}", addr.port());
    let mut client = HttpClient::new(&TCP, &LOOPBACK_DNS);
    let mut tx_buf = [0; 4096];
    let mut rx_buf = [0; 4096];
    static CHUNKS: [&'static [u8]; 2] = [b"PART1", b"PART2"];
    let mut request = client
        .request(Method::POST, &url)
        .await
        .unwrap()
        .into_buffered(&mut tx_buf)
        .body(ChunkedBody(&CHUNKS))
        .content_type(ContentType::TextPlain);
    let response = request.send(&mut rx_buf).await.unwrap();
    let body = response.body().read_to_end().await;
    assert_eq!(body.unwrap(), b"PART1PART2");

    tx.send(()).unwrap();
    t.await.unwrap();
}

#[cfg(feature = "webpki")]
fn load_certs(filename: &std::path::PathBuf) -> Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>> {
    let certfile = std::fs::File::open(filename).expect("cannot open certificate file");
    let mut reader = std::io::BufReader::new(certfile);
    rustls_pemfile::certs(&mut reader)
        .collect::<Result<_, _>>()
        .expect("cannot parse certificate .pem file")
}

#[cfg(feature = "webpki")]
fn load_private_key(filename: &std::path::PathBuf) -> tokio_rustls::rustls::pki_types::PrivateKeyDer<'static> {
    let keyfile = std::fs::File::open(filename).expect("cannot open private key file");
    let mut reader = std::io::BufReader::new(keyfile);

    rustls_pemfile::private_key(&mut reader)
        .expect("cannot parse private key .pem file")
        .unwrap_or_else(|| panic!("no keys found in {:?} (encrypted keys not supported)", filename))
}

#[test]
fn compile_tests() {
    #[allow(dead_code)]
    async fn rx_buffer_lifetime_is_propagated_to_output<'buf>(port: u16, rx_buf: &'buf mut [u8]) -> &'buf mut [u8] {
        let mut http = HttpClient::new(&TCP, &LOOPBACK_DNS);
        let url = format!("http://127.0.0.1:{}", port);
        let mut request = http.request(Method::GET, &url).await.unwrap();
        let response = request.send(rx_buf).await.unwrap();
        response.body().read_to_end().await.unwrap()
    }
}
