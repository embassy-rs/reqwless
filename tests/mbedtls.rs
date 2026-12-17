//! TLS tests of the `mbedtls-rs` backend against a rustls server.
#![cfg(feature = "mbedtls-rs")]

use std::ffi::CString;
use std::sync::{Arc, OnceLock};

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rand::SeedableRng;
use rand::rngs::StdRng;
use reqwless::client::{HttpClient, TlsConfig};
use reqwless::headers::ContentType;
use reqwless::request::{Method, RequestBuilder};
use reqwless::{Certificate, Credentials, Error, TlsVersion, X509};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, mpsc};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls;
use tokio_rustls::rustls::ProtocolVersion;

mod connection;

use connection::*;

static TCP: TokioTcp = TokioTcp;
static LOOPBACK_DNS: LoopbackDns = LoopbackDns;

/// The CA that signed the server certificate.
const CA: &[u8] = include_bytes!("certs/ca-cert.der");
/// The CA that signed the client certificate. It does not certify the server.
const CLIENT_CA: &[u8] = include_bytes!("certs/client-ca-cert.der");

/// mbedtls-rs allows a single `Tls` instance, and Mbed TLS's global state is not meant for
/// sessions on several threads at once, so the tests take turns.
static SERIAL: Mutex<()> = Mutex::const_new(());

fn tls() -> &'static mbedtls_rs::Tls<'static> {
    static TLS: OnceLock<mbedtls_rs::Tls<'static>> = OnceLock::new();
    TLS.get_or_init(|| {
        let rng = Box::leak(Box::new(StdRng::from_rng(&mut rand::rng())));
        mbedtls_rs::Tls::new(rng).unwrap()
    })
}

fn certs_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("certs")
}

/// Reads a PEM file into the NUL-terminated string that `X509::PEM` takes.
fn pem(name: &str) -> CString {
    CString::new(std::fs::read(certs_dir().join(name)).unwrap()).unwrap()
}

fn tls_config(
    min_version: TlsVersion,
    ca: &[u8],
    client_credentials: Option<Credentials<'static>>,
) -> TlsConfig<'static> {
    TlsConfig::new(
        min_version,
        Certificate::new(X509::DER(ca)).unwrap(),
        client_credentials,
        tls().reference(),
    )
}

fn client_credentials() -> Credentials<'static> {
    Credentials {
        certificate: Certificate::new(X509::PEM(&pem("client-cert.pem"))).unwrap(),
        private_key: mbedtls_rs::PrivateKey::new(X509::PEM(&pem("client-key.pem")), None).unwrap(),
    }
}

/// What the server saw of a TLS handshake.
#[derive(Debug)]
struct Accepted {
    version: Option<ProtocolVersion>,
    client_certs: usize,
}

fn server_config(
    versions: &[&'static rustls::SupportedProtocolVersion],
    require_client_cert: bool,
) -> rustls::ServerConfig {
    let mut reader = std::io::BufReader::new(std::fs::File::open(certs_dir().join("server-chain-cert.pem")).unwrap());
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let mut reader = std::io::BufReader::new(std::fs::File::open(certs_dir().join("server-key.pem")).unwrap());
    let key = rustls_pemfile::private_key(&mut reader).unwrap().unwrap();

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .unwrap();
    let builder = if require_client_cert {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CLIENT_CA.to_vec().into()).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    builder.with_single_cert(certs, key).unwrap()
}

/// Starts a TLS echo server. Returns its port and a channel that reports each handshake.
async fn spawn_tls_echo_server(
    config: rustls::ServerConfig,
) -> (u16, mpsc::UnboundedReceiver<Result<Accepted, String>>) {
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::unbounded_channel();

    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let tx = tx.clone();

            tokio::spawn(async move {
                match acceptor.accept(stream).await {
                    Ok(stream) => {
                        let (_, session) = stream.get_ref();
                        let accepted = Accepted {
                            version: session.protocol_version(),
                            client_certs: session.peer_certificates().map_or(0, |certs| certs.len()),
                        };
                        let _ = tx.send(Ok(accepted));
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service_fn(echo))
                            .await;
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e.to_string()));
                    }
                }
            });
        }
    });
    (port, rx)
}

/// Sends `body` with two requests on one resource and checks that both are echoed.
async fn post_over_tls(client: &mut HttpClient<'_, TokioTcp, LoopbackDns>, url: &str, body: &[u8]) {
    let mut rx_buf = vec![0; body.len() + 4096];
    let mut resource = client.resource(url).await.unwrap();
    for _ in 0..2 {
        let response = resource
            .post("/")
            .body(body)
            .content_type(ContentType::ApplicationOctetStream)
            .send(&mut rx_buf)
            .await
            .unwrap();
        assert_eq!(response.body().read_to_end().await.unwrap(), body);
    }
}

/// Expects the TLS handshake with `url` to fail.
async fn expect_tls_error(client: &mut HttpClient<'_, TokioTcp, LoopbackDns>, url: &str) {
    match client.resource(url).await {
        Ok(_) => panic!("the TLS handshake with {url} succeeded"),
        Err(Error::Tls(_)) => {}
        Err(e) => panic!("unexpected error {e:?}"),
    }
}

#[tokio::test]
async fn tls13() {
    let _serial = SERIAL.lock().await;
    let (port, mut handshakes) = spawn_tls_echo_server(server_config(&[&rustls::version::TLS13], false)).await;

    let mut client = HttpClient::new_with_tls(&TCP, &LOOPBACK_DNS, tls_config(TlsVersion::Tls1_2, CA, None));
    post_over_tls(&mut client, &format!("https://localhost:{port}"), b"PING").await;

    let accepted = handshakes.recv().await.unwrap().unwrap();
    assert_eq!(accepted.version, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(accepted.client_certs, 0);
    // Both requests used the same connection.
    assert!(handshakes.try_recv().is_err());
}

#[tokio::test]
async fn tls12() {
    let _serial = SERIAL.lock().await;
    let (port, mut handshakes) = spawn_tls_echo_server(server_config(&[&rustls::version::TLS12], false)).await;

    let mut client = HttpClient::new_with_tls(&TCP, &LOOPBACK_DNS, tls_config(TlsVersion::Tls1_2, CA, None));
    post_over_tls(&mut client, &format!("https://localhost:{port}"), b"PING").await;

    let accepted = handshakes.recv().await.unwrap().unwrap();
    assert_eq!(accepted.version, Some(ProtocolVersion::TLSv1_2));
}

#[tokio::test]
async fn request_api() {
    let _serial = SERIAL.lock().await;
    let (port, _handshakes) = spawn_tls_echo_server(server_config(&[&rustls::version::TLS13], false)).await;

    let mut client = HttpClient::new_with_tls(&TCP, &LOOPBACK_DNS, tls_config(TlsVersion::Tls1_2, CA, None));
    let url = format!("https://localhost:{port}/echo");
    let mut rx_buf = [0; 4096];
    let mut request = client
        .request(Method::PUT, &url)
        .await
        .unwrap()
        .body(b"PONG".as_slice())
        .content_type(ContentType::TextPlain);
    let response = request.send(&mut rx_buf).await.unwrap();
    assert_eq!(response.body().read_to_end().await.unwrap(), b"PONG");
}

#[tokio::test]
async fn body_larger_than_tls_records() {
    let _serial = SERIAL.lock().await;
    let (port, _handshakes) = spawn_tls_echo_server(server_config(&[&rustls::version::TLS13], false)).await;

    // Several times the 16 KiB maximum TLS record size, in both directions.
    let body: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let mut client = HttpClient::new_with_tls(&TCP, &LOOPBACK_DNS, tls_config(TlsVersion::Tls1_2, CA, None));
    post_over_tls(&mut client, &format!("https://localhost:{port}"), &body).await;
}

#[tokio::test]
async fn client_certificate() {
    let _serial = SERIAL.lock().await;
    let (port, mut handshakes) = spawn_tls_echo_server(server_config(&[&rustls::version::TLS13], true)).await;

    let mut client = HttpClient::new_with_tls(
        &TCP,
        &LOOPBACK_DNS,
        tls_config(TlsVersion::Tls1_2, CA, Some(client_credentials())),
    );
    post_over_tls(&mut client, &format!("https://localhost:{port}"), b"PING").await;

    let accepted = handshakes.recv().await.unwrap().unwrap();
    assert_eq!(accepted.client_certs, 1);
}

#[tokio::test]
async fn client_certificate_tls12() {
    let _serial = SERIAL.lock().await;
    let (port, mut handshakes) = spawn_tls_echo_server(server_config(&[&rustls::version::TLS12], true)).await;

    let mut client = HttpClient::new_with_tls(
        &TCP,
        &LOOPBACK_DNS,
        tls_config(TlsVersion::Tls1_2, CA, Some(client_credentials())),
    );
    post_over_tls(&mut client, &format!("https://localhost:{port}"), b"PING").await;

    let accepted = handshakes.recv().await.unwrap().unwrap();
    assert_eq!(accepted.version, Some(ProtocolVersion::TLSv1_2));
    assert_eq!(accepted.client_certs, 1);
}

#[tokio::test]
async fn missing_client_certificate_is_rejected() {
    let _serial = SERIAL.lock().await;
    let (port, mut handshakes) = spawn_tls_echo_server(server_config(&[&rustls::version::TLS13], true)).await;

    let mut client = HttpClient::new_with_tls(&TCP, &LOOPBACK_DNS, tls_config(TlsVersion::Tls1_2, CA, None));
    let url = format!("https://localhost:{port}");
    // In TLS 1.3 the client finishes its handshake before the server checks its certificate, so
    // the rejection can surface on the first request instead.
    if let Ok(mut resource) = client.resource(&url).await {
        let mut rx_buf = [0; 4096];
        let result = resource.post("/").body(b"PING".as_slice()).send(&mut rx_buf).await;
        assert!(result.is_err(), "the server answered a client without a certificate");
    }
    assert!(handshakes.recv().await.unwrap().is_err());
}

#[tokio::test]
async fn min_version_tls13_refuses_tls12_server() {
    let _serial = SERIAL.lock().await;
    let (port, mut handshakes) = spawn_tls_echo_server(server_config(&[&rustls::version::TLS12], false)).await;

    let mut client = HttpClient::new_with_tls(&TCP, &LOOPBACK_DNS, tls_config(TlsVersion::Tls1_3, CA, None));
    expect_tls_error(&mut client, &format!("https://localhost:{port}")).await;
    assert!(handshakes.recv().await.unwrap().is_err());
}

#[tokio::test]
async fn untrusted_server_certificate_is_rejected() {
    let _serial = SERIAL.lock().await;
    let (port, _handshakes) = spawn_tls_echo_server(server_config(&[&rustls::version::TLS13], false)).await;

    let mut client = HttpClient::new_with_tls(&TCP, &LOOPBACK_DNS, tls_config(TlsVersion::Tls1_2, CLIENT_CA, None));
    expect_tls_error(&mut client, &format!("https://localhost:{port}")).await;
}

#[tokio::test]
async fn hostname_mismatch_is_rejected() {
    let _serial = SERIAL.lock().await;
    let (port, _handshakes) = spawn_tls_echo_server(server_config(&[&rustls::version::TLS13], false)).await;

    // The loopback DNS resolves every name to 127.0.0.1, but the certificate is for localhost only.
    let mut client = HttpClient::new_with_tls(&TCP, &LOOPBACK_DNS, tls_config(TlsVersion::Tls1_2, CA, None));
    expect_tls_error(&mut client, &format!("https://other.example:{port}")).await;
}

#[tokio::test]
async fn plain_http_with_tls_config() {
    let _serial = SERIAL.lock().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(serve_echo(listener));

    let mut client = HttpClient::new_with_tls(&TCP, &LOOPBACK_DNS, tls_config(TlsVersion::Tls1_2, CA, None));
    post_over_tls(&mut client, &format!("http://localhost:{port}"), b"PING").await;
}
