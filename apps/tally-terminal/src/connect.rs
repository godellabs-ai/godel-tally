//! Why a request never got an answer, in words an operator can act on.
//!
//! This is the one place that turns a transport error into text. The command line and the TUI
//! intro screen both show what it builds, so they cannot drift apart.

use std::{io::ErrorKind, path::Path};

use reqwest::Url;
use rustls::{CertificateError, Error as TlsError};

/// How long a whole request may take, and how long connecting alone may take.
pub(crate) const REQUEST_TIMEOUT_SECS: u64 = 30;
pub(crate) const CONNECT_TIMEOUT_SECS: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectKind {
    /// Nothing listens on that address and port.
    Refused,
    /// The host name does not resolve.
    Dns,
    /// There is no network route to the host.
    Unreachable,
    /// The certificate was not issued by a CA we trust (including self-signed).
    UntrustedCertificate,
    /// The certificate does not list the host name used in `--url`.
    WrongHostname,
    ExpiredCertificate,
    NotYetValidCertificate,
    /// Some other certificate problem (revoked, bad signature, wrong purpose, ...).
    BadCertificate,
    /// `https://` to a port that speaks plain HTTP.
    NotTls,
    /// `http://` to a port that expects TLS.
    NotHttp,
    /// The TCP connection was not established in time; nothing was sent.
    ConnectTimeout,
    /// The request was sent but no answer arrived in time; it may have been applied.
    Timeout,
    Other,
}

/// A request that failed before the server answered it.
#[derive(Debug)]
pub(crate) struct ConnectFailure {
    pub kind: ConnectKind,
    message: String,
}

impl std::fmt::Display for ConnectFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConnectFailure {}

impl ConnectFailure {
    #[cfg(test)]
    pub fn for_test(kind: ConnectKind, message: &str) -> Self {
        Self {
            kind,
            message: message.to_owned(),
        }
    }
}

/// What to try next, for the second line of the TUI intro screen's "Cannot reach" card.
pub(crate) fn tui_hint(error: &anyhow::Error) -> String {
    let cli = crate::client::cli_name();
    match error.downcast_ref::<ConnectFailure>().map(|f| f.kind) {
        Some(ConnectKind::UntrustedCertificate) => {
            format!("Trust the CA that issued it:  {cli} --ca-cert /path/to/ca.pem tui")
        }
        Some(ConnectKind::WrongHostname | ConnectKind::NotTls | ConnectKind::NotHttp) => {
            format!("Fix the address:  {cli} --url <address Tally is served at> tui")
        }
        Some(ConnectKind::ExpiredCertificate | ConnectKind::NotYetValidCertificate) => {
            "Renew the certificate on the server, then choose Try again".to_owned()
        }
        _ => format!(
            "Check the address and that Tally is running, then Try again  ·  {cli} --url https://host:port tui  ·  On this computer: {cli} start"
        ),
    }
}

/// What the error chain of a failed request shows.
#[derive(Default)]
struct Evidence<'a> {
    tls: Option<&'a TlsError>,
    io: Option<ErrorKind>,
    dns: bool,
    leaf: String,
}

fn visit<'a>(error: &'a (dyn std::error::Error + 'static), found: &mut Evidence<'a>) {
    if let Some(tls) = error.downcast_ref::<TlsError>() {
        found.tls.get_or_insert(tls);
    }
    let text = error.to_string();
    if text == "dns error"
        || text.contains("failed to lookup address")
        || text.contains("Name or service not known")
        || text.contains("No address associated")
        || text.contains("nodename nor servname")
        || text.contains("Temporary failure in name resolution")
    {
        found.dns = true;
    }
    if let Some(io) = error.downcast_ref::<std::io::Error>() {
        if io.kind() != ErrorKind::Other {
            found.io.get_or_insert(io.kind());
        }
        // `io::Error::source` skips the error it wraps, so look inside it explicitly.
        if let Some(inner) = io.get_ref() {
            visit(inner, found);
        }
    }
    if !text.is_empty() {
        found.leaf = text;
    }
    if let Some(source) = error.source() {
        visit(source, found);
    }
}

/// Names from a certificate's subject list, without rustls's `DnsName("...")` wrappers.
fn plain_names(presented: &[String]) -> Vec<String> {
    presented
        .iter()
        .map(|name| {
            name.split('"')
                .nth(1)
                .map_or_else(|| name.clone(), str::to_owned)
        })
        .take(6)
        .collect()
}

fn date(time: rustls::pki_types::UnixTime) -> String {
    i64::try_from(time.as_secs())
        .ok()
        .and_then(|secs| chrono::DateTime::from_timestamp(secs, 0))
        .map_or_else(
            || "an unknown date".to_owned(),
            |t| t.format("%Y-%m-%d").to_string(),
        )
}

/// The text for a certificate the TLS stack refused.
fn certificate_failure(
    detail: &CertificateError,
    url: &str,
    host: &str,
    ca: Option<&Path>,
) -> (ConnectKind, String) {
    match detail {
        // A CA with the same subject name as the real one fails the signature check instead.
        CertificateError::UnknownIssuer => (
            ConnectKind::UntrustedCertificate,
            match ca {
                Some(path) => format!(
                    "The TLS certificate presented by {url} was not issued by the CA in --ca-cert {}. Pass the CA that issued it (the certificate itself, if it is self-signed).",
                    path.display()
                ),
                None => format!(
                    "The TLS certificate presented by {url} is not trusted (unknown issuer or self-signed). If it was issued by a private CA, pass --ca-cert /path/to/ca.pem. A local install keeps its certificate at .local/tls/tally.crt in the Tally folder, or ~/.godel-tally/data/tls/tally.crt."
                ),
            },
        ),
        CertificateError::NotValidForName => (
            ConnectKind::WrongHostname,
            format!(
                "The TLS certificate presented by {url} is not valid for \"{host}\", the host name in --url. Use a name that is on the certificate."
            ),
        ),
        CertificateError::NotValidForNameContext { presented, .. } => (
            ConnectKind::WrongHostname,
            format!(
                "The TLS certificate presented by {url} is not valid for \"{host}\", the host name in --url. It is valid for: {}. Use one of those names in --url.",
                plain_names(presented).join(", ")
            ),
        ),
        CertificateError::Expired => (
            ConnectKind::ExpiredCertificate,
            format!(
                "The TLS certificate presented by {url} has expired. Renew it on the server; if it should still be valid, check this computer's clock."
            ),
        ),
        CertificateError::ExpiredContext { not_after, .. } => (
            ConnectKind::ExpiredCertificate,
            format!(
                "The TLS certificate presented by {url} expired on {}. Renew it on the server; if it should still be valid, check this computer's clock.",
                date(*not_after)
            ),
        ),
        CertificateError::NotValidYet => (
            ConnectKind::NotYetValidCertificate,
            format!(
                "The TLS certificate presented by {url} is not valid yet. Check this computer's clock and the certificate's start date."
            ),
        ),
        CertificateError::NotValidYetContext { not_before, .. } => (
            ConnectKind::NotYetValidCertificate,
            format!(
                "The TLS certificate presented by {url} is not valid until {}. Check this computer's clock and the certificate's start date.",
                date(*not_before)
            ),
        ),
        other => (
            ConnectKind::BadCertificate,
            format!(
                "The TLS certificate presented by {url} was rejected: {}.",
                format!("{other:?}").chars().take(120).collect::<String>()
            ),
        ),
    }
}

/// Classify a failed `send()` against `origin`. `ca` is the `--ca-cert` the user passed, if any.
pub(crate) fn classify(error: &reqwest::Error, origin: &Url, ca: Option<&Path>) -> ConnectFailure {
    let url = origin.origin().ascii_serialization();
    let host = origin.host_str().unwrap_or("the host").to_owned();
    let authority = url.split_once("://").map_or(url.as_str(), |(_, rest)| rest);
    let mut found = Evidence::default();
    visit(error, &mut found);
    let plain_http_hint = if loopback(origin) {
        format!(" If Tally runs without TLS there, use http://{authority} in --url.")
    } else {
        " Plain HTTP is only accepted for loopback addresses, so Tally must serve TLS here."
            .to_owned()
    };
    let (kind, message) = match found.tls {
        Some(TlsError::InvalidCertificate(detail)) => certificate_failure(
            match detail {
                CertificateError::BadSignature if ca.is_some() => &CertificateError::UnknownIssuer,
                other => other,
            },
            &url,
            &host,
            ca,
        ),
        Some(
            TlsError::InvalidMessage(_)
            | TlsError::InappropriateMessage { .. }
            | TlsError::InappropriateHandshakeMessage { .. },
        ) => (
            ConnectKind::NotTls,
            format!(
                "{url} did not answer with TLS; that port looks like plain HTTP.{plain_http_hint}"
            ),
        ),
        _ if found.dns => (
            ConnectKind::Dns,
            format!(
                "Cannot find the host \"{host}\" from --url {url}: the name does not resolve. Check the spelling and your network or DNS settings."
            ),
        ),
        _ if found.io == Some(ErrorKind::ConnectionRefused) => (
            ConnectKind::Refused,
            format!(
                "Nothing is listening at {url} (connection refused). Check the host and port in --url, and that Tally is running."
            ),
        ),
        _ if matches!(
            found.io,
            Some(ErrorKind::HostUnreachable | ErrorKind::NetworkUnreachable)
        ) =>
        {
            (
                ConnectKind::Unreachable,
                format!(
                    "There is no network route to {url}. Check that the host is up and that your network or VPN allows the connection."
                ),
            )
        }
        // A server that does not speak TLS (a database port, say) hangs up on the ClientHello.
        _ if origin.scheme() == "https"
            && (found.io == Some(ErrorKind::UnexpectedEof)
                || found.leaf.contains("handshake eof")) =>
        {
            (
                ConnectKind::NotTls,
                format!(
                    "{url} did not answer with TLS; it closed the connection during the handshake. Check the port in --url."
                ),
            )
        }
        _ if error.is_timeout() && error.is_connect() => (
            ConnectKind::ConnectTimeout,
            format!(
                "Timed out after {CONNECT_TIMEOUT_SECS} seconds connecting to {url}; nothing was sent. Check the address, and whether a firewall is dropping the connection."
            ),
        ),
        _ if error.is_timeout() => (
            ConnectKind::Timeout,
            format!(
                "No answer from {url} within the {REQUEST_TIMEOUT_SECS} second limit. A change you submitted may still have completed; check the current state before repeating it."
            ),
        ),
        _ if origin.scheme() == "http" && !error.is_connect() => (
            ConnectKind::NotHttp,
            format!(
                "{url} did not answer with HTTP; that port looks like it expects TLS. Use https://{authority} in --url."
            ),
        ),
        _ => (
            ConnectKind::Other,
            format!(
                "Could not reach {url}: {}. Check --url, the TLS certificate and your connection.",
                crate::client::terminal_text(found.leaf.trim_end_matches('.'), 160)
            ),
        ),
    };
    ConnectFailure { kind, message }
}

fn loopback(url: &Url) -> bool {
    url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    })
}

#[cfg(test)]
mod tests {
    use std::{net::SocketAddr, sync::Arc};

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;
    use crate::client::Api;

    struct Cert {
        pem: String,
        der: rustls::pki_types::CertificateDer<'static>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
    }

    /// Year, month, day.
    type Ymd = (i32, u8, u8);

    fn cert(names: &[&str], validity: Option<(Ymd, Ymd)>) -> Cert {
        cert_named(names, validity, "rcgen self signed cert")
    }

    fn cert_named(names: &[&str], validity: Option<(Ymd, Ymd)>, subject: &str) -> Cert {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(
            names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>(),
        )
        .unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, subject);
        if let Some(((y1, m1, d1), (y2, m2, d2))) = validity {
            params.not_before = rcgen::date_time_ymd(y1, m1, d1);
            params.not_after = rcgen::date_time_ymd(y2, m2, d2);
        }
        let cert = params.self_signed(&key).unwrap();
        Cert {
            pem: cert.pem(),
            der: cert.der().clone(),
            key: rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        }
    }

    /// A TLS server that completes handshakes and answers `{}` to whatever follows.
    async fn tls_server(cert: &Cert) -> SocketAddr {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der.clone()], cert.key.clone_key())
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut buffer = [0_u8; 4096];
                    let _ = tls.read(&mut buffer).await;
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}")
                        .await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        addr
    }

    /// A server that speaks plain HTTP (and so answers a TLS hello with garbage).
    async fn plain_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buffer = [0_u8; 4096];
                    let _ = stream.read(&mut buffer).await;
                    let _ = stream
                        .write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                        .await;
                });
            }
        });
        addr
    }

    async fn fail(url: &str, ca: Option<&Path>) -> ConnectFailure {
        let api = Api::new(crate::client::origin(url).unwrap(), ca).unwrap();
        let error = api.get("/api/v1/auth/status", &[]).await.unwrap_err();
        match error.downcast::<ConnectFailure>() {
            Ok(failure) => failure,
            Err(other) => panic!("not a connection failure: {other:?}"),
        }
    }

    fn write(dir: &tempfile::TempDir, name: &str, pem: &str) -> std::path::PathBuf {
        let path = dir.path().join(name);
        std::fs::write(&path, pem).unwrap();
        path
    }

    #[tokio::test]
    async fn a_closed_port_says_nothing_is_listening_and_names_the_url() {
        let port = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap().port()
        };
        let url = format!("https://127.0.0.1:{port}");
        let failure = fail(&url, None).await;
        assert_eq!(failure.kind, ConnectKind::Refused);
        let text = failure.to_string();
        assert!(text.contains("Nothing is listening"), "{text}");
        assert!(text.contains(&url), "{text}");
    }

    #[tokio::test]
    async fn a_name_that_does_not_resolve_names_the_host() {
        let failure = fail("https://no-such-host.invalid:2467", None).await;
        assert_eq!(failure.kind, ConnectKind::Dns, "{failure}");
        let text = failure.to_string();
        assert!(text.contains("no-such-host.invalid"), "{text}");
        assert!(text.contains("https://no-such-host.invalid:2467"), "{text}");
    }

    #[tokio::test]
    async fn a_self_signed_certificate_says_to_pass_ca_cert() {
        let server = cert(&["localhost"], None);
        let addr = tls_server(&server).await;
        let url = format!("https://127.0.0.1:{}", addr.port());
        let failure = fail(&url, None).await;
        assert_eq!(failure.kind, ConnectKind::UntrustedCertificate, "{failure}");
        let text = failure.to_string();
        assert!(text.contains("--ca-cert /path/to/ca.pem"), "{text}");
        assert!(text.contains(&url), "{text}");
    }

    #[tokio::test]
    async fn a_ca_that_did_not_issue_the_certificate_names_the_ca_file() {
        // Once with a different subject name (unknown issuer) and once with the same one, which
        // rustls reports as a bad signature instead.
        for other_subject in ["Some other CA", "rcgen self signed cert"] {
            wrong_ca_names_the_file(other_subject).await;
        }
    }

    async fn wrong_ca_names_the_file(other_subject: &str) {
        let server = cert(&["127.0.0.1"], None);
        let other = cert_named(&["127.0.0.1"], None, other_subject);
        let addr = tls_server(&server).await;
        let dir = tempfile::tempdir().unwrap();
        let ca = write(&dir, "other-ca.pem", &other.pem);
        let url = format!("https://127.0.0.1:{}", addr.port());
        let failure = fail(&url, Some(&ca)).await;
        assert_eq!(failure.kind, ConnectKind::UntrustedCertificate, "{failure}");
        let text = failure.to_string();
        assert!(
            text.contains(&format!("--ca-cert {}", ca.display())),
            "{text}"
        );
        assert!(text.contains(&url), "{text}");
    }

    #[tokio::test]
    async fn a_certificate_for_another_name_names_both_hostnames() {
        let server = cert(&["other.example"], None);
        let addr = tls_server(&server).await;
        let dir = tempfile::tempdir().unwrap();
        let ca = write(&dir, "ca.pem", &server.pem);
        let url = format!("https://127.0.0.1:{}", addr.port());
        let failure = fail(&url, Some(&ca)).await;
        assert_eq!(failure.kind, ConnectKind::WrongHostname, "{failure}");
        let text = failure.to_string();
        assert!(
            text.contains("\"127.0.0.1\""),
            "the name --url used: {text}"
        );
        assert!(
            text.contains("other.example"),
            "the name on the certificate: {text}"
        );
        assert!(text.contains(&url), "{text}");
    }

    #[tokio::test]
    async fn an_expired_certificate_says_so_with_its_end_date() {
        let server = cert(&["127.0.0.1"], Some(((2020, 1, 1), (2020, 2, 1))));
        let addr = tls_server(&server).await;
        let dir = tempfile::tempdir().unwrap();
        let ca = write(&dir, "ca.pem", &server.pem);
        let url = format!("https://127.0.0.1:{}", addr.port());
        let failure = fail(&url, Some(&ca)).await;
        assert_eq!(failure.kind, ConnectKind::ExpiredCertificate, "{failure}");
        let text = failure.to_string();
        assert!(text.contains("expired on 2020-02-01"), "{text}");
        assert!(text.contains(&url), "{text}");
    }

    #[tokio::test]
    async fn plain_http_to_a_tls_port_is_a_protocol_mismatch() {
        let server = cert(&["127.0.0.1"], None);
        let addr = tls_server(&server).await;
        let url = format!("http://127.0.0.1:{}", addr.port());
        let failure = fail(&url, None).await;
        assert_eq!(failure.kind, ConnectKind::NotHttp, "{failure}");
        let text = failure.to_string();
        assert!(text.contains("expects TLS"), "{text}");
        assert!(
            text.contains(&url) && text.contains("https://127.0.0.1"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn tls_to_a_plain_http_port_is_a_protocol_mismatch() {
        let addr = plain_server().await;
        let url = format!("https://127.0.0.1:{}", addr.port());
        let failure = fail(&url, None).await;
        assert_eq!(failure.kind, ConnectKind::NotTls, "{failure}");
        let text = failure.to_string();
        assert!(text.contains("plain HTTP"), "{text}");
        assert!(text.contains(&url), "{text}");
        assert!(
            text.contains(&format!("http://127.0.0.1:{}", addr.port())),
            "{text}"
        );
    }

    #[test]
    fn hints_use_the_installed_command_name() {
        let cli = crate::client::cli_name();
        let untrusted: anyhow::Error = ConnectFailure {
            kind: ConnectKind::UntrustedCertificate,
            message: String::new(),
        }
        .into();
        let hint = tui_hint(&untrusted);
        assert!(hint.contains("--ca-cert") && hint.contains(cli), "{hint}");
        let other = tui_hint(&anyhow::anyhow!("HTTP 500"));
        assert!(other.contains("--url") && other.contains(cli), "{other}");
    }
}
