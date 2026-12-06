//! `ReqwestHttpClient` against a local socket server: redirects come back
//! as they are, the deadline and size cap hold over the whole body, and
//! private networks are refused unless allowed.
#![cfg(feature = "reqwest")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits, ReqwestHttpClient};

struct Server {
    port: u16,
    connections: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<String>>>,
}

/// Answers every connection by writing `parts` in order, flushing each; a
/// part of `None` holds the connection open without writing, and after the
/// last part the connection closes.
async fn serve(parts: Vec<Option<&'static [u8]>>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let (counted, recorded) = (Arc::clone(&connections), Arc::clone(&requests));
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            counted.fetch_add(1, Ordering::SeqCst);
            let recorded = Arc::clone(&recorded);
            let parts = parts.clone();
            tokio::spawn(async move {
                let request = read_request(&mut socket).await;
                recorded.lock().await.push(request);
                for part in parts {
                    match part {
                        Some(bytes) => {
                            socket.write_all(bytes).await.unwrap();
                            socket.flush().await.unwrap();
                        }
                        None => std::future::pending::<()>().await,
                    }
                }
            });
        }
    });
    Server {
        port,
        connections,
        requests,
    }
}

async fn read_request(socket: &mut tokio::net::TcpStream) -> String {
    let mut received = Vec::new();
    let mut buffer = [0_u8; 1024];
    loop {
        let read = socket.read(&mut buffer).await.unwrap();
        received.extend_from_slice(&buffer[..read]);
        let text = String::from_utf8_lossy(&received).to_string();
        if let Some(end) = text.find("\r\n\r\n") {
            let length = text
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .map(|value| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if received.len() >= end + 4 + length || read == 0 {
                return text;
            }
        }
        if read == 0 {
            return text;
        }
    }
}

fn limits() -> HttpLimits {
    HttpLimits::new(Duration::from_secs(5), 1024)
}

fn get(url: String) -> http::Request<Bytes> {
    http::Request::get(url).body(Bytes::new()).unwrap()
}

fn local() -> ReqwestHttpClient {
    ReqwestHttpClient::builder()
        .allow_private_network(true)
        .build()
        .unwrap()
}

#[tokio::test]
async fn sends_the_request_and_returns_the_whole_response() {
    let server = serve(vec![Some(
        b"HTTP/1.1 201 Created\r\nX-Answer: yes\r\nContent-Length: 5\r\n\r\nhello",
    )])
    .await;
    let request = http::Request::post(format!("http://127.0.0.1:{}/token", server.port))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Bytes::from_static(b"grant_type=client_credentials"))
        .unwrap();

    let response = local().send(request, limits()).await.unwrap();

    assert_eq!(response.status(), 201);
    assert_eq!(response.headers()["x-answer"], "yes");
    assert_eq!(response.body().as_ref(), b"hello");
    let requests = server.requests.lock().await;
    let sent = requests.first().unwrap();
    assert!(sent.starts_with("POST /token HTTP/1.1\r\n"), "{sent}");
    assert!(
        sent.contains("content-type: application/x-www-form-urlencoded"),
        "{sent}"
    );
    assert!(sent.ends_with("grant_type=client_credentials"), "{sent}");
}

#[tokio::test]
async fn returns_a_redirect_without_following_it() {
    let server = serve(vec![Some(
        b"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n",
    )])
    .await;

    let response = local()
        .send(
            get(format!("http://127.0.0.1:{}/start", server.port)),
            limits(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), 302);
    assert_eq!(response.headers()["location"], "/elsewhere");
    assert_eq!(server.requests.lock().await.len(), 1);
}

#[tokio::test]
async fn times_out_when_the_body_stalls() {
    let server = serve(vec![
        Some(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab"),
        None,
    ])
    .await;
    let limits = HttpLimits::new(Duration::from_millis(200), 1024);

    let error = local()
        .send(get(format!("http://127.0.0.1:{}/", server.port)), limits)
        .await
        .unwrap_err();

    assert!(matches!(error, HttpError::Timeout), "{error:?}");
}

#[tokio::test]
async fn times_out_when_no_response_comes() {
    let server = serve(vec![None]).await;
    let limits = HttpLimits::new(Duration::from_millis(200), 1024);

    let error = local()
        .send(get(format!("http://127.0.0.1:{}/", server.port)), limits)
        .await
        .unwrap_err();

    assert!(matches!(error, HttpError::Timeout), "{error:?}");
}

#[tokio::test]
async fn refuses_a_body_whose_length_passes_the_limit() {
    let server = serve(vec![Some(
        b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello world",
    )])
    .await;
    let limits = HttpLimits::new(Duration::from_secs(5), 10);

    let error = local()
        .send(get(format!("http://127.0.0.1:{}/", server.port)), limits)
        .await
        .unwrap_err();

    assert!(
        matches!(error, HttpError::ResponseTooLarge { limit: 10 }),
        "{error:?}"
    );
}

#[tokio::test]
async fn refuses_a_body_without_a_length_once_it_passes_the_limit() {
    let server = serve(vec![
        Some(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nhello \r\n"),
        Some(b"5\r\nworld\r\n0\r\n\r\n"),
    ])
    .await;
    let limits = HttpLimits::new(Duration::from_secs(5), 10);

    let error = local()
        .send(get(format!("http://127.0.0.1:{}/", server.port)), limits)
        .await
        .unwrap_err();

    assert!(
        matches!(error, HttpError::ResponseTooLarge { limit: 10 }),
        "{error:?}"
    );
}

#[tokio::test]
async fn reads_a_chunked_body_within_the_limit() {
    let server = serve(vec![
        Some(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nhello \r\n"),
        Some(b"5\r\nworld\r\n0\r\n\r\n"),
    ])
    .await;

    let response = local()
        .send(get(format!("http://127.0.0.1:{}/", server.port)), limits())
        .await
        .unwrap();

    assert_eq!(response.body().as_ref(), b"hello world");
}

#[tokio::test]
async fn refuses_a_private_address_literal_without_connecting() {
    let server = serve(vec![Some(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")]).await;
    let client = ReqwestHttpClient::new().unwrap();

    for url in [
        format!("http://127.0.0.1:{}/", server.port),
        format!("http://[::1]:{}/", server.port),
        format!("http://[::ffff:127.0.0.1]:{}/", server.port),
    ] {
        let error = client.send(get(url.clone()), limits()).await.unwrap_err();
        assert!(
            matches!(error, HttpError::Refused { .. }),
            "{url}: {error:?}"
        );
    }

    assert_eq!(server.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn refuses_a_private_address_in_any_form_the_url_parser_normalises() {
    let server = serve(vec![Some(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")]).await;
    let client = ReqwestHttpClient::new().unwrap();

    for host in [
        "2130706433",
        "0x7f000001",
        "0x7f.0.0.1",
        "017700000001",
        "0177.0.0.1",
        "127.1",
        "127.0.1",
        "127.0.0.1.",
        "[0:0:0:0:0:0:0:1]",
        "[::ffff:7f00:1]",
        "[0::1]",
    ] {
        let url = format!("http://{host}:{}/", server.port);
        let error = client.send(get(url.clone()), limits()).await.unwrap_err();
        assert!(
            matches!(error, HttpError::Refused { .. }),
            "{url}: {error:?}"
        );
    }

    assert_eq!(server.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn refuses_a_name_that_resolves_only_to_private_addresses() {
    let server = serve(vec![Some(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")]).await;

    let error = ReqwestHttpClient::new()
        .unwrap()
        .send(get(format!("http://localhost:{}/", server.port)), limits())
        .await
        .unwrap_err();

    match error {
        HttpError::Refused { reason } => {
            assert_eq!(reason, "localhost resolves to no public address");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(server.connections.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn reaches_a_private_name_when_private_networks_are_allowed() {
    let server = serve(vec![Some(b"HTTP/1.1 204 No Content\r\n\r\n")]).await;

    let response = local()
        .send(get(format!("http://localhost:{}/", server.port)), limits())
        .await
        .unwrap();

    assert_eq!(response.status(), 204);
}

#[tokio::test]
async fn reports_a_connection_closed_without_an_answer_as_a_transport_failure() {
    let server = serve(vec![]).await;

    let error = local()
        .send(get(format!("http://127.0.0.1:{}/", server.port)), limits())
        .await
        .unwrap_err();

    assert!(matches!(error, HttpError::Transport(_)), "{error:?}");
}

#[tokio::test]
async fn reports_a_request_it_cannot_build_as_a_transport_failure() {
    let request = http::Request::get("/relative").body(Bytes::new()).unwrap();

    let error = local().send(request, limits()).await.unwrap_err();

    assert!(matches!(error, HttpError::Transport(_)), "{error:?}");
}
