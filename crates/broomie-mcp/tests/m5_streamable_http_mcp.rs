#![allow(clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use broomie_core::{CoreBackend, MockCoreBackend};
use broomie_mcp::{
    MCP_PROTOCOL_VERSION, MCP_SESSION_ID_HEADER, StreamableHttpConfig, TOOL_LIST_POLICY_ENVELOPES,
    bind_streamable_http_listener, serve_streamable_http_on_listener,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

struct HttpRawResponse {
    status_line: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpRawResponse {
    fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k == &lower)
            .map(|(_, v)| v.as_str())
    }
}

async fn send_raw_http(addr: SocketAddr, req_bytes: &[u8]) -> HttpRawResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(req_bytes).await.expect("write request");
    stream.flush().await.expect("flush");

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut chunk))
            .await
            .expect("read timeout");
        // A reset after the server finished writing is indistinguishable from EOF here, so treat
        // it as "headers ended": re-scan what we already have instead of unwrapping.
        let Ok(n) = n else {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            panic!("connection reset before HTTP headers completed");
        };
        assert!(n > 0, "EOF before HTTP headers completed");
        raw.extend_from_slice(&chunk[..n]);
    };

    let head_str = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().expect("status line").to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }

    let content_len = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse::<usize>().ok());

    let mut body_bytes = raw[header_end + 4..].to_vec();
    if let Some(len) = content_len {
        while body_bytes.len() < len {
            let read = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut chunk))
                .await
                .expect("body timeout");
            match read {
                Ok(0) => break,
                Ok(n) => body_bytes.extend_from_slice(&chunk[..n]),
                // The server sends `Connection: close` and may reset the socket once the
                // response is written; macOS surfaces that as ECONNRESET on the final read.
                // Stop only when the declared body is still incomplete.
                Err(_) => break,
            }
        }
        body_bytes.truncate(len);
    } else {
        while let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(250), stream.read(&mut chunk)).await
        {
            if n == 0 {
                break;
            }
            body_bytes.extend_from_slice(&chunk[..n]);
        }
    }

    HttpRawResponse {
        status_line,
        headers,
        body: String::from_utf8_lossy(&body_bytes).to_string(),
    }
}

fn post_mcp_bytes(
    host: &str,
    token: Option<&str>,
    origin: Option<&str>,
    session_id: Option<&str>,
    accept: &str,
    body: &str,
) -> Vec<u8> {
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nAccept: {accept}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(tok) = token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if let Some(orig) = origin {
        req.push_str(&format!("Origin: {orig}\r\n"));
    }
    if let Some(sid) = session_id {
        req.push_str(&format!("{MCP_SESSION_ID_HEADER}: {sid}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    req.into_bytes()
}

#[test]
fn streamable_http_refuses_startup_when_bearer_token_unset_or_empty() {
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let unset_err = StreamableHttpConfig::from_env(
        bind,
        "BROOMIE_TEST_MISSING_MCP_BEARER_TOKEN_12345",
        Vec::new(),
    );
    assert!(unset_err.is_err(), "unset env var must fail closed");

    let empty_err = StreamableHttpConfig::with_token(bind, "   ", Vec::new());
    assert!(empty_err.is_err(), "empty bearer token must fail closed");

    let wildcard_origin =
        StreamableHttpConfig::with_token(bind, "secret-token", vec!["*".to_string()]);
    assert!(wildcard_origin.is_err(), "wildcard origin must fail closed");
}

#[tokio::test]
async fn streamable_http_enforces_auth_origin_host_body_cap_and_full_mcp_lifecycle() {
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut config = StreamableHttpConfig::with_token(
        bind,
        "super-secret-streamable-token-999",
        vec!["https://trusted.local:8443".to_string()],
    )
    .expect("config");
    config.max_body_bytes = 4096;

    let listener = bind_streamable_http_listener(&config)
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("local addr");
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let shutdown = CancellationToken::new();

    let server_handle = tokio::spawn(serve_streamable_http_on_listener(
        listener,
        backend,
        config,
        shutdown.clone(),
    ));

    // 1. GET /healthz -> 200 OK JSON.
    let healthz = send_raw_http(
        addr,
        b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(healthz.status_line, "HTTP/1.1 200 OK");
    let health_json: Value = serde_json::from_str(&healthz.body).expect("health json");
    assert_eq!(health_json["status"], "ok");

    // 2. Missing or wrong Bearer token -> 401 Unauthorized.
    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": { "name": "test-client", "version": "1.0" }
        }
    })
    .to_string();

    let unauth = send_raw_http(
        addr,
        &post_mcp_bytes(
            "127.0.0.1",
            None,
            None,
            None,
            "application/json",
            &init_body,
        ),
    )
    .await;
    assert_eq!(unauth.status_line, "HTTP/1.1 401 Unauthorized");
    assert!(unauth.header("www-authenticate").is_some());

    let wrong_tok = send_raw_http(
        addr,
        &post_mcp_bytes(
            "127.0.0.1",
            Some("wrong-token"),
            None,
            None,
            "application/json",
            &init_body,
        ),
    )
    .await;
    assert_eq!(wrong_tok.status_line, "HTTP/1.1 401 Unauthorized");

    // 3. Disallowed Origin / Host -> 403 Forbidden (DNS-rebinding protection).
    let bad_origin = send_raw_http(
        addr,
        &post_mcp_bytes(
            "127.0.0.1",
            Some("super-secret-streamable-token-999"),
            Some("https://evil.example"),
            None,
            "application/json",
            &init_body,
        ),
    )
    .await;
    assert_eq!(bad_origin.status_line, "HTTP/1.1 403 Forbidden");

    let bad_host = send_raw_http(
        addr,
        &post_mcp_bytes(
            "evil.example:8787",
            Some("super-secret-streamable-token-999"),
            None,
            None,
            "application/json",
            &init_body,
        ),
    )
    .await;
    assert_eq!(bad_host.status_line, "HTTP/1.1 403 Forbidden");

    // 4. Oversized body (> max_body_bytes) -> 413 Payload Too Large.
    let huge_body = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\",\"pad\":\"{}\"}}",
        "a".repeat(5000)
    );
    let too_big = send_raw_http(
        addr,
        &post_mcp_bytes(
            "127.0.0.1",
            Some("super-secret-streamable-token-999"),
            Some("https://trusted.local:8443"),
            None,
            "application/json",
            &huge_body,
        ),
    )
    .await;
    assert_eq!(too_big.status_line, "HTTP/1.1 413 Payload Too Large");

    // 5. Valid initialize with allowed Origin + valid Bearer token -> 200 OK + Mcp-Session-Id.
    let init_resp = send_raw_http(
        addr,
        &post_mcp_bytes(
            "127.0.0.1",
            Some("super-secret-streamable-token-999"),
            Some("https://trusted.local:8443"),
            None,
            "application/json, text/event-stream",
            &init_body,
        ),
    )
    .await;
    assert_eq!(init_resp.status_line, "HTTP/1.1 200 OK");
    let session_id = init_resp
        .header("mcp-session-id")
        .expect("Mcp-Session-Id header")
        .to_string();
    assert_eq!(session_id.len(), 64);
    let init_json: Value = serde_json::from_str(&init_resp.body).expect("init json");
    assert_eq!(init_json["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);

    // 6. notifications/initialized -> 202 Accepted.
    let notif_body = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    })
    .to_string();
    let notif_resp = send_raw_http(
        addr,
        &post_mcp_bytes(
            "localhost",
            Some("super-secret-streamable-token-999"),
            Some("https://trusted.local:8443"),
            Some(&session_id),
            "application/json",
            &notif_body,
        ),
    )
    .await;
    assert_eq!(notif_resp.status_line, "HTTP/1.1 202 Accepted");

    // 7. tools/list -> 60 canonical tools including broomie_list_policy_envelopes.
    let list_body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list"
    })
    .to_string();
    let list_resp = send_raw_http(
        addr,
        &post_mcp_bytes(
            "127.0.0.1",
            Some("super-secret-streamable-token-999"),
            None,
            Some(&session_id),
            "application/json",
            &list_body,
        ),
    )
    .await;
    assert_eq!(list_resp.status_line, "HTTP/1.1 200 OK");
    let list_json: Value = serde_json::from_str(&list_resp.body).expect("list json");
    let tools = list_json["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert_eq!(tools.len(), 60);
    assert!(tools.iter().any(
        |t| t["name"] == TOOL_LIST_POLICY_ENVELOPES && t["annotations"]["readOnlyHint"] == true
    ));

    // 8. tools/call broomie_list_policy_envelopes over SSE (Accept: text/event-stream).
    let call_body = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": TOOL_LIST_POLICY_ENVELOPES,
            "arguments": {}
        }
    })
    .to_string();
    let sse_resp = send_raw_http(
        addr,
        &post_mcp_bytes(
            "127.0.0.1",
            Some("super-secret-streamable-token-999"),
            None,
            Some(&session_id),
            "text/event-stream",
            &call_body,
        ),
    )
    .await;
    assert_eq!(sse_resp.status_line, "HTTP/1.1 200 OK");
    assert_eq!(sse_resp.header("content-type"), Some("text/event-stream"));
    let data_line = sse_resp
        .body
        .lines()
        .find_map(|l| l.strip_prefix("data: "))
        .expect("SSE data line");
    let call_json: Value = serde_json::from_str(data_line).expect("SSE json payload");
    assert_eq!(call_json["id"], 3);
    assert_eq!(
        call_json["result"]["structuredContent"]["default_mode"],
        "propose_and_notify"
    );

    // 9. GET /mcp opens SSE stream with `: connected`.
    let mut sse_stream = TcpStream::connect(addr).await.expect("connect GET /mcp");
    let get_req = format!(
        "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer super-secret-streamable-token-999\r\nAccept: text/event-stream\r\n{MCP_SESSION_ID_HEADER}: {session_id}\r\n\r\n"
    );
    sse_stream
        .write_all(get_req.as_bytes())
        .await
        .expect("write GET /mcp");
    let mut sse_buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(2), sse_stream.read(&mut sse_buf))
        .await
        .expect("SSE head timeout")
        .expect("SSE read");
    let sse_head = String::from_utf8_lossy(&sse_buf[..n]);
    assert!(sse_head.starts_with("HTTP/1.1 200 OK\r\n"), "{sse_head}");
    assert!(sse_head.contains("text/event-stream"), "{sse_head}");

    // 10. DELETE /mcp closes session -> subsequent POST returns 404 Not Found.
    let del_req = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer super-secret-streamable-token-999\r\n{MCP_SESSION_ID_HEADER}: {session_id}\r\nConnection: close\r\n\r\n"
    );
    let del_resp = send_raw_http(addr, del_req.as_bytes()).await;
    assert_eq!(del_resp.status_line, "HTTP/1.1 200 OK");

    let after_del = send_raw_http(
        addr,
        &post_mcp_bytes(
            "127.0.0.1",
            Some("super-secret-streamable-token-999"),
            None,
            Some(&session_id),
            "application/json",
            &list_body,
        ),
    )
    .await;
    assert_eq!(after_del.status_line, "HTTP/1.1 404 Not Found");

    shutdown.cancel();
    drop(server_handle.await);
}
