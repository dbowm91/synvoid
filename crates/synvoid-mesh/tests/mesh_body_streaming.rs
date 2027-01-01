//! Bounded body streaming for mesh forwarding (Phase 04).
//!
//! The helpers copy request/response bodies incrementally with the same
//! framing bytes the backend produced, so response transforms and framing are
//! preserved while memory stays bounded per stream.

use std::time::Duration;

use synvoid_mesh::transport_peer::{
    stream_chunked_http_body, stream_close_delimited_http_body, stream_fixed_http_body,
    HttpResponseFramingError,
};
use tokio::io::AsyncWriteExt;

const IDLE: Duration = Duration::from_secs(5);
const TOTAL: Duration = Duration::from_secs(30);

#[tokio::test]
async fn fixed_body_over_64_kib_streams_whole_payload() {
    let body = vec![b'x'; 100 * 1024];
    let body_for_writer = body.clone();
    let (mut client, server) = tokio::io::duplex(8 * 1024);

    let writer = tokio::spawn(async move {
        client.write_all(&body_for_writer).await.unwrap();
        client.shutdown().await.unwrap();
    });

    let mut out = Vec::new();
    let written = stream_fixed_http_body(
        server,
        Vec::new(),
        body.len(),
        &mut out,
        IDLE,
        TOTAL,
        body.len(),
    )
    .await
    .unwrap();
    writer.await.unwrap();

    assert_eq!(written, body.len());
    assert_eq!(out, body);
}

#[tokio::test]
async fn fixed_body_cap_is_enforced_before_copying() {
    let (mut client, server) = tokio::io::duplex(1024);
    let mut out = Vec::new();
    let error = stream_fixed_http_body(server, Vec::new(), 2048, &mut out, IDLE, TOTAL, 1024)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        HttpResponseFramingError::BodyTooLarge { limit: 1024, .. }
    ));
    assert!(out.is_empty());
    let _ = client.shutdown().await;
}

#[tokio::test]
async fn chunked_body_preserves_framing_and_trailers() {
    let wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: yes\r\n\r\n";
    let wire_vec = wire.to_vec();
    let (mut client, server) = tokio::io::duplex(1024);
    let writer = tokio::spawn(async move {
        client.write_all(&wire_vec).await.unwrap();
        client.shutdown().await.unwrap();
    });

    let mut out = Vec::new();
    let written = stream_chunked_http_body(
        server,
        Vec::new(),
        &mut out,
        IDLE,
        TOTAL,
        wire.len(),
        wire.len(),
    )
    .await
    .unwrap();
    writer.await.unwrap();

    assert_eq!(written, wire.len());
    assert_eq!(out, wire);
}

#[tokio::test]
async fn chunked_body_with_coalesced_prefix_is_not_duplicated() {
    let wire = b"4\r\nbody\r\n0\r\n\r\n";
    let prefix = wire[..10].to_vec();
    let rest = wire[10..].to_vec();
    let (mut client, server) = tokio::io::duplex(1024);
    let writer = tokio::spawn(async move {
        client.write_all(&rest).await.unwrap();
        client.shutdown().await.unwrap();
    });

    let mut out = Vec::new();
    stream_chunked_http_body(
        server,
        prefix,
        &mut out,
        IDLE,
        TOTAL,
        wire.len(),
        wire.len(),
    )
    .await
    .unwrap();
    writer.await.unwrap();

    assert_eq!(out, wire);
}

#[tokio::test]
async fn chunked_body_exceeding_cap_fails_closed() {
    let wire = b"5\r\nhello\r\n0\r\n\r\n";
    let wire_vec = wire.to_vec();
    let (mut client, server) = tokio::io::duplex(1024);
    let writer = tokio::spawn(async move {
        let _ = client.write_all(&wire_vec).await;
        let _ = client.shutdown().await;
    });

    let mut out = Vec::new();
    let error = stream_chunked_http_body(server, Vec::new(), &mut out, IDLE, TOTAL, 8, 64)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        HttpResponseFramingError::BodyTooLarge { limit: 8, .. }
    ));
    let _ = writer.await;
}

#[tokio::test]
async fn close_delimited_body_streams_until_eof() {
    let body = b"close-delimited payload".to_vec();
    let body_for_writer = body.clone();
    let (mut client, server) = tokio::io::duplex(1024);
    let writer = tokio::spawn(async move {
        client.write_all(&body_for_writer).await.unwrap();
        client.shutdown().await.unwrap();
    });

    let mut out = Vec::new();
    let written = stream_close_delimited_http_body(server, Vec::new(), &mut out, IDLE, TOTAL, 1024)
        .await
        .unwrap();
    writer.await.unwrap();

    assert_eq!(written, body.len());
    assert_eq!(out, body);
}

#[tokio::test]
async fn short_first_origin_chunk_reaches_reader_before_origin_closes() {
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};
    for chunked in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut origin = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (relay, _) = listener.accept().await.unwrap();
        let (mut edge, mut egress) = tokio::io::duplex(64);
        let first: &[u8] = if chunked { b"5\r\nhe" } else { b"he" };
        let last: &[u8] = if chunked { b"llo\r\n0\r\n\r\n" } else { b"llo" };
        let task = tokio::spawn(async move {
            if chunked {
                stream_chunked_http_body(relay, Vec::new(), &mut egress, IDLE, TOTAL, 64, 64).await
            } else {
                stream_fixed_http_body(relay, Vec::new(), 5, &mut egress, IDLE, TOTAL, 64).await
            }
        });
        origin.write_all(first).await.unwrap();
        let mut got = vec![0; first.len()];
        tokio::time::timeout(Duration::from_secs(2), edge.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, first);
        // No final bytes were sent until the edge acknowledged the first chunk.
        assert!(!task.is_finished());
        origin.write_all(last).await.unwrap();
        edge.read_to_end(&mut got).await.unwrap();
        assert_eq!(&got[first.len()..], last);
        assert_eq!(task.await.unwrap().unwrap(), first.len() + last.len());
    }
}

#[tokio::test]
async fn stalled_egress_is_bounded_by_write_deadline() {
    for mode in 0..3 {
        let (mut writer, _not_reading) = tokio::io::duplex(1);
        let wire: &[u8] = if mode == 1 {
            b"5\r\nhello\r\n0\r\n\r\n"
        } else {
            b"hello"
        };
        let timeout = Duration::from_millis(100);
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            match mode {
                0 => {
                    stream_fixed_http_body(wire, Vec::new(), 5, &mut writer, IDLE, timeout, 64)
                        .await
                }
                1 => {
                    stream_chunked_http_body(wire, Vec::new(), &mut writer, IDLE, timeout, 64, 64)
                        .await
                }
                _ => {
                    stream_close_delimited_http_body(
                        wire,
                        Vec::new(),
                        &mut writer,
                        IDLE,
                        timeout,
                        64,
                    )
                    .await
                }
            }
        })
        .await
        .expect("copy must stop at its own total deadline");
        assert!(
            matches!(result, Err(HttpResponseFramingError::Io(ref reason)) if reason == "write timeout")
        );
    }
}

#[tokio::test]
async fn malformed_chunk_delimiter_is_not_forwarded_as_success() {
    let mut out = Vec::new();
    let result = stream_chunked_http_body(
        &b"3\r\nabcXX0\r\n\r\n"[..],
        Vec::new(),
        &mut out,
        IDLE,
        TOTAL,
        64,
        64,
    )
    .await;
    assert!(matches!(
        result,
        Err(HttpResponseFramingError::MalformedChunkedBody(_))
    ));
    assert_eq!(out, b"3\r\nabc");
}
