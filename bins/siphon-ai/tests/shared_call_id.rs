//! Two calls at once that share a SIP `Call-ID` are two calls.
//!
//! A dialog is identified by its `Call-ID` **and** both tags (RFC 3261
//! §12). A B2BUA or a forking proxy may well put one `Call-ID` on two
//! legs, and nothing but the tags tells them apart. These tests drive the
//! whole daemon over UDP, because the lookup is spread over several
//! layers: the peer's BYE and re-INVITE, and the BYE, re-INVITE and REFER
//! that we send ourselves.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use serde_json::{json, Value};
use siphon_ai::Runtime;
use siphon_ai_config::{load_from_str_with_env, EnvSource};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_tungstenite::tungstenite::handshake::server::{
    ErrorResponse as HsErrorResponse, Request as HsRequest, Response as HsResponse,
};
use tokio_tungstenite::tungstenite::Message;

const CALL_ID: &str = "shared@pbx.example.com";
const WAIT: Duration = Duration::from_secs(5);

const FIXTURE: &str = r#"
[node]
public_address = "127.0.0.1"

[sip]
listen = "127.0.0.1:0"
transports = ["udp"]

[media]
codecs = ["pcmu"]
rtp_port_range = [${TEST_RTP_MIN}, ${TEST_RTP_MAX}]

[bridge]
ws_url = "${TEST_WS_URL}"

[[route]]
name = "default"
[route.match]
any = true
"#;

struct MapEnv(HashMap<&'static str, String>);
impl EnvSource for MapEnv {
    fn lookup(&self, name: &str) -> Option<String> {
        self.0.get(name).cloned()
    }
}

/// What the WS server saw, by the caller of the call it belongs to.
#[derive(Debug, PartialEq)]
enum Seen {
    Start(String),
    Hold(String),
    Stop(String, String),
}

#[allow(clippy::result_large_err)]
fn echo_subprotocol(req: &HsRequest, mut resp: HsResponse) -> Result<HsResponse, HsErrorResponse> {
    if let Some(offered) = req.headers().get("Sec-WebSocket-Protocol") {
        resp.headers_mut()
            .insert("Sec-WebSocket-Protocol", offered.clone());
    }
    Ok(resp)
}

/// A caller, and what the WS server is to say on that caller's call.
type Command = (String, Value);

/// A WS server for any number of calls.
async fn ws_server(
    listener: TcpListener,
    seen: mpsc::UnboundedSender<Seen>,
    commands: watch::Receiver<Command>,
) {
    while let Ok((stream, _)) = listener.accept().await {
        let seen = seen.clone();
        let mut commands = commands.clone();
        tokio::spawn(async move {
            let mut ws = tokio_tungstenite::accept_hdr_async(stream, echo_subprotocol)
                .await
                .expect("ws accept");
            let mut from = String::new();
            let mut call_id = Value::Null;
            loop {
                tokio::select! {
                    Ok(()) = commands.changed() => {
                        let (caller, mut msg) = commands.borrow_and_update().clone();
                        if caller == from {
                            msg["call_id"] = call_id.clone();
                            ws.send(Message::Text(msg.to_string())).await.expect("send");
                        }
                    }
                    msg = ws.next() => {
                        let Some(Ok(msg)) = msg else { return };
                        let Message::Text(text) = msg else { continue };
                        let v: Value = serde_json::from_str(&text).expect("json");
                        let event = match v["type"].as_str() {
                            Some("start") => {
                                from = v["from"].as_str().expect("from").to_string();
                                call_id = v["call_id"].clone();
                                Seen::Start(from.clone())
                            }
                            Some("hold") => Seen::Hold(from.clone()),
                            Some("stop") => {
                                Seen::Stop(from.clone(), v["reason"].as_str().unwrap_or("").into())
                            }
                            _ => continue,
                        };
                        let _ = seen.send(event);
                    }
                }
            }
        });
    }
}

struct Lab {
    peer: UdpSocket,
    daemon: SocketAddr,
    seen: mpsc::UnboundedReceiver<Seen>,
    commands: watch::Sender<Command>,
    shutdown: Option<oneshot::Sender<()>>,
    /// The daemon's tag in each caller's dialog.
    tags: HashMap<&'static str, String>,
}

impl Lab {
    async fn start(rtp_min: u16) -> Self {
        use std::sync::Once;
        static ONCE: Once = Once::new();
        ONCE.call_once(|| {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("ws bind");
        let ws_url = format!("ws://{}/", listener.local_addr().expect("ws addr"));
        let (seen_tx, seen) = mpsc::unbounded_channel();
        let (commands, commands_rx) = watch::channel((String::new(), Value::Null));
        tokio::spawn(ws_server(listener, seen_tx, commands_rx));

        let env = MapEnv(HashMap::from([
            ("TEST_RTP_MIN", rtp_min.to_string()),
            ("TEST_RTP_MAX", (rtp_min + 100).to_string()),
            ("TEST_WS_URL", ws_url),
        ]));
        let cfg = load_from_str_with_env(FIXTURE, &env).expect("config compiles");
        let runtime = Runtime::build(cfg, siphon_ai_telemetry::LogFilterHandle::noop())
            .await
            .expect("runtime builds");
        let daemon = runtime.local_addr().expect("local_addr");
        let (shutdown, shutdown_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = runtime
                .run(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });
        Self {
            peer: UdpSocket::bind("127.0.0.1:0").await.expect("peer bind"),
            daemon,
            seen,
            commands,
            shutdown: Some(shutdown),
            tags: HashMap::new(),
        }
    }

    fn request(&self, method: &str, cseq: u32, from: &str, sdp: &str) -> String {
        let local = self.peer.local_addr().expect("peer addr");
        let to_tag = match self.tags.get(from) {
            Some(tag) => format!(";tag={tag}"),
            None => String::new(),
        };
        let content_type = if sdp.is_empty() {
            ""
        } else {
            "Content-Type: application/sdp\r\n"
        };
        format!(
            "{method} sip:5000@{daemon} SIP/2.0\r\n\
             Via: SIP/2.0/UDP {local};branch=z9hG4bK-{from}-{cseq}-{method}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:{from}@pbx.example.com>;tag=tag-{from}\r\n\
             To: <sip:5000@siphon.example.com>{to_tag}\r\n\
             Call-ID: {CALL_ID}\r\n\
             CSeq: {cseq} {method}\r\n\
             Contact: <sip:{from}@{local}>\r\n\
             {content_type}Content-Length: {len}\r\n\r\n{sdp}",
            daemon = self.daemon,
            len = sdp.len(),
        )
    }

    async fn send(&self, message: &str) {
        self.peer
            .send_to(message.as_bytes(), self.daemon)
            .await
            .expect("send");
    }

    /// The next datagram for which `wanted` holds.
    async fn recv(&self, wanted: impl Fn(&str) -> bool) -> String {
        tokio::time::timeout(WAIT, async {
            let mut buf = vec![0u8; 8192];
            loop {
                let (n, _) = self.peer.recv_from(&mut buf).await.expect("recv");
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                if wanted(&text) {
                    return text;
                }
            }
        })
        .await
        .expect("the message arrives in time")
    }

    async fn final_response(&self, from: &str, cseq: u32, method: &str) -> String {
        let tag = format!("tag=tag-{from}");
        let cseq = format!("{cseq} {method}");
        self.recv(|m| {
            m.starts_with("SIP/2.0 ")
                && !m.starts_with("SIP/2.0 1")
                && header(m, "From").contains(&tag)
                && header(m, "CSeq") == cseq
        })
        .await
    }

    async fn call(&mut self, from: &'static str, rtp_port: u16) {
        self.send(&self.request("INVITE", 1, from, &sdp(rtp_port, "sendrecv")))
            .await;
        let ok = self.final_response(from, 1, "INVITE").await;
        assert!(ok.starts_with("SIP/2.0 200"), "{ok}");
        let to = header(&ok, "To");
        let tag = to.split("tag=").nth(1).expect("a To tag");
        self.tags.insert(from, tag.to_string());
        self.send(&self.request("ACK", 1, from, "")).await;
        assert_eq!(self.next().await, Seen::Start(from.into()));
    }

    async fn bye(&self, from: &'static str) {
        self.send(&self.request("BYE", 5, from, "")).await;
        let ok = self.final_response(from, 5, "BYE").await;
        assert!(ok.starts_with("SIP/2.0 200"), "{ok}");
    }

    async fn next(&mut self) -> Seen {
        tokio::time::timeout(WAIT, self.seen.recv())
            .await
            .expect("the WS server sees an event in time")
            .expect("the WS server runs")
    }

    /// Has the WS server send `command` on the call of `from`, and
    /// returns the SIP request that comes of it.
    async fn command(&self, from: &str, command: Value, method: &str) -> String {
        self.commands
            .send((from.to_string(), command))
            .expect("the WS server runs");
        self.recv(|m| m.starts_with(&format!("{method} "))).await
    }

    /// Answers a request of the daemon's.
    async fn answer(&self, request: &str, status: &str, sdp: &str) {
        let copied: String = request
            .lines()
            .take_while(|l| !l.is_empty())
            .filter(|l| {
                ["Via:", "From:", "To:", "Call-ID:", "CSeq:"]
                    .iter()
                    .any(|h| l.starts_with(h))
            })
            .map(|l| format!("{l}\r\n"))
            .collect();
        let local = self.peer.local_addr().expect("peer addr");
        let content_type = if sdp.is_empty() {
            ""
        } else {
            "Content-Type: application/sdp\r\n"
        };
        self.send(&format!(
            "SIP/2.0 {status}\r\n{copied}Contact: <sip:peer@{local}>\r\n\
             {content_type}Content-Length: {}\r\n\r\n{sdp}",
            sdp.len()
        ))
        .await;
    }

    /// `request` is on the dialog of the call from `from`: it has the
    /// tags of both sides.
    fn assert_dialog(&self, request: &str, from: &str) {
        let to = header(request, "To");
        assert!(
            to.ends_with(&format!("tag=tag-{from}")),
            "{from}: {request}"
        );
        let ours = format!("tag={}", self.tags[from]);
        assert!(
            header(request, "From").ends_with(&ours),
            "{from}: {request}"
        );
    }

    async fn nothing_more(&mut self) {
        let more = tokio::time::timeout(Duration::from_millis(300), self.seen.recv()).await;
        assert!(more.is_err(), "unexpected: {more:?}");
    }

    fn stop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
    }
}

fn header<'a>(message: &'a str, name: &str) -> &'a str {
    message
        .lines()
        .find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim())
        })
        .unwrap_or("")
}

fn sdp(port: u16, direction: &str) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na={direction}\r\n"
    )
}

fn stopped(from: &str) -> Seen {
    Seen::Stop(from.into(), "caller_hangup".into())
}

/// A BYE ends the call it was sent for, and only that one.
#[tokio::test]
async fn a_bye_ends_its_own_call() {
    let mut lab = Lab::start(42000).await;
    lab.call("first", 7000).await;
    lab.call("second", 7002).await;

    lab.bye("first").await;
    assert_eq!(lab.next().await, stopped("first"));
    lab.nothing_more().await;

    lab.bye("second").await;
    assert_eq!(lab.next().await, stopped("second"));
    lab.stop();
}

/// A re-INVITE that holds one call leaves the other alone, and is
/// answered with that call's own RTP port.
#[tokio::test]
async fn a_reinvite_holds_its_own_call() {
    let mut lab = Lab::start(42200).await;
    lab.call("first", 7010).await;
    lab.call("second", 7012).await;

    lab.send(&lab.request("INVITE", 2, "first", &sdp(7010, "sendonly")))
        .await;
    let ok = lab.final_response("first", 2, "INVITE").await;
    assert!(ok.starts_with("SIP/2.0 200"), "{ok}");
    lab.send(&lab.request("ACK", 2, "first", "")).await;
    assert_eq!(lab.next().await, Seen::Hold("first".into()));
    lab.nothing_more().await;
    lab.stop();
}

const CALLERS: [&str; 5] = ["first", "second", "third", "fourth", "fifth"];

/// Our own requests go out on the dialog of the call that they are for.
/// Five calls, because the store hands out *some* dialog with the
/// `Call-ID` to whoever asks by that alone: with two, a wrong lookup is
/// right half of the time. A dialog also stays in the store for a while
/// after its call, so the last call is no easier than the first.
#[tokio::test]
async fn our_own_requests_go_out_on_their_own_dialog() {
    let mut lab = Lab::start(42400).await;
    for (n, from) in CALLERS.into_iter().enumerate() {
        lab.call(from, 7020 + 2 * n as u16).await;
    }

    for (n, from) in CALLERS.into_iter().enumerate() {
        let hold = lab.command(from, json!({"type": "hold"}), "INVITE").await;
        lab.assert_dialog(&hold, from);
        let answer = sdp(7020 + 2 * n as u16, "recvonly");
        lab.answer(&hold, "200 OK", &answer).await;
        let ack = lab.recv(|m| m.starts_with("ACK ")).await;
        lab.assert_dialog(&ack, from);
    }

    for from in &CALLERS[..3] {
        let bye = lab.command(from, json!({"type": "hangup"}), "BYE").await;
        lab.assert_dialog(&bye, from);
        lab.answer(&bye, "200 OK", "").await;
    }
    for from in &CALLERS[3..] {
        let transfer = json!({"type": "transfer", "target": "sip:agent@example.com"});
        let refer = lab.command(from, transfer, "REFER").await;
        lab.assert_dialog(&refer, from);
        lab.answer(&refer, "202 Accepted", "").await;
        let bye = lab.recv(|m| m.starts_with("BYE ")).await;
        lab.assert_dialog(&bye, from);
        lab.answer(&bye, "200 OK", "").await;
    }
    lab.stop();
}
