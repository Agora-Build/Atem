//! The App inside the runtime: text on the Astation link that nothing reads.
use super::App;
use super::hosted::Hosted;
use crate::websocket_client::AstationMessage;
use std::time::Duration;

/// The longest a "wait until" helper waits. A passing run never gets near it;
/// a slow runner (the Intel macOS CI one takes ~340 s for ~45 s of tests) needs
/// the slack, and a hung test still ends.
const WAIT: Duration = Duration::from_secs(60);

#[test]
fn the_menu_tui_hosts_no_sessions() {
    let _profile = crate::test_profile::temp();
    assert!(App::new().hosted.is_none());
}

/// A fake Astation that sends what the test queues and records every text
/// frame Atem sends, as JSON.
async fn raw_astation(
    app: &mut App,
) -> (
    tokio::sync::mpsc::UnboundedSender<String>,
    tokio::sync::mpsc::UnboundedReceiver<serde_json::Value>,
) {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message as WsMessage;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let (in_tx, in_rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        loop {
            tokio::select! {
                frame = socket.next() => match frame {
                    Some(Ok(WsMessage::Text(text))) => {
                        if let Ok(value) = serde_json::from_str(&text) {
                            let _ = in_tx.send(value);
                        }
                    }
                    Some(Ok(_)) => {}
                    _ => return,
                },
                Some(text) = out_rx.recv() => {
                    if socket.send(WsMessage::Text(text)).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    app.astation_client
        .connect_raw(&format!("ws://{address}"))
        .await
        .unwrap();
    app.astation_connected = true;
    (out_tx, in_rx)
}

/// A session, terminal or chat message (remote clients come in only over
/// channels), a message of an unknown type and one that isn't JSON get no
/// answer on the link and do nothing.
#[tokio::test]
async fn text_nothing_reads_is_dropped_unanswered() {
    let _profile = crate::test_profile::temp();
    let mut app = App::new();
    app.hosted = Some(Hosted::default());
    let (tx, mut rx) = raw_astation(&mut app).await;
    for text in [
        r#"{"type":"session","data":{"v":1,"id":"11111111-1111-4111-8111-111111111111","op":"list"}}"#,
        r#"{"type":"terminal","data":{"v":1,"op":"subscribe","terminal_id":"ses-aaaaaaaaaaaa","generation":"g"}}"#,
        r#"{"type":"agentChat","data":{"v":1,"op":"open","conversationId":"c1","agentId":"claude"}}"#,
        r#"{"type":"agentInput","data":{"kind":"text","text":"hi"}}"#,
        r#"{"type":"markTaskAssignment","data":{"taskId":"mark_123"}}"#,
        "not json",
        r#"{"type":"statusUpdate","data":{"status":"last","data":{}}}"#,
    ] {
        tx.send(text.to_string()).unwrap();
    }
    tokio::time::timeout(WAIT, async {
        loop {
            match app.astation_client.recv_message() {
                Some(message) => {
                    let last = matches!(&message, AstationMessage::StatusUpdate { status, .. } if status == "last");
                    app.handle_astation_message(message).await;
                    if last {
                        return;
                    }
                }
                None => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    })
    .await
    .expect("the last message is read");
    app.astation_client
        .try_send_wire(r#"{"type":"marker"}"#.into())
        .unwrap();
    let first = tokio::time::timeout(WAIT, rx.recv())
        .await
        .expect("the marker arrives")
        .unwrap();
    assert_eq!(first["type"], "marker", "{first}");
    let hosted = app.hosted.as_ref().unwrap();
    assert!(hosted.channels.is_empty() && hosted.relay.is_empty());
}
