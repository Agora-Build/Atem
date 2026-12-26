//! `POST /api/token` handler. Shared by `atem serv rtc` and `atem serv convo`.
//! Caller decides whether the minted token includes RTM by passing `with_rtm`.

use anyhow::Result;

use crate::creds::agora::Project;
use crate::token::{Role, RtcAccount, TokenSpec};

/// Handle POST /api/token — a new RTC (or RTC+RTM) token for `project`.
pub async fn handle_token_api(
    stream: &mut tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    body: &str,
    project: &Project,
    expire_secs: u32,
    with_rtm: bool,
    default_rtm_user: Option<&str>,
) -> Result<()> {
    // Parse body as JSON: { "channel": "...", "uid": "...", "rtm_user_id"?: "..." }
    let parsed: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => {
            let err = r#"{"error":"Invalid JSON body"}"#;
            crate::web_server::request::send_response(stream, 400, "application/json", err.as_bytes()).await?;
            return Ok(());
        }
    };

    let channel = parsed["channel"].as_str().unwrap_or("test");
    let uid = parsed["uid"].as_str().unwrap_or("0");
    // Only honoured when the server was launched with --with-rtm.
    let rtm_user_id_req = parsed["rtm_user_id"].as_str();

    // Use time sync for accurate issued_at
    let mut time_sync = crate::time_sync::TimeSync::new();
    let now = match time_sync.now().await {
        Ok(t) => t as u32,
        Err(_) => {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as u32
        }
    };

    // The RTM user: request body > CLI default > the RTC user. The client is
    // trusted — if it sends a mismatched rtm_user_id, login with a stale
    // token will simply fail, which is the desired behaviour.
    let rtm_user = with_rtm.then(|| {
        rtm_user_id_req
            .or(default_rtm_user)
            .map(str::to_string)
            .unwrap_or_else(|| RtcAccount::parse(uid).as_str())
    });
    let spec = match &rtm_user {
        Some(rtm_user) => TokenSpec::RtcRtm {
            channel: channel.into(),
            rtc_user: uid.into(),
            role: Role::Publisher,
            expire_secs,
            rtm_user: Some(rtm_user.clone()),
        },
        None => TokenSpec::Rtc {
            channel: channel.into(),
            rtc_user: uid.into(),
            role: Role::Publisher,
            expire_secs,
            issued_at: now,
        },
    };
    let signed = match project.token(spec).await {
        Ok(signed) => signed,
        Err(failure) => {
            let err = format!("Token generation failed: {}", crate::creds::cmd::message(&failure));
            let err = serde_json::json!({ "error": err }).to_string();
            return crate::web_server::request::send_response(stream, 500, "application/json", err.as_bytes()).await;
        }
    };

    let resp = serde_json::json!({
        "token": signed.token,
        "app_id": signed.app_id,
        "channel": channel,
        "uid": uid,
        "with_rtm": with_rtm,
        // Which RTM user this token was issued for (for client UX).
        "rtm_user_id": rtm_user.unwrap_or_default(),
    });

    crate::web_server::request::send_response(stream, 200, "application/json", resp.to_string().as_bytes()).await?;
    Ok(())
}
