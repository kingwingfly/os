//! Cloudflare Realtime (owner's choice, 2026-10-28), which carries live sound: a speaker's page
//! sends its microphone to the Realtime SFU over WebRTC, as the track `voice` of a session of
//! its own; a listener's page gets a session of its own that pulls it. Pages never see the
//! app's secret: the drivers (snd.rs, present.rs) speak to Realtime for them, once the kernel
//! has decided that they may.
//!
//! The app is the site's: REALTIME_APP_ID and the secret REALTIME_APP_TOKEN. Without them, a
//! recording is only recorded.
//!
//! All audio frames forwarded through Cloudflare Realtime are end-to-end encrypted by browsers
//! using RFC 9605 SFrame cipher suite `0x0005` (`AES_256_GCM_SHA512_128`) via
//! `RTCRtpScriptTransform`. `audio/red` (RFC 2198 redundancy) is stripped from offers and answers
//! as defense-in-depth alongside browser `transceiver.setCodecPreferences(...)`. Note that RTP
//! header extensions such as `urn:ietf:params:rtp-hdrext:ssrc-audio-level` (RFC 6464) remain
//! hop-by-hop DTLS-SRTP protected and visible to the SFU for optional audio-level/VAD routing,
//! while encoded Opus payloads and SFrame keys are never accessible to the SFU.
use serde_json::{Value, json};
use std::collections::HashSet;
use worker::*;

/// Realtime's API.
const REALTIME: &str = "https://rtc.live.cloudflare.com/v1";
/// The track a speaker sends.
pub const TRACK: &str = "voice";
/// The longest description of a session (SDP) taken, in bytes.
pub const SDP_MAX: usize = 64 * 1024;
/// A listener's Realtime session, as `listen` made it: the deadline (kind) by which its page
/// answers it, once, and the seconds it has to.
pub const LISTENER: &str = "listener";
pub const ANSWER_TTL: u64 = 60;
/// How a listener's deadline names it: the session that listened and its Realtime session,
/// which that session alone answers.
pub fn listener(sid: &str, session: &str) -> String {
    format!("{sid} {session}")
}

/// The site's Realtime app: its id and secret.
pub fn app(env: &Env) -> std::result::Result<(String, String), String> {
    let text = |name: &str| {
        env.var(name)
            .map(|v| v.to_string())
            .or_else(|_| env.secret(name).map(|v| v.to_string()))
            .ok()
            .filter(|value| !value.is_empty())
    };
    match (text("REALTIME_APP_ID"), text("REALTIME_APP_TOKEN")) {
        (Some(id), Some(token)) => Ok((id, token)),
        _ => Err("Live sound needs the site's Cloudflare Realtime app (REALTIME_APP_ID and REALTIME_APP_TOKEN); this one has none".into()),
    }
}

/// Ask Realtime, at `path` of the app, with `body`; its answer, or why not.
pub async fn realtime(
    env: &Env,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> std::result::Result<Value, String> {
    let (id, token) = app(env)?;
    let failed = |e: Error| format!("Realtime could not be reached: {e}");
    let headers = Headers::new();
    headers
        .set("Authorization", &format!("Bearer {token}"))
        .map_err(failed)?;
    let mut init = RequestInit::new();
    init.with_method(method);
    if let Some(body) = body {
        headers
            .set("Content-Type", "application/json")
            .map_err(failed)?;
        init.with_body(Some(body.to_string().into()));
    }
    init.with_headers(headers);
    let url = format!("{REALTIME}/apps/{id}/{path}");
    let request = Request::new_with_init(&url, &init).map_err(failed)?;
    let mut response = Fetch::Request(request).send().await.map_err(failed)?;
    let value: Value = response.json().await.unwrap_or_default();
    // A track refused is said in its entry, the request's other errors at the top.
    let refused = value["tracks"]
        .as_array()
        .and_then(|tracks| tracks.iter().find(|track| track["errorCode"].is_string()))
        .unwrap_or(&value);
    if response.status_code() >= 400 || refused["errorCode"].is_string() {
        let why = refused["errorDescription"]
            .as_str()
            .or(refused["errorCode"].as_str())
            .map_or_else(
                || format!("status {}", response.status_code()),
                str::to_string,
            );
        return Err(format!("Realtime refused: {why}"));
    }
    Ok(value)
}

/// A new Realtime session's id.
pub async fn session(env: &Env) -> std::result::Result<String, String> {
    let made = realtime(env, Method::Post, "sessions/new", None).await?;
    made["sessionId"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| "Realtime made no session".into())
}

/// Strip `audio/red` (RFC 2198 redundancy) payload types and their associated `rtpmap`, `fmtp`,
/// and `rtcp-fb` attributes from every `m=audio` section of an SDP offer or answer.
///
/// Fails closed if an `m=audio` section offers only `audio/red` codecs.
pub fn strip_audio_red_sdp(sdp: &str) -> std::result::Result<String, String> {
    let eol = if sdp.contains("\r\n") { "\r\n" } else { "\n" };
    let trailing_eol = sdp.ends_with('\n');
    let mut lines: Vec<&str> = sdp.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    if trailing_eol && lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }

    let mut sections: Vec<(bool, Vec<&str>)> = Vec::new();
    let mut cur_audio = false;
    let mut cur_lines: Vec<&str> = Vec::new();
    for line in lines {
        if line.starts_with("m=") {
            sections.push((cur_audio, cur_lines));
            cur_audio = line.starts_with("m=audio ");
            cur_lines = vec![line];
        } else {
            cur_lines.push(line);
        }
    }
    sections.push((cur_audio, cur_lines));

    let mut out: Vec<String> = Vec::new();
    for (is_audio, sec_lines) in sections {
        if !is_audio {
            out.extend(sec_lines.into_iter().map(str::to_string));
            continue;
        }
        let mut red_pts: HashSet<&str> = HashSet::new();
        for line in &sec_lines {
            if let Some(rest) = line.strip_prefix("a=rtpmap:") {
                let mut parts = rest.split_whitespace();
                if let (Some(pt), Some(codec)) = (parts.next(), parts.next())
                    && !pt.is_empty()
                    && pt.bytes().all(|b| b.is_ascii_digit())
                {
                    let name = codec.split('/').next().unwrap_or_default();
                    if name.eq_ignore_ascii_case("red") {
                        red_pts.insert(pt);
                    }
                }
            }
        }
        if red_pts.is_empty() {
            out.extend(sec_lines.into_iter().map(str::to_string));
            continue;
        }
        for (idx, line) in sec_lines.iter().enumerate() {
            if idx == 0 {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    let kept: Vec<&str> = parts[3..]
                        .iter()
                        .copied()
                        .filter(|pt| !red_pts.contains(pt))
                        .collect();
                    if kept.is_empty() {
                        return Err(
                            "SDP audio media section contains only audio/red codecs".to_string()
                        );
                    }
                    let mut rebuilt = Vec::with_capacity(3 + kept.len());
                    rebuilt.extend_from_slice(&parts[..3]);
                    rebuilt.extend(kept);
                    out.push(rebuilt.join(" "));
                } else {
                    out.push((*line).to_string());
                }
                continue;
            }
            let attr_pt = line
                .strip_prefix("a=rtpmap:")
                .or_else(|| line.strip_prefix("a=fmtp:"))
                .or_else(|| line.strip_prefix("a=rtcp-fb:"))
                .and_then(|rest| rest.split_whitespace().next());
            if attr_pt.is_some_and(|pt| red_pts.contains(pt)) {
                continue;
            }
            out.push((*line).to_string());
        }
    }
    let mut joined = out.join(eol);
    if trailing_eol {
        joined.push_str(eol);
    }
    Ok(joined)
}

/// Send the track a page offers (`sdp`, its transceiver `mid`) as a new session's `voice`: the
/// session, and Realtime's answer.
pub async fn publish(
    env: &Env,
    sdp: &str,
    mid: &str,
) -> std::result::Result<(String, String), String> {
    let clean_offer = strip_audio_red_sdp(sdp)?;
    let session = session(env).await?;
    let tracks = json!({
        "sessionDescription": { "type": "offer", "sdp": clean_offer },
        "tracks": [{ "location": "local", "mid": mid, "trackName": TRACK }],
    });
    let answered = realtime(
        env,
        Method::Post,
        &format!("sessions/{session}/tracks/new"),
        Some(tracks),
    )
    .await?;
    let raw_sdp = answered["sessionDescription"]["sdp"]
        .as_str()
        .ok_or("Realtime gave no answer")?;
    let sdp = strip_audio_red_sdp(raw_sdp)?;
    Ok((session, sdp))
}

/// A new session that pulls the track `track` of the speaker's session `speaker`: the session,
/// and Realtime's offer, which the listener answers (`answer`).
pub async fn pull(
    env: &Env,
    speaker: &str,
    track: &str,
) -> std::result::Result<(String, String), String> {
    let session = session(env).await?;
    let tracks = json!({
        "tracks": [{ "location": "remote", "sessionId": speaker, "trackName": track }],
    });
    let offered = realtime(
        env,
        Method::Post,
        &format!("sessions/{session}/tracks/new"),
        Some(tracks),
    )
    .await?;
    let raw_sdp = offered["sessionDescription"]["sdp"]
        .as_str()
        .ok_or("Realtime offered nothing")?;
    let sdp = strip_audio_red_sdp(raw_sdp)?;
    Ok((session, sdp))
}

/// A listener's answer to what Realtime offered for `session`.
pub async fn answer(env: &Env, session: &str, sdp: &str) -> std::result::Result<(), String> {
    let clean_answer = strip_audio_red_sdp(sdp)?;
    realtime(
        env,
        Method::Put,
        &format!("sessions/{session}/renegotiate"),
        Some(json!({ "sessionDescription": { "type": "answer", "sdp": clean_answer } })),
    )
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::strip_audio_red_sdp;

    #[test]
    fn strip_audio_red_removes_red_from_audio_only_and_preserves_opus_and_audio_level() {
        let sdp = concat!(
            "v=0\r\n",
            "o=- 1 2 IN IP4 127.0.0.1\r\n",
            "s=-\r\n",
            "m=audio 9 UDP/TLS/RTP/SAVPF 111 63 9 126\r\n",
            "a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level\r\n",
            "a=rtpmap:111 opus/48000/2\r\n",
            "a=fmtp:111 minptime=10;useinbandfec=1\r\n",
            "a=rtpmap:63 red/48000/2\r\n",
            "a=fmtp:63 111/111\r\n",
            "a=rtcp-fb:63 transport-cc\r\n",
            "a=rtpmap:9 G722/8000\r\n",
            "a=rtpmap:126 telephone-event/8000\r\n",
            "m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\n",
            "a=rtpmap:96 VP8/90000\r\n",
            "a=rtpmap:97 red/90000\r\n",
        );
        let stripped = strip_audio_red_sdp(sdp).unwrap();
        assert!(stripped.contains("m=audio 9 UDP/TLS/RTP/SAVPF 111 9 126\r\n"));
        assert!(!stripped.contains("a=rtpmap:63"));
        assert!(!stripped.contains("a=fmtp:63"));
        assert!(!stripped.contains("a=rtcp-fb:63"));
        assert!(stripped.contains("a=rtpmap:111 opus/48000/2\r\n"));
        assert!(stripped.contains("a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level\r\n"));
        // Video section untouched.
        assert!(stripped.contains("m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\n"));
        assert!(stripped.contains("a=rtpmap:97 red/90000\r\n"));
    }

    #[test]
    fn strip_audio_red_rejects_audio_section_with_only_red() {
        let sdp = "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 63\r\na=rtpmap:63 RED/48000/2\r\n";
        assert!(strip_audio_red_sdp(sdp).is_err());
    }
}
