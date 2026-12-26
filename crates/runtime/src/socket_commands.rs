//! Signed commands and their replies over the authenticated receiving socket.
//! The service restores the exact request body, runs it through its ordinary
//! HTTP handler and returns the exact reply text. Signatures, authorization and
//! stored bytes do not change. An older or unwilling service never offers this,
//! and HTTPS then carries every command as before.
use crate::transport::ExactHttpResponse;
use miniz_oxide::{deflate::core as deflate, inflate::{core as inflate, TINFLStatus}};
use peerwork_core::crypto::{base64url, decode_base64url};
use std::{collections::VecDeque, sync::{Arc, Mutex}, time::Duration};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tokio_tungstenite::tungstenite::Bytes;

pub(crate) const REQUEST: u8 = 23;
pub(crate) const REPLY: u8 = 24;
pub(crate) const REFUSED: u8 = 25;
pub(crate) const PACKED_DELIVERY: u8 = 26;
const MAX_FRAME: usize = 8192;
const MAX_REPLY: usize = 1024 * 1024;
const MAX_BASES: usize = 6;
const WINDOW: usize = 32_000;
const MAX_DEPTH: u8 = 4;
const PULSE_SOCKET_TIMEOUT: Duration = Duration::from_secs(2);

/// Replace long base64url and hex runs with the bytes they stand for. A zero
/// byte, which JSON text never holds, starts each: kind, 24-bit length, bytes.
fn pack(input: &[u8], depth: u8) -> Vec<u8> {
    let member = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
    let mut out = Vec::with_capacity(input.len());
    let mut at = 0;
    while at < input.len() {
        let run = input[at..].iter().take_while(|b| member(b)).count();
        if run < 24 {
            let step = run.max(1);
            out.extend_from_slice(&input[at..at + step]);
            at += step;
            continue;
        }
        let text = &input[at..at + run];
        at += run;
        let hex = run % 2 == 0 && text.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let (kind, body) = if hex {
            let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
            (3, text.chunks_exact(2).map(|p| digit(p[0]) << 4 | digit(p[1])).collect())
        } else {
            match std::str::from_utf8(text).ok().and_then(|t| decode_base64url(t).ok()) {
                None => { out.extend_from_slice(text); continue; }
                Some(raw) if raw[0] == b'{' && depth < MAX_DEPTH && !raw.contains(&0) => (1, pack(&raw, depth + 1)),
                Some(raw) => (2, raw),
            }
        };
        out.extend_from_slice(&[0, kind]);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        out.extend_from_slice(&body);
    }
    out
}

/// Undo `pack`. None for anything malformed or longer than the limit.
fn unpack(mut input: &[u8], limit: usize, depth: u8) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(mark) = input.iter().position(|b| *b == 0) {
        if out.len().checked_add(mark)? > limit { return None; }
        out.extend_from_slice(&input[..mark]);
        let head = input.get(mark + 1..mark + 5)?;
        let length = u32::from_be_bytes([0, head[1], head[2], head[3]]) as usize;
        let body = input.get(mark + 5..mark + 5 + length)?;
        let remaining = limit - out.len();
        match head[0] {
            3 => {
                if length.checked_mul(2)? > remaining { return None; }
                out.extend(body.iter().flat_map(|b| [b"0123456789abcdef"[(b >> 4) as usize], b"0123456789abcdef"[(b & 15) as usize]]));
            }
            2 => {
                if length.checked_mul(4)?.checked_add(2)? / 3 > remaining { return None; }
                out.extend_from_slice(base64url(body).as_bytes());
            }
            1 if depth < MAX_DEPTH => {
                // Unpadded base64url expands 3 bytes into 4 characters, so bound
                // the recursive unpack before allocating any output.
                let inner = unpack(body, remaining * 3 / 4, depth + 1)?;
                let encoded = base64url(&inner);
                if encoded.len() > remaining { return None; }
                out.extend_from_slice(encoded.as_bytes());
            }
            _ => return None,
        }
        input = &input[mark + 5 + length..];
    }
    if out.len().checked_add(input.len())? > limit { return None; }
    out.extend_from_slice(input);
    Some(out)
}

fn window(bytes: &[u8]) -> &[u8] { &bytes[bytes.len().saturating_sub(WINDOW)..] }

/// Raw deflate that may refer back into `base`.
fn compress(input: &[u8], base: &[u8]) -> Option<Vec<u8>> {
    let mut state = deflate::CompressorOxide::new(deflate::create_comp_flags_from_zip_params(9, -15, 0));
    let mut run = |mut input: &[u8], flush, done| {
        let mut out = vec![0; input.len() + input.len() / 8 + 256];
        let mut size = 0;
        loop {
            let (status, read, wrote) = deflate::compress(&mut state, input, &mut out[size..], flush);
            input = &input[read..];
            size += wrote;
            if status == done && input.is_empty() && size < out.len() { out.truncate(size); return Some(out); }
            if status != deflate::TDEFLStatus::Okay { return None; }
            out.resize(out.len() * 2, 0);
        }
    };
    // A sync flush ends on a byte boundary and keeps the history, so what
    // follows is one raw stream with `base` as its dictionary.
    if !base.is_empty() { run(base, deflate::TDEFLFlush::Sync, deflate::TDEFLStatus::Okay)?; }
    run(input, deflate::TDEFLFlush::Finish, deflate::TDEFLStatus::Done)
}

fn expand(input: &[u8], base: &[u8], length: usize) -> Option<Vec<u8>> {
    if length > MAX_REPLY { return None; }
    let mut out = base.to_vec();
    out.resize(base.len() + length, 0);
    let flags = inflate::inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    let (status, read, wrote) = inflate::decompress(&mut Default::default(), input, &mut out, base.len(), flags);
    (status == TINFLStatus::Done && read == input.len() && wrote == length).then(|| out.split_off(base.len()))
}

/// The signed envelope of one packed delivery, exactly as the service wrote it.
pub(crate) fn delivery(frame: &[u8]) -> Option<Vec<u8>> {
    let length = u32::from_be_bytes(frame.get(1..5)?.try_into().ok()?) as usize;
    unpack(&expand(&frame[5..], &[], length)?, MAX_REPLY, 0).filter(|out| !out.is_empty())
}

pub(crate) struct Outgoing {
    pub id: u32,
    pub wire: Vec<u8>,
    pub reply: oneshot::Sender<Bytes>,
}

struct Base { id: u32, kind: String, packed: Arc<[u8]> }
#[derive(Default)]
struct State { last_id: u32, bases: VecDeque<Base> }

#[derive(Clone)]
pub(crate) struct SocketCommands {
    out: mpsc::Sender<Outgoing>,
    state: Arc<Mutex<State>>,
}

pub(crate) enum Exchange {
    /// The service has not run it, or can safely be given the same command again.
    NotRun,
    /// Sent, and the socket ended or stayed silent.
    Lost,
    Cancelled,
    Reply(ExactHttpResponse),
}

impl SocketCommands {
    pub(crate) fn new(out: mpsc::Sender<Outgoing>) -> Self { Self { out, state: Default::default() } }
    pub(crate) fn same_connection(&self, other: &Self) -> bool { Arc::ptr_eq(&self.state, &other.state) }

    /// Exchanges share history only within one action and workspace.
    fn kind(body: &[u8]) -> Option<(String, bool)> {
        #[derive(serde::Deserialize)]
        struct Envelope { jws: String }
        #[derive(serde::Deserialize)]
        struct Command { action_id: String, workspace_id: Option<String> }
        let envelope = serde_json::from_slice::<Envelope>(body).ok()?;
        let command: Command = serde_json::from_slice(&decode_base64url(envelope.jws.split('.').nth(1)?).ok()?).ok()?;
        // Opening a receiving stream repairs the socket itself, so it must not depend on it.
        if command.action_id == "structure.communication.stream.get" { return None; }
        let pulse = command.action_id == "structure.mailbox.pulse";
        Some((format!("{}\n{}", command.action_id, command.workspace_id.unwrap_or_default()), pulse))
    }

    pub(crate) async fn exchange(&self, headers: &[(&str, String)], body: &[u8], timeout: Duration, cancel: &CancellationToken) -> Exchange {
        if cancel.is_cancelled() { return Exchange::Cancelled; }
        if self.out.is_closed() { return Exchange::NotRun; }
        let Some((kind, pulse)) = Self::kind(body) else { return Exchange::NotRun; };
        let mut plain = serde_json::to_vec(&headers.iter().map(|(name, value)| (name.to_ascii_lowercase(), value.clone().into()))
            .collect::<serde_json::Map<_, _>>()).unwrap_or_default();
        plain.push(b'\n');
        plain.extend_from_slice(body);
        let packed = pack(&plain, 0);
        let base = self.state.lock().ok().and_then(|state| state.bases.iter().rev().find(|b| b.kind == kind).map(|b| (b.id, b.packed.clone())));
        let (base_id, base) = base.unwrap_or_else(|| (0, Arc::from([])));
        let Some(data) = unpack(&packed, plain.len(), 0).filter(|back| *back == plain).and_then(|_| compress(&packed, &base)) else { return Exchange::NotRun; };
        if data.len() + 13 > MAX_FRAME { return Exchange::NotRun; }
        if cancel.is_cancelled() { return Exchange::Cancelled; }
        let (reply, answer) = oneshot::channel();
        let id = {
            // Ids must reach the service in order.
            let Ok(mut state) = self.state.lock() else { return Exchange::NotRun; };
            let id = state.last_id.wrapping_add(1);
            let mut wire = vec![REQUEST];
            for value in [id, base_id, packed.len() as u32] { wire.extend_from_slice(&value.to_be_bytes()); }
            wire.extend_from_slice(&data);
            if self.out.try_send(Outgoing { id, wire, reply }).is_err() { return Exchange::NotRun; }
            state.last_id = id;
            id
        };
        let wait = if pulse { timeout.min(PULSE_SOCKET_TIMEOUT) } else { timeout };
        let frame = tokio::select! {
            _ = cancel.cancelled() => return Exchange::Cancelled,
            answer = tokio::time::timeout(wait, answer) => match answer { Ok(Ok(frame)) => frame, _ => return Exchange::Lost },
        };
        if frame.first() == Some(&REFUSED) {
            if let Ok(mut state) = self.state.lock() { state.bases.retain(|b| b.id != base_id); }
            return Exchange::NotRun;
        }
        let decode = || {
            let (flags, status) = (*frame.get(5)?, u16::from_be_bytes(frame.get(6..8)?.try_into().ok()?));
            let length = u32::from_be_bytes(frame.get(8..12)?.try_into().ok()?) as usize;
            let history = [&base[..], &packed[..]].concat();
            let restored = expand(&frame[12..], window(&history), length)?;
            let wire = if flags & 1 == 1 { unpack(&restored, MAX_REPLY, 0)? } else { restored.clone() };
            Some((flags, ExactHttpResponse { status, wire }, restored))
        };
        let Some((flags, response, restored)) = decode() else { return Exchange::Lost; };
        if flags & 2 == 2 {
            if let Ok(mut state) = self.state.lock() {
                state.bases.push_back(Base { id, kind, packed: [&packed[..], &restored[..]].concat().into() });
                while state.bases.len() > MAX_BASES { state.bases.pop_front(); }
            }
        }
        Exchange::Reply(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The service holds the same vector in workspace-socket-commands.test.js.
    const TEXT: &str = r#"{"jws":"eyJkZWVwIjoiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWIiLCJuIjoxfQ.BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc","digest":"0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f","odd":"AAAAAAAAAAAAAAAAAAAAAAAAB","text":"é"}"#;
    const PACKED: &str = "7b226a7773223a2200010000267b2264656570223a220003000010abababababababababababababababab222c226e223a317d2e00020000200707070707070707070707070707070707070707070707070707070707070707222c22646967657374223a2200030000200f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f222c226f6464223a2241414141414141414141414141414141414141414141414142222c2274657874223a22c3a9227d";

    #[test]
    fn packing_matches_the_service_and_restores_exact_bytes() {
        let packed = pack(TEXT.as_bytes(), 0);
        assert_eq!(packed.iter().map(|b| format!("{b:02x}")).collect::<String>(), PACKED);
        assert_eq!(unpack(&packed, 4096, 0).unwrap(), TEXT.as_bytes());
        assert!(unpack(&packed, 100, 0).is_none());
        for bad in [&[0u8][..], &[0, 2, 0, 0, 9, 1], &[0, 9, 0, 0, 0]] { assert!(unpack(bad, 4096, 0).is_none()); }
        // Bound expanded output at every chunk, including hex, base64url and nested kind=1.
        let hex_chunk = [0, 3, 0, 0, 4, 0xab, 0xab, 0xab, 0xab];
        assert_eq!(unpack(&hex_chunk, 8, 0).unwrap(), b"abababab");
        assert!(unpack(&hex_chunk, 7, 0).is_none());
        let b64_chunk = [0, 2, 0, 0, 3, 1, 2, 3];
        assert_eq!(unpack(&b64_chunk, 4, 0).unwrap(), b"AQID");
        assert!(unpack(&b64_chunk, 3, 0).is_none());
        let mut nested = vec![0, 1, 0, 0, hex_chunk.len() as u8];
        nested.extend_from_slice(&hex_chunk);
        assert_eq!(unpack(&nested, 11, 0).unwrap(), base64url(b"abababab").as_bytes());
        assert!(unpack(&nested, 10, 0).is_none());
        let mut bomb = vec![0, 3, 0, 0, 64];
        bomb.extend_from_slice(&[0xaa; 64]);
        for _ in 0..4 {
            let mut wrap = vec![0, 1];
            wrap.extend_from_slice(&(bomb.len() as u32).to_be_bytes()[1..]);
            wrap.extend_from_slice(&bomb);
            bomb = wrap;
        }
        assert!(unpack(&[bomb.as_slice(), bomb.as_slice(), bomb.as_slice()].concat(), 256, 0).is_none());
    }

    #[test]
    fn deflate_uses_the_base_and_rejects_a_wrong_length() {
        let base = pack(TEXT.as_bytes(), 0);
        let data = compress(&base, &base).unwrap();
        assert!(data.len() * 3 < compress(&base, &[]).unwrap().len());
        assert_eq!(expand(&data, &base, base.len()).unwrap(), base);
        assert!(expand(&data, &base, base.len() - 1).is_none());
        assert!(expand(&data, &base[..10], base.len()).is_none());
        let mut frame = vec![PACKED_DELIVERY];
        frame.extend_from_slice(&(base.len() as u32).to_be_bytes());
        frame.extend_from_slice(&compress(&base, &[]).unwrap());
        assert_eq!(delivery(&frame).unwrap(), TEXT.as_bytes());
        frame[4] ^= 1;
        assert!(delivery(&frame).is_none() && delivery(&frame[..3]).is_none());
    }

    fn body(action: &str) -> Vec<u8> {
        let command = serde_json::json!({"action_id": action, "workspace_id": "W", "body": "x".repeat(40)}).to_string();
        serde_json::json!({"jws": format!("e30.{}.{}", base64url(command.as_bytes()), base64url(&[9; 64]))}).to_string().into_bytes()
    }

    #[tokio::test]
    async fn only_an_unanswered_command_is_uncertain() {
        let (out, mut sent) = mpsc::channel(4);
        let (commands, stop) = (SocketCommands::new(out), CancellationToken::new());
        let wait = Duration::from_millis(50);
        let text = body("structure.mailbox.ack");
        let ask = || commands.exchange(&[], &text, wait, &stop);
        // Opening a stream repairs the socket itself, so it never uses it.
        assert!(matches!(commands.exchange(&[], &body("structure.communication.stream.get"), wait, &stop).await, Exchange::NotRun));
        assert!(sent.try_recv().is_err());
        // An answered exchange becomes the base of the next one.
        let reply = b"{\"ok\":true}".to_vec();
        let served = async {
            let first: Outgoing = sent.recv().await.unwrap();
            let length = u32::from_be_bytes(first.wire[9..13].try_into().unwrap()) as usize;
            let request = expand(&first.wire[13..], &[], length).unwrap();
            assert!(unpack(&request, 4096, 0).unwrap().ends_with(&text));
            let mut frame = vec![REPLY];
            frame.extend_from_slice(&first.id.to_be_bytes());
            frame.extend_from_slice(&[3, 0, 200, 0, 0, 0, reply.len() as u8]);
            frame.extend_from_slice(&compress(&reply, &request).unwrap());
            let _ = first.reply.send(frame.into());
            let second = sent.recv().await.unwrap();
            assert_eq!(second.wire[5..9], first.id.to_be_bytes());
            assert!(second.wire.len() * 2 < first.wire.len());
            // A refusal ran nothing and forgets the base.
            let mut refused = vec![REFUSED];
            refused.extend_from_slice(&second.id.to_be_bytes());
            refused.push(3);
            let _ = second.reply.send(refused.into());
            let third = sent.recv().await.unwrap();
            assert_eq!(third.wire[5..9], [0; 4]);
            drop(third.reply);
        };
        let asked = async {
            assert!(matches!(ask().await, Exchange::Reply(value) if value.status == 200 && value.wire == reply));
            assert!(matches!(ask().await, Exchange::NotRun));
            assert!(matches!(ask().await, Exchange::Lost));
        };
        tokio::join!(served, asked);
        assert!(matches!(ask().await, Exchange::Lost), "silence is uncertain");
        let _ = sent.try_recv();
        stop.cancel();
        assert!(matches!(ask().await, Exchange::Cancelled));
        assert!(sent.try_recv().is_err(), "an already-cancelled call sends no frame");
        drop(sent);
        assert!(matches!(commands.exchange(&[], &text, wait, &CancellationToken::new()).await, Exchange::NotRun), "a closed socket sends nothing");
    }

    #[tokio::test]
    async fn signed_pulses_use_socket_dictionary_and_cap_silent_socket_wait() {
        let (out, mut sent) = mpsc::channel(4);
        let (commands, stop) = (SocketCommands::new(out), CancellationToken::new());
        let pulse = body("structure.mailbox.pulse");
        let reply = b"{\"mailbox\":{\"lease_until\":90000}}".to_vec();
        let served = async {
            let first: Outgoing = sent.recv().await.unwrap();
            let length = u32::from_be_bytes(first.wire[9..13].try_into().unwrap()) as usize;
            let request = expand(&first.wire[13..], &[], length).unwrap();
            assert!(unpack(&request, 4096, 0).unwrap().ends_with(&pulse));
            let mut frame = vec![REPLY];
            frame.extend_from_slice(&first.id.to_be_bytes());
            frame.extend_from_slice(&[3, 0, 200, 0, 0, 0, reply.len() as u8]);
            frame.extend_from_slice(&compress(&reply, &request).unwrap());
            let _ = first.reply.send(frame.into());
            let second: Outgoing = sent.recv().await.unwrap();
            assert_eq!(second.wire[5..9], first.id.to_be_bytes(), "subsequent pulse reuses prior pulse dictionary");
            assert!(second.wire.len() * 2 < first.wire.len());
            // Hold `second.reply` open without answering to simulate a silent blackholed socket.
            tokio::time::sleep(Duration::from_secs(10)).await;
            drop(second);
        };
        let asked = async {
            assert!(matches!(commands.exchange(&[], &pulse, Duration::from_secs(15), &stop).await,
                Exchange::Reply(value) if value.status == 200 && value.wire == reply));
            let started = tokio::time::Instant::now();
            assert!(matches!(commands.exchange(&[], &pulse, Duration::from_secs(15), &stop).await, Exchange::Lost));
            let elapsed = started.elapsed();
            assert!((Duration::from_millis(1900)..Duration::from_millis(2800)).contains(&elapsed),
                "silent pulse socket waited {elapsed:?}, expected ~2s inside the 5 s pulse budget");
        };
        let _ = tokio::time::timeout(Duration::from_secs(4), async { tokio::select! { _ = served => {}, _ = asked => {} } }).await.unwrap();
    }
}
