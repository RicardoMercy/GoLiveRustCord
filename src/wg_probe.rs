//! Pure-Rust WireGuard v1 (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s) handshake & inner-tunnel probe.
//! Detects dead/revoked/blackholed peers even when ICMP ping to the endpoint still replies.
//!
//! Anti-collision note: NEVER run this automatically across all shared keys in the background.
//! Only run on explicit user request, on a single candidate route before activation/failover,
//! or from CLI `--probe-routes` / `--diagnose`.

use crate::wg_sanitize::parse_endpoint;
use crate::win32;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use blake2::digest::Mac;
use blake2::Blake2sMac;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use std::net::{Ipv4Addr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use x25519_dalek::{PublicKey, StaticSecret};

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";
/// Matches `wgbooster.dll` TAI-UTC offset (+37s) so peers do not reject handshakes as stale.
const TAI_UTC_OFFSET_SECONDS: u64 = 37;

#[derive(Clone, Debug)]
pub struct WgProbeResult {
    pub handshake_ok: bool,
    pub handshake_ms: Option<u32>,
    pub tunnel_data_ok: bool,
    pub tunnel_rtt_ms: Option<u32>,
    pub detail: String,
}

#[derive(Clone, Debug)]
struct ParsedWgCredentials {
    private_key: [u8; 32],
    peer_public_key: [u8; 32],
    preshared_key: [u8; 32],
    client_ipv4: Ipv4Addr,
    host: String,
    port: u16,
}

fn parse_wg_credentials(raw: &str) -> Result<ParsedWgCredentials, String> {
    let mut priv_b64 = None;
    let mut pub_b64 = None;
    let mut psk_b64 = None;
    let mut addr_raw = None;

    for line in raw.trim_start_matches('\u{feff}').lines() {
        let t = line.trim();
        if t.starts_with('#') || t.starts_with('[') {
            continue;
        }
        let Some((k, v)) = t.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("PrivateKey") {
            priv_b64 = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("PublicKey") {
            pub_b64 = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("PresharedKey") {
            psk_b64 = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("Address") {
            addr_raw = Some(val.to_string());
        }
    }

    let ep = parse_endpoint(raw).ok_or_else(|| "Endpoint ausente no .conf".to_string())?;
    let private_key = decode_key32(&priv_b64.ok_or("PrivateKey ausente")?)?;
    let peer_public_key = decode_key32(&pub_b64.ok_or("PublicKey ausente")?)?;
    let preshared_key = match psk_b64 {
        Some(s) if !s.is_empty() => decode_key32(&s)?,
        _ => [0u8; 32],
    };

    let client_ipv4 = addr_raw
        .as_deref()
        .and_then(extract_first_ipv4)
        .unwrap_or(Ipv4Addr::new(10, 2, 0, 2));

    Ok(ParsedWgCredentials {
        private_key,
        peer_public_key,
        preshared_key,
        client_ipv4,
        host: ep.host,
        port: ep.port,
    })
}

fn decode_key32(b64: &str) -> Result<[u8; 32], String> {
    let bytes = B64
        .decode(b64.trim())
        .map_err(|_| "Chave WireGuard base64 inválida".to_string())?;
    if bytes.len() != 32 {
        return Err("Chave WireGuard precisa ter 32 bytes".to_string());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn extract_first_ipv4(raw: &str) -> Option<Ipv4Addr> {
    for part in raw.split(',') {
        let ip_part = part.trim().split('/').next().unwrap_or("");
        if let Ok(ip) = ip_part.parse::<Ipv4Addr>() {
            return Some(ip);
        }
    }
    None
}

fn blake2s_32(data: &[u8]) -> [u8; 32] {
    use blake2::Blake2s256;
    use blake2::Digest;
    let mut h = Blake2s256::new();
    Digest::update(&mut h, data);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn blake2s_32_two(a: &[u8], b: &[u8]) -> [u8; 32] {
    use blake2::Blake2s256;
    use blake2::Digest;
    let mut h = Blake2s256::new();
    Digest::update(&mut h, a);
    Digest::update(&mut h, b);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn hmac_blake2s(key: &[u8], input: &[u8]) -> [u8; 32] {
    type Hmac = Blake2sMac<blake2::digest::consts::U32>;
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = blake2s_32(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let inner = blake2s_32_two(&ipad, input);
    let outer = blake2s_32_two(&opad, &inner);
    let _ = std::marker::PhantomData::<Hmac>;
    outer
}

fn kdf1(chaining_key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let temp = hmac_blake2s(chaining_key, input);
    hmac_blake2s(&temp, &[0x01])
}

fn kdf2(chaining_key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let temp = hmac_blake2s(chaining_key, input);
    let t1 = hmac_blake2s(&temp, &[0x01]);
    let mut buf = [0u8; 33];
    buf[..32].copy_from_slice(&t1);
    buf[32] = 0x02;
    let t2 = hmac_blake2s(&temp, &buf);
    (t1, t2)
}

fn kdf3(chaining_key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let temp = hmac_blake2s(chaining_key, input);
    let t1 = hmac_blake2s(&temp, &[0x01]);
    let mut buf = [0u8; 33];
    buf[..32].copy_from_slice(&t1);
    buf[32] = 0x02;
    let t2 = hmac_blake2s(&temp, &buf);
    buf[..32].copy_from_slice(&t2);
    buf[32] = 0x03;
    let t3 = hmac_blake2s(&temp, &buf);
    (t1, t2, t3)
}

fn wg_mac1(peer_pub: &[u8; 32], msg_before_mac1: &[u8]) -> [u8; 16] {
    let mac1_key = blake2s_32_two(LABEL_MAC1, peer_pub);
    let mut mac =
        Blake2sMac::<blake2::digest::consts::U16>::new_with_salt_and_personal(&mac1_key, &[], &[])
            .expect("valid blake2s mac1 key");
    Mac::update(&mut mac, msg_before_mac1);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&result);
    out
}

fn aead_encrypt(key: &[u8; 32], counter: u64, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..12].copy_from_slice(&counter.to_le_bytes());
    let nonce = Nonce::from_slice(&nonce_bytes);
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("aead encrypt")
}

fn aead_decrypt(key: &[u8; 32], counter: u64, ciphertext: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..12].copy_from_slice(&counter.to_le_bytes());
    let nonce = Nonce::from_slice(&nonce_bytes);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .ok()
}

fn clamp_x25519(mut k: [u8; 32]) -> [u8; 32] {
    k[0] &= 248;
    k[31] = (k[31] & 127) | 64;
    k
}

fn tai64n_now() -> [u8; 12] {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&0x4000_0000u32.to_be_bytes());
    let secs = (dur.as_secs().wrapping_add(TAI_UTC_OFFSET_SECONDS)) as u32;
    out[4..8].copy_from_slice(&secs.to_be_bytes());
    out[8..12].copy_from_slice(&dur.subsec_nanos().to_be_bytes());
    out
}

struct InitiatorState {
    msg1: [u8; 148],
    local_idx: u32,
    c: [u8; 32],
    h: [u8; 32],
    eph_priv: StaticSecret,
    static_priv: StaticSecret,
    psk: [u8; 32],
}

fn build_handshake_initiation(
    creds: &ParsedWgCredentials,
    eph_raw: [u8; 32],
    local_idx: u32,
) -> InitiatorState {
    let static_priv = StaticSecret::from(clamp_x25519(creds.private_key));
    let static_pub = PublicKey::from(&static_priv);
    let eph_priv = StaticSecret::from(clamp_x25519(eph_raw));
    let eph_pub = PublicKey::from(&eph_priv);
    let peer_pub = PublicKey::from(creds.peer_public_key);

    let mut c = blake2s_32(CONSTRUCTION);
    let mut h = blake2s_32_two(&c, IDENTIFIER);
    h = blake2s_32_two(&h, peer_pub.as_bytes());
    c = kdf1(&c, eph_pub.as_bytes());
    h = blake2s_32_two(&h, eph_pub.as_bytes());

    let dh_ep = eph_priv.diffie_hellman(&peer_pub);
    let (c2, k1) = kdf2(&c, dh_ep.as_bytes());
    c = c2;
    let enc_static = aead_encrypt(&k1, 0, static_pub.as_bytes(), &h);
    h = blake2s_32_two(&h, &enc_static);

    let dh_sp = static_priv.diffie_hellman(&peer_pub);
    let (c3, k2) = kdf2(&c, dh_sp.as_bytes());
    c = c3;
    let ts = tai64n_now();
    let enc_ts = aead_encrypt(&k2, 0, &ts, &h);
    h = blake2s_32_two(&h, &enc_ts);

    let mut msg1 = [0u8; 148];
    msg1[0..4].copy_from_slice(&1u32.to_le_bytes());
    msg1[4..8].copy_from_slice(&local_idx.to_le_bytes());
    msg1[8..40].copy_from_slice(eph_pub.as_bytes());
    msg1[40..88].copy_from_slice(&enc_static);
    msg1[88..116].copy_from_slice(&enc_ts);
    let mac1 = wg_mac1(peer_pub.as_bytes(), &msg1[..116]);
    msg1[116..132].copy_from_slice(&mac1);

    InitiatorState {
        msg1,
        local_idx,
        c,
        h,
        eph_priv,
        static_priv,
        psk: creds.preshared_key,
    }
}

fn process_handshake_response(state: &InitiatorState, pkt: &[u8]) -> Option<(u32, [u8; 32], [u8; 32])> {
    if pkt.len() != 92 {
        return None;
    }
    let msg_type = u32::from_le_bytes(pkt[0..4].try_into().ok()?);
    let peer_idx = u32::from_le_bytes(pkt[4..8].try_into().ok()?);
    let recv_idx = u32::from_le_bytes(pkt[8..12].try_into().ok()?);
    if msg_type != 2 || recv_idx != state.local_idx {
        return None;
    }

    let mut peer_eph_bytes = [0u8; 32];
    peer_eph_bytes.copy_from_slice(&pkt[12..44]);
    let peer_eph = PublicKey::from(peer_eph_bytes);
    let enc_empty = &pkt[44..60];

    let mut c = kdf1(&state.c, peer_eph.as_bytes());
    let mut h = blake2s_32_two(&state.h, peer_eph.as_bytes());

    let dh_ee = state.eph_priv.diffie_hellman(&peer_eph);
    c = kdf1(&c, dh_ee.as_bytes());

    let dh_se = state.static_priv.diffie_hellman(&peer_eph);
    c = kdf1(&c, dh_se.as_bytes());

    let (c_final, tau, k3) = kdf3(&c, &state.psk);
    h = blake2s_32_two(&h, &tau);

    let plain = aead_decrypt(&k3, 0, enc_empty, &h)?;
    if !plain.is_empty() {
        return None;
    }
    let (tx_key, rx_key) = kdf2(&c_final, &[]);
    Some((peer_idx, tx_key, rx_key))
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_ipv4_icmp_echo(src: Ipv4Addr, dst: Ipv4Addr, id: u16, seq: u16) -> Vec<u8> {
    let payload = b"wgprobe!";
    let icmp_len = 8 + payload.len();
    let total_len = 20 + icmp_len;
    let mut pkt = vec![0u8; total_len];

    // IPv4 header
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 1; // ICMP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let ip_ck = internet_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());

    // ICMP Echo Request
    pkt[20] = 8; // type
    pkt[21] = 0; // code
    pkt[24..26].copy_from_slice(&id.to_be_bytes());
    pkt[26..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    let icmp_ck = internet_checksum(&pkt[20..]);
    pkt[22..24].copy_from_slice(&icmp_ck.to_be_bytes());
    pkt
}

fn build_ipv4_dns_query(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, tx_id: u16) -> Vec<u8> {
    // Query: discord.com IN A
    let mut dns = Vec::with_capacity(32);
    dns.extend_from_slice(&tx_id.to_be_bytes());
    dns.extend_from_slice(&[0x01, 0x00]); // RD=1
    dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    dns.push(7);
    dns.extend_from_slice(b"discord");
    dns.push(3);
    dns.extend_from_slice(b"com");
    dns.push(0);
    dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

    let udp_len = 8 + dns.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&tx_id.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let ip_ck = internet_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..].copy_from_slice(&dns);
    // UDP checksum 0 is valid in IPv4
    pkt
}

fn wrap_transport(peer_idx: u32, counter: u64, tx_key: &[u8; 32], mut ip_pkt: Vec<u8>) -> Vec<u8> {
    // WireGuard pads transport payloads to multiples of 16 bytes
    let rem = ip_pkt.len() % 16;
    if rem != 0 {
        ip_pkt.resize(ip_pkt.len() + (16 - rem), 0);
    }
    let ct = aead_encrypt(tx_key, counter, &ip_pkt, &[]);
    let mut msg = Vec::with_capacity(16 + ct.len());
    msg.extend_from_slice(&4u32.to_le_bytes());
    msg.extend_from_slice(&peer_idx.to_le_bytes());
    msg.extend_from_slice(&counter.to_le_bytes());
    msg.extend_from_slice(&ct);
    msg
}

fn random_bytes_32() -> Result<[u8; 32], String> {
    let mut b = [0u8; 32];
    #[cfg(windows)]
    win32::bcrypt_fill_random(&mut b)?;
    #[cfg(not(windows))]
    {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        for (i, byte) in b.iter_mut().enumerate() {
            *byte = ((nanos >> ((i % 16) * 8)) as u8) ^ (i as u8).wrapping_mul(37);
        }
    }
    Ok(b)
}

/// Runs a live WireGuard handshake + encrypted inner-tunnel probe (ICMP 1.1.1.1/8.8.8.8 + DNS 1.1.1.1).
pub fn probe_wireguard_config(raw_conf: &str, timeout: Duration) -> WgProbeResult {
    let creds = match parse_wg_credentials(raw_conf) {
        Ok(c) => c,
        Err(e) => {
            return WgProbeResult {
                handshake_ok: false,
                handshake_ms: None,
                tunnel_data_ok: false,
                tunnel_rtt_ms: None,
                detail: format!("Config inválida: {e}"),
            };
        }
    };

    let addr = match (creds.host.as_str(), creds.port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut it| it.next())
    {
        Some(a) => a,
        None => {
            return WgProbeResult {
                handshake_ok: false,
                handshake_ms: None,
                tunnel_data_ok: false,
                tunnel_rtt_ms: None,
                detail: format!("Falha ao resolver endpoint {}:{}", creds.host, creds.port),
            };
        }
    };

    let bind_addr = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = match UdpSocket::bind(bind_addr) {
        Ok(s) => s,
        Err(e) => {
            return WgProbeResult {
                handshake_ok: false,
                handshake_ms: None,
                tunnel_data_ok: false,
                tunnel_rtt_ms: None,
                detail: format!("Falha ao abrir socket UDP: {e}"),
            };
        }
    };
    let _ = sock.connect(addr);
    let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));

    let eph_raw = match random_bytes_32() {
        Ok(r) => r,
        Err(e) => {
            return WgProbeResult {
                handshake_ok: false,
                handshake_ms: None,
                tunnel_data_ok: false,
                tunnel_rtt_ms: None,
                detail: e,
            };
        }
    };
    let idx_raw = random_bytes_32().unwrap_or([1u8; 32]);
    let local_idx = u32::from_le_bytes([idx_raw[0], idx_raw[1], idx_raw[2], idx_raw[3]]);
    let probe_id = u16::from_be_bytes([idx_raw[4], idx_raw[5]]);

    let state = build_handshake_initiation(&creds, eph_raw, local_idx);
    let started = Instant::now();
    let deadline = started + timeout;
    let mut resent_hs = false;

    if let Err(e) = sock.send(&state.msg1) {
        return WgProbeResult {
            handshake_ok: false,
            handshake_ms: None,
            tunnel_data_ok: false,
            tunnel_rtt_ms: None,
            detail: format!("Falha ao enviar handshake UDP: {e}"),
        };
    }

    let mut recv_buf = [0u8; 2048];
    let mut session: Option<(u32, [u8; 32], [u8; 32])> = None;
    let mut handshake_ms = None;
    let mut data_sent_at: Option<Instant> = None;
    let mut sent_retry_data = false;
    let mut tx_counter: u64 = 0;

    while Instant::now() < deadline {
        if session.is_none() && !resent_hs && started.elapsed() >= Duration::from_millis(800) {
            resent_hs = true;
            let _ = sock.send(&state.msg1);
        }
        if let (Some((peer_idx, tx_key, _)), Some(sent_at)) = (session, data_sent_at) {
            if !sent_retry_data && sent_at.elapsed() >= Duration::from_millis(650) {
                sent_retry_data = true;
                let dns_pkt = build_ipv4_dns_query(
                    creds.client_ipv4,
                    Ipv4Addr::new(1, 1, 1, 1),
                    40000 + (probe_id % 20000),
                    probe_id.wrapping_add(1),
                );
                let frame = wrap_transport(peer_idx, tx_counter, &tx_key, dns_pkt);
                tx_counter += 1;
                let _ = sock.send(&frame);
            }
        }

        let Ok(n) = sock.recv(&mut recv_buf) else {
            continue;
        };
        let pkt = &recv_buf[..n];
        if n < 4 {
            continue;
        }
        let msg_type = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);

        if session.is_none() && msg_type == 2 {
            if let Some(sess) = process_handshake_response(&state, pkt) {
                let hs_ms = started.elapsed().as_millis() as u32;
                handshake_ms = Some(hs_ms.max(1));
                session = Some(sess);
                data_sent_at = Some(Instant::now());

                let (peer_idx, tx_key, _) = sess;
                // Send ICMP 1.1.1.1 + ICMP 8.8.8.8 + DNS query 1.1.1.1:53 inside tunnel
                let p1 = build_ipv4_icmp_echo(creds.client_ipv4, Ipv4Addr::new(1, 1, 1, 1), probe_id, 1);
                let p2 = build_ipv4_icmp_echo(creds.client_ipv4, Ipv4Addr::new(8, 8, 8, 8), probe_id, 2);
                let p3 = build_ipv4_dns_query(
                    creds.client_ipv4,
                    Ipv4Addr::new(1, 1, 1, 1),
                    40000 + (probe_id % 20000),
                    probe_id,
                );
                for p in [p1, p2, p3] {
                    let frame = wrap_transport(peer_idx, tx_counter, &tx_key, p);
                    tx_counter += 1;
                    let _ = sock.send(&frame);
                }
            }
        } else if let (Some((_, _, rx_key)), Some(sent_at)) = (session, data_sent_at) {
            if msg_type == 4 && n >= 32 {
                let counter = u64::from_le_bytes(pkt[8..16].try_into().unwrap_or([0; 8]));
                if let Some(inner) = aead_decrypt(&rx_key, counter, &pkt[16..], &[]) {
                    // Any valid IPv4 reply (len >= 20, version == 4) proves full bidirectional tunnel
                    if inner.len() >= 20 && (inner[0] >> 4) == 4 {
                        let rtt = sent_at.elapsed().as_millis() as u32;
                        let proto = inner[9];
                        let kind = match proto {
                            1 => "ICMP",
                            17 => "DNS/UDP",
                            6 => "TCP",
                            _ => "IPv4",
                        };
                        return WgProbeResult {
                            handshake_ok: true,
                            handshake_ms,
                            tunnel_data_ok: true,
                            tunnel_rtt_ms: Some(rtt.max(1)),
                            detail: format!(
                                "Túnel OK! handshake={}ms, dados({kind})={}ms",
                                handshake_ms.unwrap_or(0),
                                rtt.max(1)
                            ),
                        };
                    }
                }
            }
        }
    }

    if let Some(hs_ms) = handshake_ms {
        WgProbeResult {
            handshake_ok: true,
            handshake_ms: Some(hs_ms),
            tunnel_data_ok: false,
            tunnel_rtt_ms: None,
            detail: format!("Handshake OK ({hs_ms}ms), mas sem resposta de dados dentro do túnel (chave expirada ou bloqueio UDP)."),
        }
    } else {
        WgProbeResult {
            handshake_ok: false,
            handshake_ms: None,
            tunnel_data_ok: false,
            tunnel_rtt_ms: None,
            detail: "Sem resposta ao handshake WireGuard (timeout).".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_148_byte_initiation_and_completes_local_handshake() {
        let client_priv_raw = [0x11u8; 32];
        let server_priv_raw = [0x22u8; 32];
        let server_priv = StaticSecret::from(clamp_x25519(server_priv_raw));
        let server_pub = PublicKey::from(&server_priv);

        let conf = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {}\nEndpoint = 127.0.0.1:51820\n",
            B64.encode(client_priv_raw),
            B64.encode(server_pub.as_bytes()),
        );
        let creds = parse_wg_credentials(&conf).unwrap();
        let state = build_handshake_initiation(&creds, [0x33u8; 32], 0xAABBCCDD);
        assert_eq!(state.msg1.len(), 148);
        assert_eq!(u32::from_le_bytes(state.msg1[0..4].try_into().unwrap()), 1);
        assert_eq!(
            u32::from_le_bytes(state.msg1[4..8].try_into().unwrap()),
            0xAABBCCDD
        );
        // Verify MAC1
        let expected_mac1 = wg_mac1(server_pub.as_bytes(), &state.msg1[..116]);
        assert_eq!(&state.msg1[116..132], &expected_mac1);

        // Simulate responder side
        let mut c_r = blake2s_32(CONSTRUCTION);
        let mut h_r = blake2s_32_two(&c_r, IDENTIFIER);
        h_r = blake2s_32_two(&h_r, server_pub.as_bytes());
        let client_eph_pub = PublicKey::from(<[u8; 32]>::try_from(&state.msg1[8..40]).unwrap());
        c_r = kdf1(&c_r, client_eph_pub.as_bytes());
        h_r = blake2s_32_two(&h_r, client_eph_pub.as_bytes());

        let (c_r2, k1_r) = kdf2(&c_r, server_priv.diffie_hellman(&client_eph_pub).as_bytes());
        c_r = c_r2;
        let client_static_bytes = aead_decrypt(&k1_r, 0, &state.msg1[40..88], &h_r).unwrap();
        h_r = blake2s_32_two(&h_r, &state.msg1[40..88]);
        let client_static_pub =
            PublicKey::from(<[u8; 32]>::try_from(client_static_bytes.as_slice()).unwrap());

        let (c_r3, k2_r) = kdf2(&c_r, server_priv.diffie_hellman(&client_static_pub).as_bytes());
        c_r = c_r3;
        let ts = aead_decrypt(&k2_r, 0, &state.msg1[88..116], &h_r).unwrap();
        assert_eq!(ts.len(), 12);
        assert_eq!(ts[0..4], 0x4000_0000u32.to_be_bytes());
        h_r = blake2s_32_two(&h_r, &state.msg1[88..116]);

        // Construct Type 2 response
        let r_eph_priv = StaticSecret::from(clamp_x25519([0x44u8; 32]));
        let r_eph_pub = PublicKey::from(&r_eph_priv);
        c_r = kdf1(&c_r, r_eph_pub.as_bytes());
        h_r = blake2s_32_two(&h_r, r_eph_pub.as_bytes());
        c_r = kdf1(&c_r, r_eph_priv.diffie_hellman(&client_eph_pub).as_bytes());
        c_r = kdf1(&c_r, r_eph_priv.diffie_hellman(&client_static_pub).as_bytes());
        let (c_rf, tau, k3) = kdf3(&c_r, &[0u8; 32]);
        h_r = blake2s_32_two(&h_r, &tau);
        let enc_empty = aead_encrypt(&k3, 0, &[], &h_r);

        let mut msg2 = [0u8; 92];
        msg2[0..4].copy_from_slice(&2u32.to_le_bytes());
        msg2[4..8].copy_from_slice(&999u32.to_le_bytes());
        msg2[8..12].copy_from_slice(&0xAABBCCDDu32.to_le_bytes());
        msg2[12..44].copy_from_slice(r_eph_pub.as_bytes());
        msg2[44..60].copy_from_slice(&enc_empty);

        let (peer_idx, tx_i, rx_i) = process_handshake_response(&state, &msg2).unwrap();
        let (rx_r, tx_r) = kdf2(&c_rf, &[]);
        assert_eq!(peer_idx, 999);
        assert_eq!(tx_i, rx_r);
        assert_eq!(rx_i, tx_r);
    }

    #[test]
    fn checksum_and_packet_builders_are_valid() {
        let icmp = build_ipv4_icmp_echo(
            Ipv4Addr::new(10, 2, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            42,
            1,
        );
        assert_eq!(icmp.len(), 36);
        assert_eq!(internet_checksum(&icmp[0..20]), 0);
        assert_eq!(internet_checksum(&icmp[20..]), 0);

        let dns = build_ipv4_dns_query(
            Ipv4Addr::new(10, 2, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            45000,
            7,
        );
        assert_eq!(internet_checksum(&dns[0..20]), 0);
        assert_eq!(dns[9], 17);
    }

    #[test]
    fn loopback_mock_responder_full_probe() {
        let server_priv_raw = [0x55u8; 32];
        let server_priv = StaticSecret::from(clamp_x25519(server_priv_raw));
        let server_pub = PublicKey::from(&server_priv);
        let client_priv_raw = [0x66u8; 32];

        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = sock.local_addr().unwrap().port();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        let conf = format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {}\nEndpoint = 127.0.0.1:{port}\n",
            B64.encode(client_priv_raw),
            B64.encode(server_pub.as_bytes()),
        );

        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (n, src) = sock.recv_from(&mut buf).unwrap();
            assert_eq!(n, 148);
            let recv_idx = u32::from_le_bytes(buf[4..8].try_into().unwrap());
            let mut c_r = blake2s_32(CONSTRUCTION);
            let mut h_r = blake2s_32_two(&c_r, IDENTIFIER);
            h_r = blake2s_32_two(&h_r, server_pub.as_bytes());
            let c_eph = PublicKey::from(<[u8; 32]>::try_from(&buf[8..40]).unwrap());
            c_r = kdf1(&c_r, c_eph.as_bytes());
            h_r = blake2s_32_two(&h_r, c_eph.as_bytes());
            let (c2, k1) = kdf2(&c_r, server_priv.diffie_hellman(&c_eph).as_bytes());
            c_r = c2;
            let c_static = aead_decrypt(&k1, 0, &buf[40..88], &h_r).unwrap();
            h_r = blake2s_32_two(&h_r, &buf[40..88]);
            let c_pub = PublicKey::from(<[u8; 32]>::try_from(c_static.as_slice()).unwrap());
            let (c3, k2) = kdf2(&c_r, server_priv.diffie_hellman(&c_pub).as_bytes());
            c_r = c3;
            let _ = aead_decrypt(&k2, 0, &buf[88..116], &h_r).unwrap();
            h_r = blake2s_32_two(&h_r, &buf[88..116]);

            let r_eph = StaticSecret::from(clamp_x25519([0x77u8; 32]));
            let r_eph_pub = PublicKey::from(&r_eph);
            c_r = kdf1(&c_r, r_eph_pub.as_bytes());
            h_r = blake2s_32_two(&h_r, r_eph_pub.as_bytes());
            c_r = kdf1(&c_r, r_eph.diffie_hellman(&c_eph).as_bytes());
            c_r = kdf1(&c_r, r_eph.diffie_hellman(&c_pub).as_bytes());
            let (cf, tau, k3) = kdf3(&c_r, &[0u8; 32]);
            h_r = blake2s_32_two(&h_r, &tau);
            let enc_empty = aead_encrypt(&k3, 0, &[], &h_r);

            let mut msg2 = [0u8; 92];
            msg2[0..4].copy_from_slice(&2u32.to_le_bytes());
            msg2[4..8].copy_from_slice(&77u32.to_le_bytes());
            msg2[8..12].copy_from_slice(&recv_idx.to_le_bytes());
            msg2[12..44].copy_from_slice(r_eph_pub.as_bytes());
            msg2[44..60].copy_from_slice(&enc_empty);
            sock.send_to(&msg2, src).unwrap();

            // Receive one transport frame and reply with a valid IPv4 ICMP reply
            let (n2, _) = sock.recv_from(&mut buf).unwrap();
            assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), 4);
            assert!(n2 >= 32);
            let (_rx_r, tx_r) = kdf2(&cf, &[]);
            let mut reply_ip = build_ipv4_icmp_echo(
                Ipv4Addr::new(1, 1, 1, 1),
                Ipv4Addr::new(10, 2, 0, 2),
                42,
                1,
            );
            reply_ip[20] = 0; // echo reply
            let frame = wrap_transport(recv_idx, 0, &tx_r, reply_ip);
            sock.send_to(&frame, src).unwrap();
        });

        let res = probe_wireguard_config(&conf, Duration::from_secs(2));
        handle.join().unwrap();
        assert!(res.handshake_ok, "expected handshake_ok: {:?}", res);
        assert!(res.tunnel_data_ok, "expected tunnel_data_ok: {:?}", res);
        assert!(res.tunnel_rtt_ms.is_some());
    }
}
