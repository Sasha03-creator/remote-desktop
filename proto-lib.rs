//! Binární protokol: 24B hlavička (AAD) + šifrovaný payload (ChaCha20-Poly1305).
//! magic[4] | ver u8 | type u8 | flags u16 | timestamp_us u64 | frame_id u32 | len u32 (LE)
use chacha20poly1305::{aead::{Aead, KeyInit, Payload}, ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const MAGIC: [u8; 4] = *b"RDSK";
pub const VERSION: u8 = 1;
pub const HEADER: usize = 24;
pub const MAX_PAYLOAD: usize = 16 * 1024 * 1024;
pub const DEFAULT_PORT: u16 = 47800;
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Kratší token = slovníkový útok z odposlechnutého handshaku.
pub const MIN_TOKEN: usize = 16;

#[derive(Debug, Clone, PartialEq)]
pub enum Msg {
    /// native_* = souřadný systém hosta pro vstup; JPEG může být zmenšený.
    Frame { native_w: u32, native_h: u32, jpeg: Vec<u8> },
    Ack,
    /// Nativní pixely zachytávaného monitoru.
    MouseMove { x: i32, y: i32 },
    MouseButton { button: u8, down: bool },
    /// Jednotky Windows (120 = jeden zub kolečka).
    Wheel { dx: i32, dy: i32 },
    /// Windows scancode (set 1), nezávislý na rozložení klávesnice.
    Key { scan: u16, extended: bool, down: bool },
    ReleaseAll,
    Ping { sent_us: u64 },
    Pong { sent_us: u64 },
}

impl Msg {
    fn encode(&self) -> (u8, Vec<u8>) {
        let mut b = Vec::new();
        let t = match self {
            Msg::Frame { native_w, native_h, jpeg } => {
                b.reserve(8 + jpeg.len());
                b.extend(native_w.to_le_bytes());
                b.extend(native_h.to_le_bytes());
                b.extend_from_slice(jpeg);
                1
            }
            Msg::Ack => 2,
            Msg::MouseMove { x, y } => { b.extend(x.to_le_bytes()); b.extend(y.to_le_bytes()); 3 }
            Msg::MouseButton { button, down } => { b.extend([*button, *down as u8]); 4 }
            Msg::Wheel { dx, dy } => { b.extend(dx.to_le_bytes()); b.extend(dy.to_le_bytes()); 5 }
            Msg::Key { scan, extended, down } => {
                b.extend(scan.to_le_bytes());
                b.extend([*extended as u8, *down as u8]);
                6
            }
            Msg::ReleaseAll => 7,
            Msg::Ping { sent_us } => { b.extend(sent_us.to_le_bytes()); 8 }
            Msg::Pong { sent_us } => { b.extend(sent_us.to_le_bytes()); 9 }
        };
        (t, b)
    }

    fn decode(t: u8, mut b: Vec<u8>) -> io::Result<Msg> {
        let fixed = |n: usize| if b.len() == n { Ok(()) } else { Err(bad("špatná délka zprávy")) };
        let u32at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let u64at = || u64::from(u32at(0)) | (u64::from(u32at(4)) << 32);
        Ok(match t {
            1 => {
                if b.len() < 8 { return Err(bad("krátký frame")); }
                let (native_w, native_h) = (u32at(0), u32at(4));
                b.drain(..8);
                Msg::Frame { native_w, native_h, jpeg: b }
            }
            2 => { fixed(0)?; Msg::Ack }
            3 => { fixed(8)?; Msg::MouseMove { x: u32at(0) as i32, y: u32at(4) as i32 } }
            4 => { fixed(2)?; Msg::MouseButton { button: b[0], down: b[1] != 0 } }
            5 => { fixed(8)?; Msg::Wheel { dx: u32at(0) as i32, dy: u32at(4) as i32 } }
            6 => { fixed(4)?; Msg::Key { scan: u16::from_le_bytes([b[0], b[1]]), extended: b[2] != 0, down: b[3] != 0 } }
            7 => { fixed(0)?; Msg::ReleaseAll }
            8 => { fixed(8)?; Msg::Ping { sent_us: u64at() } }
            9 => { fixed(8)?; Msg::Pong { sent_us: u64at() } }
            _ => return Err(bad("neznámý typ zprávy")),
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Meta { pub timestamp_us: u64, pub frame_id: u32 }

pub fn now_us() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_micros() as u64).unwrap_or(0)
}

fn bad(m: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, m) }

fn nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&counter.to_le_bytes());
    n.into()
}

pub struct Sender { s: TcpStream, c: ChaCha20Poly1305, n: u64 }
pub struct Receiver { s: TcpStream, c: ChaCha20Poly1305, n: u64 }

impl Sender {
    pub fn send(&mut self, frame_id: u32, msg: &Msg) -> io::Result<()> {
        let (t, plain) = msg.encode();
        if plain.len() > MAX_PAYLOAD { return Err(bad("zpráva je moc velká")); }
        let mut h = [0u8; HEADER];
        h[..4].copy_from_slice(&MAGIC);
        h[4] = VERSION;
        h[5] = t;
        h[8..16].copy_from_slice(&now_us().to_le_bytes());
        h[16..20].copy_from_slice(&frame_id.to_le_bytes());
        h[20..24].copy_from_slice(&((plain.len() + 16) as u32).to_le_bytes());
        let enc = self.c.encrypt(&nonce(self.n), Payload { msg: &plain, aad: &h })
            .map_err(|_| bad("šifrování selhalo"))?;
        self.n += 1;
        let mut out = Vec::with_capacity(HEADER + enc.len());
        out.extend_from_slice(&h);
        out.extend(enc);
        self.s.write_all(&out)
    }
    pub fn shutdown(&self) { let _ = self.s.shutdown(std::net::Shutdown::Both); }
}

impl Receiver {
    pub fn recv(&mut self) -> io::Result<(Meta, Msg)> {
        let mut h = [0u8; HEADER];
        self.s.read_exact(&mut h)?;
        if h[..4] != MAGIC || h[4] != VERSION { return Err(bad("špatné magic/verze")); }
        let len = u32::from_le_bytes([h[20], h[21], h[22], h[23]]) as usize;
        if len < 16 || len > MAX_PAYLOAD + 16 { return Err(bad("špatná délka")); }
        let mut enc = vec![0u8; len];
        self.s.read_exact(&mut enc)?;
        let plain = self.c.decrypt(&nonce(self.n), Payload { msg: &enc, aad: &h })
            .map_err(|_| bad("ověření paketu selhalo"))?;
        self.n += 1;
        let mut ts = [0u8; 8];
        ts.copy_from_slice(&h[8..16]);
        let meta = Meta {
            timestamp_us: u64::from_le_bytes(ts),
            frame_id: u32::from_le_bytes([h[16], h[17], h[18], h[19]]),
        };
        Ok((meta, Msg::decode(h[5], plain)?))
    }
}

pub fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(b)
}

pub fn random_token() -> io::Result<String> {
    Ok(random::<16>()?.iter().map(|b| format!("{b:02x}")).collect())
}

fn mac(token: &str, label: &[u8], ns: &[u8], nc: &[u8]) -> io::Result<Hmac<Sha256>> {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(token.as_bytes()).map_err(|_| bad("token"))?;
    for part in [label, ns, nc] { m.update(part); }
    Ok(m)
}

fn channel(s: TcpStream, token: &str, ns: &[u8; 32], nc: &[u8; 32], host: bool) -> io::Result<(Sender, Receiver)> {
    let salt = [ns.as_slice(), nc.as_slice()].concat();
    let hk = Hkdf::<Sha256>::new(Some(&salt), token.as_bytes());
    let cipher = |label: &[u8]| -> io::Result<ChaCha20Poly1305> {
        let mut k = [0u8; 32];
        hk.expand(label, &mut k).map_err(|_| bad("hkdf"))?;
        Ok(ChaCha20Poly1305::new(Key::from_slice(&k)))
    };
    let (tx, rx) = if host { (&b"h2v"[..], &b"v2h"[..]) } else { (&b"v2h"[..], &b"h2v"[..]) };
    Ok((
        Sender { s: s.try_clone()?, c: cipher(tx)?, n: 0 },
        Receiver { s, c: cipher(rx)?, n: 0 },
    ))
}

fn prepare(s: &TcpStream) -> io::Result<()> {
    s.set_nodelay(true)?;
    s.set_read_timeout(Some(IO_TIMEOUT))?;
    s.set_write_timeout(Some(IO_TIMEOUT))
}

/// Host: pošle challenge, klient se prokáže PRVNÍ, až pak se prokáže host.
pub fn accept_handshake(mut s: TcpStream, token: &str) -> io::Result<(Sender, Receiver)> {
    prepare(&s)?;
    let ns = random::<32>()?;
    s.write_all(&[MAGIC.as_slice(), &[VERSION], &ns].concat())?;
    let mut r = [0u8; 64];
    s.read_exact(&mut r)?;
    let mut nc = [0u8; 32];
    nc.copy_from_slice(&r[..32]);
    mac(token, b"viewer", &ns, &nc)?.verify_slice(&r[32..])
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "špatný token"))?;
    s.write_all(&mac(token, b"host", &ns, &nc)?.finalize().into_bytes())?;
    channel(s, token, &ns, &nc, true)
}

pub fn connect_handshake(mut s: TcpStream, token: &str) -> io::Result<(Sender, Receiver)> {
    prepare(&s)?;
    let mut h = [0u8; 37];
    s.read_exact(&mut h)?;
    if h[..4] != MAGIC || h[4] != VERSION { return Err(bad("protistrana není kompatibilní host")); }
    let mut ns = [0u8; 32];
    ns.copy_from_slice(&h[5..]);
    let nc = random::<32>()?;
    let proof = mac(token, b"viewer", &ns, &nc)?.finalize().into_bytes();
    s.write_all(&[nc.as_slice(), &proof].concat())?;
    let mut hp = [0u8; 32];
    s.read_exact(&mut hp).map_err(|e| io::Error::new(e.kind(), format!("host odmítl spojení (zkontroluj token): {e}")))?;
    mac(token, b"host", &ns, &nc)?.verify_slice(&hp).map_err(|_| bad("host nezná token"))?;
    channel(s, token, &ns, &nc, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn pair(a: &'static str, b: &str) -> (io::Result<(Sender, Receiver)>, io::Result<(Sender, Receiver)>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let h = std::thread::spawn(move || accept_handshake(l.accept().unwrap().0, a));
        let v = connect_handshake(TcpStream::connect(addr).unwrap(), b);
        (h.join().unwrap(), v)
    }

    #[test]
    fn roundtrip() {
        let (h, v) = pair("0123456789abcdef", "0123456789abcdef");
        let (mut tx, _) = h.unwrap();
        let (_, mut rx) = v.unwrap();
        for m in [
            Msg::Frame { native_w: 2560, native_h: 1440, jpeg: vec![1, 2, 3] },
            Msg::MouseMove { x: -1, y: 7 },
            Msg::Key { scan: 0x1d, extended: true, down: true },
            Msg::Ping { sent_us: u64::MAX - 5 },
        ] {
            tx.send(9, &m).unwrap();
            let (meta, got) = rx.recv().unwrap();
            assert_eq!((meta.frame_id, got), (9, m));
        }
    }

    #[test]
    fn wrong_token() {
        let (h, v) = pair("0123456789abcdef", "ffffffffffffffff");
        assert!(h.is_err() && v.is_err());
    }
}
