//! Filtering WebSocket chats (RFC 6455).
//!
//! Some AI sites send what the user types over a WebSocket instead of a
//! request body. parda relays the handshake without `permessage-deflate`,
//! then reads both directions message by message: text the client sends is
//! filtered like a request body, text the server sends gets the user's own
//! values back. Control frames pass as they come.

use bytes::{Buf, Bytes, BytesMut};
use rand::RngCore;

/// Largest message read (the limit for request bodies).
pub(crate) const MAX_MESSAGE: usize = crate::server::MAX_REQUEST_BODY;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Op {
    Continue,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
}

impl Op {
    fn from_bits(b: u8) -> Option<Op> {
        Some(match b {
            0 => Op::Continue,
            1 => Op::Text,
            2 => Op::Binary,
            8 => Op::Close,
            9 => Op::Ping,
            10 => Op::Pong,
            _ => return None,
        })
    }

    fn bits(self) -> u8 {
        match self {
            Op::Continue => 0,
            Op::Text => 1,
            Op::Binary => 2,
            Op::Close => 8,
            Op::Ping => 9,
            Op::Pong => 10,
        }
    }

    fn control(self) -> bool {
        matches!(self, Op::Close | Op::Ping | Op::Pong)
    }
}

/// Why a stream cannot go on, as a close code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Broken {
    /// 1002: not a frame parda (or a compliant peer) can read.
    Protocol,
    /// 1009
    TooBig,
}

impl Broken {
    pub(crate) fn code(self) -> u16 {
        match self {
            Broken::Protocol => 1002,
            Broken::TooBig => 1009,
        }
    }
}

/// A whole message or a control frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Message {
    pub op: Op,
    pub data: Bytes,
}

/// Reassembles messages from the bytes of one direction.
#[derive(Default)]
pub(crate) struct Reader {
    buf: BytesMut,
    /// The data message being received in fragments.
    partial: Option<(Op, BytesMut)>,
}

impl Reader {
    /// Add bytes; returns the messages that are complete now.
    pub(crate) fn feed(&mut self, bytes: &[u8]) -> Result<Vec<Message>, Broken> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        while let Some(m) = self.next()? {
            out.push(m);
        }
        Ok(out)
    }

    fn next(&mut self) -> Result<Option<Message>, Broken> {
        loop {
            let b = &self.buf[..];
            if b.len() < 2 {
                return Ok(None);
            }
            let fin = b[0] & 0x80 != 0;
            // No extension was negotiated, so the reserved bits must be 0.
            if b[0] & 0x70 != 0 {
                return Err(Broken::Protocol);
            }
            let op = Op::from_bits(b[0] & 0x0f).ok_or(Broken::Protocol)?;
            let masked = b[1] & 0x80 != 0;
            let (len, mut at) = match b[1] & 0x7f {
                126 if b.len() < 4 => return Ok(None),
                126 => (u64::from(u16::from_be_bytes([b[2], b[3]])), 4),
                127 if b.len() < 10 => return Ok(None),
                127 => (
                    u64::from_be_bytes([b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9]]),
                    10,
                ),
                n => (u64::from(n), 2),
            };
            if op.control() && (len > 125 || !fin) {
                return Err(Broken::Protocol);
            }
            let held = self.partial.as_ref().map_or(0, |(_, p)| p.len());
            if len > (MAX_MESSAGE - held.min(MAX_MESSAGE)) as u64 {
                return Err(Broken::TooBig);
            }
            let len = len as usize;
            let mask = if masked {
                if b.len() < at + 4 {
                    return Ok(None);
                }
                let m = [b[at], b[at + 1], b[at + 2], b[at + 3]];
                at += 4;
                Some(m)
            } else {
                None
            };
            if b.len() < at + len {
                return Ok(None);
            }
            self.buf.advance(at);
            let mut data = self.buf.split_to(len);
            if let Some(m) = mask {
                for (i, x) in data.iter_mut().enumerate() {
                    *x ^= m[i % 4];
                }
            }
            if op.control() {
                return Ok(Some(Message {
                    op,
                    data: data.freeze(),
                }));
            }
            let (op, whole) = match (op, self.partial.take()) {
                (Op::Continue, Some((first, mut p))) => {
                    p.extend_from_slice(&data);
                    (first, p)
                }
                (Op::Continue, None) | (_, Some(_)) => return Err(Broken::Protocol),
                (op, None) => (op, data),
            };
            if fin {
                return Ok(Some(Message {
                    op,
                    data: whole.freeze(),
                }));
            }
            self.partial = Some((op, whole));
        }
    }
}

/// One unfragmented frame. Clients must mask (`mask`), servers must not.
pub(crate) fn frame(op: Op, data: &[u8], mask: bool) -> Bytes {
    let mut out = Vec::with_capacity(data.len() + 14);
    out.push(0x80 | op.bits());
    let m = if mask { 0x80 } else { 0 };
    match data.len() {
        n if n < 126 => out.push(m | n as u8),
        n if n <= usize::from(u16::MAX) => {
            out.push(m | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(m | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    if mask {
        let mut key = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut key);
        out.extend_from_slice(&key);
        out.extend(data.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    } else {
        out.extend_from_slice(data);
    }
    Bytes::from(out)
}

/// A close frame with `code` and a short reason.
pub(crate) fn close(code: u16, reason: &str, mask: bool) -> Bytes {
    let mut data = code.to_be_bytes().to_vec();
    let mut n = reason.len().min(120);
    while !reason.is_char_boundary(n) {
        n -= 1;
    }
    data.extend_from_slice(&reason.as_bytes()[..n]);
    frame(Op::Close, &data, mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> Message {
        Message {
            op: Op::Text,
            data: Bytes::copy_from_slice(s.as_bytes()),
        }
    }

    #[test]
    fn frames_round_trip_at_every_size_and_split() {
        for n in [0, 1, 125, 126, 127, 65_535, 65_536, 200_000] {
            let s = "é".repeat(n / 2) + &"x".repeat(n % 2);
            for mask in [false, true] {
                let f = frame(Op::Text, s.as_bytes(), mask);
                let mut r = Reader::default();
                assert_eq!(r.feed(&f).unwrap(), [text(&s)], "{n} {mask}");
                // In pieces, and two frames glued together.
                let two = [&f[..], &f[..]].concat();
                let mut r = Reader::default();
                let mut got = Vec::new();
                for c in two.chunks(two.len() / 7 + 1) {
                    got.extend(r.feed(c).unwrap());
                }
                assert_eq!(got, [text(&s), text(&s)]);
            }
        }
        let f = frame(Op::Text, b"hello", true);
        for cut in 0..f.len() {
            let mut r = Reader::default();
            let mut got = r.feed(&f[..cut]).unwrap();
            got.extend(r.feed(&f[cut..]).unwrap());
            assert_eq!(got, [text("hello")], "{cut}");
        }
    }

    /// A frame header with chosen bits, unmasked.
    fn raw(first: u8, data: &[u8]) -> Vec<u8> {
        let mut v = vec![first, data.len() as u8];
        v.extend_from_slice(data);
        v
    }

    #[test]
    fn fragments_are_joined_around_control_frames() {
        let mut r = Reader::default();
        let mut bytes = raw(0x01, b"Ravi ");
        bytes.extend(raw(0x89, b"p"));
        bytes.extend(raw(0x00, b"Ku"));
        bytes.extend(raw(0x80, b"mar"));
        let got = r.feed(&bytes).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].op, Op::Ping);
        assert_eq!(got[1], text("Ravi Kumar"));
    }

    #[test]
    fn broken_streams_are_errors() {
        for bad in [
            raw(0xC1, b"x"), // compressed (RSV1) without an extension
            raw(0x83, b"x"), // unknown opcode
            raw(0x80, b"x"), // a continuation of nothing
            raw(0x09, b"x"), // a fragmented ping
        ] {
            assert_eq!(
                Reader::default().feed(&bad),
                Err(Broken::Protocol),
                "{bad:?}"
            );
        }
        // A new message inside an unfinished one.
        let mut r = Reader::default();
        r.feed(&raw(0x01, b"a")).unwrap();
        assert_eq!(r.feed(&raw(0x81, b"b")), Err(Broken::Protocol));
        // A length no message may have is refused before it is received.
        let mut huge = vec![0x82, 127];
        huge.extend_from_slice(&(u64::MAX / 2).to_be_bytes());
        assert_eq!(Reader::default().feed(&huge), Err(Broken::TooBig));
    }

    #[test]
    fn close_frames_carry_code_and_reason() {
        let f = close(1008, &"ज".repeat(100), true);
        let got = Reader::default().feed(&f).unwrap();
        assert_eq!(got[0].op, Op::Close);
        assert_eq!(&got[0].data[..2], 1008u16.to_be_bytes());
        assert!(got[0].data.len() <= 125);
        assert!(std::str::from_utf8(&got[0].data[2..]).is_ok());
    }

    proptest::proptest! {
        #[test]
        fn any_bytes_never_panic(v in proptest::collection::vec(proptest::num::u8::ANY, 0..300)) {
            let mut r = Reader::default();
            for c in v.chunks(7) {
                if r.feed(c).is_err() {
                    break;
                }
            }
        }
    }
}
