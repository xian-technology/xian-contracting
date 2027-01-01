//! Offline XPR2 interoperability experiment. Only built into the test binary.
//! Expansion alone establishes no authority. The ordinary verifier must still
//! check the complete XMP1 bytes against the signed scope and actual ledger.
use crate::{
    lattice,
    wire::{AUTH, COIN, DISCLOSURE, PACKET},
    Error,
};

mod corpus;
mod tests;

#[derive(Clone, Copy)]
struct Digits {
    width: usize,
    radix: u64,
    group: usize,
    bits: usize,
    offset: u64,
}

const Q: Digits = Digits {
    width: 28,
    radix: 167_770_241,
    group: 2,
    bits: 55,
    offset: 0,
};
const SHIFTED: Digits = Digits {
    width: 32,
    offset: 1 << 31,
    ..Q
};
const TERNARY: Digits = Digits {
    width: 2,
    radix: 3,
    group: 16,
    bits: 26,
    offset: 0,
};
const SMALL: Digits = Digits {
    width: 11,
    radix: 1131,
    group: 6,
    bits: 61,
    offset: 0,
};

fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8], Error> {
    input.split_off(..n).ok_or(Error::Format)
}

#[derive(Default)]
struct Bits {
    word: u128,
    count: usize,
}

impl Bits {
    fn push(&mut self, value: u64, width: usize) {
        self.word |= (value as u128) << self.count;
        self.count += width;
    }

    fn pop(&mut self, width: usize) -> u64 {
        let v = (self.word & ((1u128 << width) - 1)) as u64;
        self.word >>= width;
        self.count -= width;
        v
    }

    fn read(&mut self, src: &mut &[u8], width: usize) -> Result<u64, Error> {
        while self.count < width {
            self.push(
                src.split_off_first().copied().ok_or(Error::Format)?.into(),
                8,
            );
        }
        Ok(self.pop(width))
    }
}

impl Digits {
    // All counts and bit widths are fixed by the local schema, never by input.
    fn decode(self, src: &mut &[u8], count: usize, out: &mut Vec<u8>) -> Result<(), Error> {
        let mut reader = Bits::default();
        let mut writer = Bits::default();
        debug_assert!(count.is_multiple_of(self.group));
        for _ in 0..count / self.group {
            let mut code = reader.read(src, self.bits)?;
            for _ in 0..self.group {
                writer.push(code % self.radix + self.offset, self.width);
                code /= self.radix;
                while writer.count >= 8 {
                    out.push(writer.pop(8) as u8);
                }
            }
            // Reject unused codewords. Truncating the quotient would create aliases.
            if code != 0 {
                return Err(Error::Format);
            }
        }
        debug_assert_eq!((reader.count, writer.count), (0, 0));
        Ok(())
    }
}

fn responses(src: &mut &[u8], n: usize, out: &mut Vec<u8>) -> Result<(), Error> {
    // Exclusive upper bound 76693^16, big endian, as in native/codec.c.
    const LIMIT: [u8; 33] = [
        12, 95, 8, 166, 203, 249, 81, 188, 47, 164, 225, 63, 83, 46, 156, 222, 60, 226, 198, 34,
        191, 124, 145, 18, 36, 208, 246, 28, 227, 53, 74, 12, 193,
    ];
    for pair in take(src, n * 8 * 65)?.as_chunks::<65>().0 {
        for (high, low) in [(pair[0] >> 4, &pair[1..33]), (pair[0] & 15, &pair[33..])] {
            let start = out.len();
            out.push(high);
            out.extend_from_slice(low);
            if out[start..] >= LIMIT[..] {
                return Err(Error::Format);
            }
        }
    }
    Ok(())
}

fn proof_prefix(src: &mut &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    Q.decode(src, 5 * 256, out)?;
    SHIFTED.decode(src, 256, out)?;
    Q.decode(src, 256, out)?;
    out.extend_from_slice(take(src, 5120 + 32)?);
    TERNARY.decode(src, 256, out)
}

fn proof(src: &mut &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    proof_prefix(src, out)?;
    responses(src, 49, out)?;
    SMALL.decode(src, 51 * 256, out)?;
    responses(src, 10, out)?;
    out.extend_from_slice(take(src, 6144)?);
    Ok(())
}

fn output(
    src: &mut &[u8],
    out: &mut Vec<u8>,
    disclosure: Option<&[u8]>,
    payout: bool,
) -> Result<(), Error> {
    Q.decode(src, 4 * 256, out)?;
    if let Some(data) = disclosure {
        let mut coin = [0; COIN];
        lattice::run(3, data, &mut coin, Error::Opening)?;
        out.extend_from_slice(&coin);
    } else {
        Q.decode(src, 5 * 256, out)?;
    }
    if payout {
        out.resize(out.len() + PACKET, 0);
    } else {
        out.extend_from_slice(take(src, PACKET)?);
    }
    Ok(())
}

struct Frame<'a> {
    op: u8,
    fields: &'a [u8],
    tail: &'a [u8],
    raw_len: usize,
}

fn parse(frame: &[u8]) -> Result<Frame<'_>, Error> {
    let mut src = frame.strip_prefix(b"XPR2").ok_or(Error::Format)?;
    let op = *src.split_off_first().ok_or(Error::Format)?;
    let (tail_size, raw_len) = match (op, frame.len()) {
        (1, 11193) => (2 * DISCLOSURE, 20281),
        (2, 94869) => (2 * AUTH, 97241),
        (3, 89365) => (32 + DISCLOSURE + 2 * AUTH, 97742),
        _ => return Err(Error::Format),
    };
    let tail = src
        .split_off(src.len() - tail_size..)
        .ok_or(Error::Format)?;
    Ok(Frame {
        op,
        fields: src,
        tail,
        raw_len,
    })
}

fn body(op: u8, src: &mut &[u8], tail: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    if op == 1 {
        for disclosure in tail.as_chunks::<DISCLOSURE>().0 {
            output(src, out, Some(disclosure), false)?;
        }
        return Ok(());
    }
    out.extend_from_slice(take(src, 512)?);
    let payout = (op == 3).then(|| &tail[32..32 + DISCLOSURE]);
    output(src, out, payout, payout.is_some())?;
    output(src, out, None, false)?;
    proof(src, out)
}

fn expand(frame: &[u8]) -> Result<Vec<u8>, Error> {
    let Frame {
        op,
        mut fields,
        tail,
        raw_len,
    } = parse(frame)?;
    let mut out = Vec::with_capacity(raw_len);
    out.extend_from_slice(b"XMP1");
    out.push(op);
    body(op, &mut fields, tail, &mut out)?;
    out.extend_from_slice(tail);
    if !fields.is_empty() || out.len() != raw_len {
        return Err(Error::Format);
    }
    Ok(out)
}
