//! Bitcoin anchoring: periodic checkpoints of qchain written into Bitcoin OP_RETURN outputs.
//!
//! Why: proof-of-stake chains have a "long-range" weakness. Validators who unstaked long ago
//! still hold keys that once signed valid blocks; with enough old keys an attacker could forge
//! an alternative history that a brand-new node can't tell from the real one. Bitcoin's
//! proof-of-work (hash-based, quantum-safe) gives an independent, timestamped record of the
//! real history. A node that holds a Bitcoin-anchored checkpoint refuses any history that
//! disagrees with it.
//!
//! Payload (44 bytes, fits the 80-byte standard OP_RETURN limit):
//!     "QCHN" | height (u64 BE) | block hash (32 bytes)
//! The block hash commits to the whole history before it and to the full state (state_root).

use crate::crypto::Hash;

pub const ANCHOR_INTERVAL: u64 = 10;
pub const MAGIC: &[u8; 4] = b"QCHN";

pub fn payload(height: u64, hash: &Hash) -> Vec<u8> {
    let mut v = MAGIC.to_vec();
    v.extend_from_slice(&height.to_be_bytes());
    v.extend_from_slice(hash);
    v
}

pub fn parse_payload(p: &[u8]) -> Option<(u64, Hash)> {
    if p.len() != 44 || &p[..4] != MAGIC {
        return None;
    }
    Some((u64::from_be_bytes(p[4..12].try_into().ok()?), p[12..44].try_into().ok()?))
}

fn varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let f = *b.get(*i)?;
    *i += 1;
    let n = match f {
        0..=0xfc => return Some(f as u64),
        0xfd => 2,
        0xfe => 4,
        _ => 8,
    };
    let s = b.get(*i..*i + n)?;
    *i += n;
    Some(s.iter().rev().fold(0u64, |a, x| (a << 8) | *x as u64))
}

/// Extract the data pushed by every OP_RETURN output of a raw Bitcoin transaction (legacy or segwit).
pub fn op_returns(raw: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut i = 4; // version
    if raw.get(4) == Some(&0) && raw.get(5) == Some(&1) {
        i = 6; // segwit marker + flag
    }
    for _ in 0..varint(raw, &mut i)? {
        i += 36; // outpoint
        let sl = varint(raw, &mut i)? as usize;
        i = i.checked_add(sl)?.checked_add(4)?; // script + sequence
    }
    let mut out = vec![];
    for _ in 0..varint(raw, &mut i)? {
        i += 8; // value
        let sl = varint(raw, &mut i)? as usize;
        let script = raw.get(i..i.checked_add(sl)?)?;
        i += sl;
        if script.first() == Some(&0x6a) {
            // OP_RETURN <push>
            let (len, at) = match script.get(1)? {
                n @ 1..=75 => (*n as usize, 2),
                0x4c => (*script.get(2)? as usize, 3),
                _ => continue,
            };
            if let Some(d) = script.get(at..at + len) {
                out.push(d.to_vec());
            }
        }
    }
    Some(out)
}

/// A minimal valid raw transaction carrying `data` in an OP_RETURN output (test fixture and
/// proof that the format matches what bitcoin-cli's {"data": ...} output produces).
pub fn raw_tx_with_data(data: &[u8]) -> Vec<u8> {
    let mut t = vec![2, 0, 0, 0, 1]; // version 2, 1 input
    t.extend_from_slice(&[7u8; 32]); // prev txid
    t.extend_from_slice(&[0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]); // vout 0, empty script, sequence
    t.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 0]); // 1 output, value 0
    let mut s = vec![0x6a, data.len() as u8];
    s.extend_from_slice(data);
    t.push(s.len() as u8);
    t.extend_from_slice(&s);
    t.extend_from_slice(&[0, 0, 0, 0]); // locktime
    t
}
