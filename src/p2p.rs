//! Post-quantum authenticated, encrypted transport.
//!
//! Handshake (SIGMA-style, 3 messages):
//!   I -> R : chain_id, ML-KEM-768 encaps key, X25519 ephemeral, nonce
//!   R -> I : R's ML-DSA identity, KEM ciphertext, X25519 ephemeral, ML-DSA sig over transcript
//!   I -> R : I's ML-DSA identity, ML-DSA sig over transcript
//! Session keys = SHA3(ML-KEM secret || X25519 secret || transcript). The hybrid means an
//! attacker must break BOTH the lattice KEM and X25519; quantum alone (which kills X25519)
//! is not enough. Identities are ML-DSA only. Traffic: ChaCha20-Poly1305 (256-bit key,
//! Grover leaves 128-bit security), one key per direction, counter nonces.

use crate::chain::{Account, Block, Header, Tx, Unbond, ValInfo, Vote};
use crate::crypto::*;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

const MAX_FRAME: usize = 16 << 20;

/// Everything nodes and clients say to each other.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum Msg {
    /// `listen` = the address this node accepts connections on (for peer discovery).
    Hello { height: u64, listen: Option<String> },
    GetPeers,
    Peers(Vec<String>),
    Tx(Tx),
    Proposal(Block),
    /// A vote carries the header it signs, so double-signing is provable from votes alone.
    Vote { header: Header, vote: Vote },
    Commit(Block),
    GetBlocks { from: u64 },
    Blocks(Vec<Block>),
    GetAccount(Address),
    Account { acct: Account, height: u64 },
    GetStatus,
    Status { height: u64, tip: Hash, round: u32, mempool: usize, peers: usize, active: usize, power: u64 },
    GetValidators,
    Validators { height: u64, tip: Hash, list: Vec<(Address, ValInfo)>, unbonding: Vec<Unbond>, delegations: Vec<(Address, Address, u64)>, minted: u64, burned: u64 },
    Ack(String),
}

#[derive(Serialize, Deserialize)]
struct Hs1 {
    chain_id: u32,
    kem_ek: Vec<u8>,
    x_pub: [u8; 32],
    nonce: [u8; 32],
}
#[derive(Serialize, Deserialize, Clone)]
struct Hs2 {
    id_pk: Vec<u8>,
    kem_ct: Vec<u8>,
    x_pub: [u8; 32],
    sig: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
struct Hs3 {
    id_pk: Vec<u8>,
    sig: Vec<u8>,
}

fn err(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.to_string())
}

fn write_frame(s: &mut TcpStream, data: &[u8]) -> io::Result<()> {
    let mut buf = Vec::with_capacity(4 + data.len());
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
    s.write_all(&buf)
}

fn read_frame(s: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(err("frame too large"));
    }
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf)?;
    Ok(buf)
}

fn nonce(n: u64) -> Nonce {
    let mut b = [0u8; 12];
    b[4..].copy_from_slice(&n.to_be_bytes());
    *Nonce::from_slice(&b)
}

pub struct Writer {
    s: TcpStream,
    aead: ChaCha20Poly1305,
    n: u64,
}

impl Writer {
    pub fn send(&mut self, m: &Msg) -> io::Result<()> {
        let pt = bincode::serialize(m).map_err(|_| err("encode"))?;
        let ct = self.aead.encrypt(&nonce(self.n), pt.as_ref()).map_err(|_| err("encrypt"))?;
        self.n += 1;
        write_frame(&mut self.s, &ct)
    }
    pub fn close(&self) {
        let _ = self.s.shutdown(Shutdown::Both);
    }
}

pub struct Reader {
    s: TcpStream,
    aead: ChaCha20Poly1305,
    n: u64,
}

impl Reader {
    /// Any modified, reordered, replayed or injected frame fails AEAD and kills the connection.
    pub fn recv(&mut self) -> io::Result<Msg> {
        let ct = read_frame(&mut self.s)?;
        let pt = self.aead.decrypt(&nonce(self.n), ct.as_ref()).map_err(|_| err("AEAD auth failed"))?;
        self.n += 1;
        de(&pt).ok_or_else(|| err("bad message"))
    }
    pub fn set_timeout(&self, d: Option<Duration>) {
        let _ = self.s.set_read_timeout(d);
    }
}

fn session(kem_ss: &[u8], x_ss: &[u8], t2: &Hash) -> (Key, Key) {
    let mut m = b"qchain/p2p/v1/keys".to_vec();
    m.extend_from_slice(kem_ss);
    m.extend_from_slice(x_ss);
    m.extend_from_slice(t2);
    let k = sha3(&m);
    let i2r = sha3(&[&k[..], b"i2r"].concat());
    let r2i = sha3(&[&k[..], b"r2i"].concat());
    (*Key::from_slice(&i2r), *Key::from_slice(&r2i))
}

fn transcript2(hs1: &[u8], hs2: &Hs2) -> Hash {
    let mut unsigned = hs2.clone();
    unsigned.sig.clear();
    let mut m = hs1.to_vec();
    m.extend_from_slice(&bincode::serialize(&unsigned).unwrap());
    sha3(&m)
}

fn finish(s: TcpStream, send: Key, recv: Key) -> io::Result<(Reader, Writer)> {
    s.set_read_timeout(None)?;
    s.set_nodelay(true)?;
    let r = Reader { s: s.try_clone()?, aead: ChaCha20Poly1305::new(&recv), n: 0 };
    let w = Writer { s, aead: ChaCha20Poly1305::new(&send), n: 0 };
    Ok((r, w))
}

/// Dialing side. Returns channel halves and the peer's verified ML-DSA public key.
pub fn connect(mut s: TcpStream, me: &Keypair, chain_id: u32) -> io::Result<(Reader, Writer, Vec<u8>)> {
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    let (ek, dk) = ml_kem_768::KG::try_keygen().map_err(|_| err("kem keygen"))?;
    let x_sk = x25519_dalek::EphemeralSecret::random_from_rng(OsRng);
    let x_pub = x25519_dalek::PublicKey::from(&x_sk).to_bytes();
    let mut n = [0u8; 32];
    OsRng.fill_bytes(&mut n);
    let hs1 = bincode::serialize(&Hs1 { chain_id, kem_ek: ek.into_bytes().to_vec(), x_pub, nonce: n }).unwrap();
    write_frame(&mut s, &hs1)?;

    let hs2: Hs2 = de(&read_frame(&mut s)?).ok_or_else(|| err("bad hs2"))?;
    let t2 = transcript2(&hs1, &hs2);
    if !verify(&hs2.id_pk, &t2, &hs2.sig, CTX_P2P) {
        return Err(err("responder signature invalid"));
    }
    let ct = <[u8; ml_kem_768::CT_LEN]>::try_from(hs2.kem_ct.as_slice()).map_err(|_| err("ct len"))?;
    let ct = ml_kem_768::CipherText::try_from_bytes(ct).map_err(|_| err("ct"))?;
    let kem_ss = dk.try_decaps(&ct).map_err(|_| err("decaps"))?.into_bytes();
    let x_ss = x_sk.diffie_hellman(&x25519_dalek::PublicKey::from(hs2.x_pub));
    if !x_ss.was_contributory() {
        return Err(err("low-order x25519 point"));
    }
    let t3 = sha3(&[&t2[..], &me.pk[..]].concat());
    write_frame(&mut s, &bincode::serialize(&Hs3 { id_pk: me.pk.clone(), sig: me.sign(&t3, CTX_P2P) }).unwrap())?;

    let (i2r, r2i) = session(&kem_ss, x_ss.as_bytes(), &t2);
    let (r, w) = finish(s, i2r, r2i)?;
    Ok((r, w, hs2.id_pk))
}

/// Listening side.
pub fn accept(mut s: TcpStream, me: &Keypair, chain_id: u32) -> io::Result<(Reader, Writer, Vec<u8>)> {
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    let hs1_raw = read_frame(&mut s)?;
    let hs1: Hs1 = de(&hs1_raw).ok_or_else(|| err("bad hs1"))?;
    if hs1.chain_id != chain_id {
        return Err(err("wrong chain id"));
    }
    let ek = <[u8; ml_kem_768::EK_LEN]>::try_from(hs1.kem_ek.as_slice()).map_err(|_| err("ek len"))?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek).map_err(|_| err("ek"))?;
    let (kem_ss, ct) = ek.try_encaps().map_err(|_| err("encaps"))?;
    let x_sk = x25519_dalek::EphemeralSecret::random_from_rng(OsRng);
    let x_pub = x25519_dalek::PublicKey::from(&x_sk).to_bytes();

    let mut hs2 = Hs2 { id_pk: me.pk.clone(), kem_ct: ct.into_bytes().to_vec(), x_pub, sig: vec![] };
    let t2 = transcript2(&hs1_raw, &hs2);
    hs2.sig = me.sign(&t2, CTX_P2P);
    write_frame(&mut s, &bincode::serialize(&hs2).unwrap())?;

    let hs3: Hs3 = de(&read_frame(&mut s)?).ok_or_else(|| err("bad hs3"))?;
    let t3 = sha3(&[&t2[..], &hs3.id_pk[..]].concat());
    if !verify(&hs3.id_pk, &t3, &hs3.sig, CTX_P2P) {
        return Err(err("initiator signature invalid"));
    }
    let x_ss = x_sk.diffie_hellman(&x25519_dalek::PublicKey::from(hs1.x_pub));
    if !x_ss.was_contributory() {
        return Err(err("low-order x25519 point"));
    }
    let (i2r, r2i) = session(&kem_ss.into_bytes(), x_ss.as_bytes(), &t2);
    let (r, w) = finish(s, r2i, i2r)?;
    Ok((r, w, hs3.id_pk))
}
