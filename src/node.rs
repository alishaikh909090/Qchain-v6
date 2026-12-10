//! Node: P2P networking with peer discovery and DoS limits, mempool, proof-of-stake BFT
//! consensus, slashing detection, sync, storage, and the HTTP API / faucet backend.
//!
//! Consensus (per height):
//!   - leader = stake-weighted pick seeded by (prev hash, height, round); rounds time out.
//!   - the leader proposes; each active validator fully validates and votes (ML-DSA sig).
//!   - SAFETY RULE: a validator votes for at most ONE block per height and persists that lock
//!     before voting. Two >2/3-stake quorums must share >1/3 of stake, so a conflicting
//!     finalization requires >1/3 of stake to double-sign, which is provable and gets slashed.
//!   - every node watches votes; a validator signing two blocks at one height is reported
//!     on-chain automatically (Evidence tx) and loses its entire stake.
//!
//! Public-network hardening:
//!   - peer discovery: nodes advertise their listen address and exchange peer lists
//!   - inbound connection cap, bounded per-peer send queues (slow peers get dropped)
//!   - per-peer message rate limit; offenders are disconnected and their identity banned
//!   - per-sender mempool cap

use crate::api::{ApiReply, ApiReq};
use crate::chain::*;
use crate::crypto::*;
use crate::p2p::{self, Msg};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, sync_channel, RecvTimeoutError, Sender, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const BLOCK_TIME: Duration = Duration::from_millis(1000);
const ROUND_TIMEOUT: Duration = Duration::from_millis(3000);
const REBROADCAST: Duration = Duration::from_millis(1500);
const SYNC_GRACE: Duration = Duration::from_millis(3000);
const SYNC_BATCH: usize = 200;
const MEMPOOL_MAX: usize = 10_000;
const MEMPOOL_PER_SENDER: usize = 64;
const MAX_INBOUND: usize = 128;
const MAX_OUTBOUND: usize = 16;
const MAX_KNOWN_PEERS: usize = 1000;
const SEND_QUEUE: usize = 4096;
const BAN_TIME: Duration = Duration::from_secs(60);
/// token bucket: (refill per second, burst)
const RATE_NODE: (f64, f64) = (500.0, 2000.0);
const RATE_CLIENT: (f64, f64) = (50.0, 200.0);
pub const FAUCET_AMOUNT: u64 = 20_000;
pub const FAUCET_COOLDOWN_BLOCKS: u64 = 100;

pub fn load_genesis(dir: &Path) -> Genesis {
    de(&fs::read(dir.join("genesis.bin")).expect("read genesis.bin")).expect("parse genesis")
}

pub fn load_seed(dir: &Path, name: &str) -> [u8; 32] {
    let h = fs::read_to_string(dir.join("keys").join(format!("{name}.seed")))
        .unwrap_or_else(|_| panic!("no key file keys/{name}.seed"));
    hex::decode(h.trim()).expect("hex").try_into().expect("32 bytes")
}

/// A peer address worth dialing: parses, has a port, isn't 0.0.0.0.
pub fn valid_peer_addr(a: &str) -> bool {
    a.parse::<SocketAddr>().is_ok_and(|s| s.port() != 0 && !s.ip().is_unspecified())
}

pub enum Ev {
    Up { pid: u64, tx: SyncSender<Msg>, pk: Vec<u8>, dial: bool },
    In { pid: u64, msg: Msg },
    Down { pid: u64 },
    Api { req: ApiReq, reply: Sender<ApiReply> },
}

static NEXT_PID: AtomicU64 = AtomicU64::new(1);

/// Networking state shared between the node loop and connection/dialer threads.
struct Net {
    key: Arc<Keypair>,
    chain_id: u32,
    ev: Sender<Ev>,
    connected: Mutex<HashSet<String>>,
    dialing: Mutex<HashSet<String>>,
    self_addrs: Mutex<HashSet<String>>,
    banned: Mutex<HashMap<Address, Instant>>,
    inbound: AtomicUsize,
}

impl Net {
    fn is_banned(&self, a: &Address) -> bool {
        self.banned.lock().unwrap().get(a).is_some_and(|t| *t > Instant::now())
    }
    /// Start a persistent dialer for `addr` (reconnects while not connected).
    fn ensure_dialer(self: &Arc<Self>, addr: String) {
        if !valid_peer_addr(&addr) || self.self_addrs.lock().unwrap().contains(&addr) {
            return;
        }
        {
            let mut d = self.dialing.lock().unwrap();
            if d.len() >= MAX_OUTBOUND || !d.insert(addr.clone()) {
                return;
            }
        }
        let net = self.clone();
        thread::spawn(move || loop {
            if net.self_addrs.lock().unwrap().contains(&addr) {
                break;
            }
            if !net.connected.lock().unwrap().contains(&addr) {
                if let Ok(s) = TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_secs(5)) {
                    run_conn(s, Some(addr.clone()), net.clone());
                }
            }
            thread::sleep(Duration::from_millis(2000));
        });
    }
}

fn run_conn(s: TcpStream, dial_addr: Option<String>, net: Arc<Net>) {
    let dial = dial_addr.is_some();
    let hs = if dial { p2p::connect(s, &net.key, net.chain_id) } else { p2p::accept(s, &net.key, net.chain_id) };
    let (mut r, mut w, pk) = match hs {
        Ok(x) => x,
        Err(e) => {
            if !dial {
                println!("  handshake rejected: {e}");
            }
            return;
        }
    };
    let addr = address_of(&pk);
    if addr == net.key.address() {
        if let Some(a) = dial_addr {
            net.self_addrs.lock().unwrap().insert(a); // dialed ourselves; never again
        }
        return;
    }
    if net.is_banned(&addr) {
        return;
    }
    let pid = NEXT_PID.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = sync_channel::<Msg>(SEND_QUEUE);
    if net.ev.send(Ev::Up { pid, tx, pk, dial }).is_err() {
        return;
    }
    thread::spawn(move || {
        for m in rx {
            if w.send(&m).is_err() {
                break;
            }
        }
        w.close();
    });
    while let Ok(msg) = r.recv() {
        if net.ev.send(Ev::In { pid, msg }).is_err() {
            break;
        }
    }
    let _ = net.ev.send(Ev::Down { pid });
}

struct Peer {
    tx: SyncSender<Msg>,
    addr: Address,
    dial: bool,
    /// Sent Hello = a node (gets gossip). Otherwise a client (gets Acks).
    node: bool,
    listen: Option<String>,
    tokens: f64,
    refill: Instant,
}

struct Node {
    name: String,
    me: Address,
    key: Arc<Keypair>,
    net: Arc<Net>,
    advertise: Option<String>,
    chain: Chain,
    genesis_bytes: Vec<u8>,
    data: PathBuf,
    store: File,
    peers: HashMap<u64, Peer>,
    kick: RefCell<Vec<u64>>,
    known_peers: BTreeSet<String>,
    mempool: Vec<Tx>,
    mempool_ids: HashSet<Hash>,
    round: u32,
    round_start: Instant,
    last_commit: Instant,
    proposed_in: Option<u32>,
    last_rebroadcast: Instant,
    proposals: HashMap<Hash, Block>,
    votes: HashMap<Hash, BTreeMap<Address, Vote>>,
    first_vote: HashMap<Address, (Header, Vote)>,
    reported: HashSet<Address>,
    late_votes: BTreeMap<Address, Vote>,
    locked: Option<Hash>,
    unjail_sent: u64,
    was_active: bool,
    faucet: Option<Keypair>,
    faucet_given: HashMap<String, u64>,
}

/// Atomically replace tip.bin (newest block, with its votes).
fn write_tip(dir: &Path, b: &Block) {
    let tmp = dir.join("tip.bin.tmp");
    let mut f = File::create(&tmp).unwrap();
    f.write_all(&bincode::serialize(b).unwrap()).unwrap();
    f.sync_all().unwrap();
    fs::rename(&tmp, dir.join("tip.bin")).unwrap();
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

impl Node {
    fn log(&self, s: String) {
        println!("[{} #{}] {}", self.name, self.chain.height(), s);
    }
    fn next_height(&self) -> u64 {
        self.chain.height() + 1
    }
    fn active(&self) -> bool {
        self.chain.state.validators.get(&self.me).is_some_and(|v| v.active())
    }
    fn push(&self, pid: u64, p: &Peer, m: Msg) {
        if let Err(TrySendError::Full(_)) = p.tx.try_send(m) {
            self.kick.borrow_mut().push(pid); // peer can't keep up: drop it
        }
    }
    fn send(&self, pid: u64, m: Msg) {
        if let Some(p) = self.peers.get(&pid) {
            self.push(pid, p, m);
        }
    }
    fn broadcast(&self, m: Msg, except: Option<u64>) {
        for (pid, p) in &self.peers {
            if Some(*pid) != except && p.node {
                self.push(*pid, p, m.clone());
            }
        }
    }
    fn reply_client(&self, pid: u64, text: String) {
        if let Some(p) = self.peers.get(&pid) {
            if !p.node {
                self.push(pid, p, Msg::Ack(text));
            }
        }
    }
    fn drop_peer(&mut self, pid: u64) {
        if let Some(p) = self.peers.remove(&pid) {
            if let Some(l) = &p.listen {
                self.net.connected.lock().unwrap().remove(l);
            }
        }
    }

    // ---------- persistence ----------
    fn lock_path(&self) -> PathBuf {
        self.data.join("lock.bin")
    }
    fn persist_lock(&self, b: &Block) {
        let tmp = self.data.join("lock.tmp");
        fs::write(&tmp, bincode::serialize(&(b.header.height, b)).unwrap()).expect("write lock");
        fs::rename(tmp, self.lock_path()).expect("rename lock");
    }
    fn load_lock(&mut self) {
        if let Some((h, b)) = fs::read(self.lock_path()).ok().and_then(|x| de::<(u64, Block)>(&x)) {
            if h == self.next_height() {
                let hash = b.header.hash();
                self.log(format!("restored vote lock on {} from disk", short(&hash)));
                self.proposals.insert(hash, b);
                self.locked = Some(hash);
            }
        }
    }
    fn learn_peer(&mut self, a: String) {
        if Some(&a) == self.advertise.as_ref() || !valid_peer_addr(&a) || self.known_peers.len() >= MAX_KNOWN_PEERS {
            return;
        }
        if self.known_peers.insert(a.clone()) {
            let list: Vec<&str> = self.known_peers.iter().map(|s| s.as_str()).collect();
            let _ = fs::write(self.data.join("peers.txt"), list.join("\n"));
        }
        self.net.ensure_dialer(a);
    }

    // ---------- own transactions (evidence, unjail, faucet) ----------
    fn submit_signed(&mut self, kp_is_faucet: bool, kind: TxKind) -> Tx {
        let (kp, who) = if kp_is_faucet {
            let f = self.faucet.as_ref().unwrap();
            (f, f.address())
        } else {
            (self.key.as_ref(), self.me)
        };
        let pending = self.mempool.iter().filter(|t| t.sender() == who).count() as u64;
        let nonce = self.chain.state.acct(&who).nonce + pending;
        let mut tx = Tx::build(kp, kind, 0, nonce, self.chain.chain_id);
        if self.chain.state.acct(&who).pk.is_some() {
            tx = tx.without_pk();
        }
        self.mempool_ids.insert(tx.id());
        self.mempool.push(tx.clone());
        self.broadcast(Msg::Tx(tx.clone()), None);
        tx
    }
    fn submit_own(&mut self, kind: TxKind) {
        self.submit_signed(false, kind);
    }

    // ---------- consensus ----------
    fn reset_height(&mut self) {
        self.round = 0;
        self.round_start = Instant::now();
        self.last_commit = Instant::now();
        self.proposed_in = None;
        self.proposals.clear();
        self.votes.clear();
        self.first_vote.clear();
        self.locked = None;
    }

    fn commit_block(&mut self, b: Block, announce: bool, from: Option<u64>) -> bool {
        let hash = b.header.hash();
        let before = self.chain.state.validators.clone();
        if let Err(e) = self.chain.commit(b.clone()) {
            self.log(format!("REJECT block {}: {:?}", short(&hash), e));
            if let Some(pid) = from {
                self.reply_client(pid, format!("rejected block: {e:?}"));
            }
            return false;
        }
        // disk layout: blocks.bin = finalized blocks WITHOUT their votes (certificate is in the next block),
        // tip.bin = the newest block with its own votes. Order matters for crash safety.
        let n = self.chain.blocks.len();
        if n >= 3 {
            let bytes = bincode::serialize(&self.chain.blocks[n - 2]).unwrap();
            self.store.write_all(&(bytes.len() as u32).to_be_bytes()).unwrap();
            self.store.write_all(&bytes).unwrap();
            self.store.sync_data().unwrap();
        }
        write_tip(&self.data, &b);
        let s = &self.chain.state;
        println!(
            "[{}] FINAL #{} {} txs={} votes={} active={} power={} proposer={} round={}",
            self.name, b.header.height, short(&hash), b.txs.len(), b.votes.len(),
            s.active_set().len(), s.total_power(), short(&b.header.proposer), b.header.round
        );
        for (a, v) in &s.validators {
            let old = before.get(a);
            if v.tombstoned && !old.is_some_and(|o| o.tombstoned) {
                self.log(format!("SLASHED validator {} for double-signing: entire stake burned/rewarded, tombstoned", short(a)));
            } else if v.jailed && !old.is_some_and(|o| o.jailed) {
                self.log(format!("JAILED validator {} for downtime (1% slashed, release at #{})", short(a), v.jail_release));
            } else if v.active() && !old.is_some_and(|o| o.active()) {
                self.log(format!("validator {} is now ACTIVE with stake {}", short(a), v.stake));
            }
        }
        // re-check the mempool against the new state; keep future-nonce txs
        let included: HashSet<Hash> = b.txs.iter().map(|t| t.id()).collect();
        let mut pool = std::mem::take(&mut self.mempool);
        pool.retain(|t| !included.contains(&t.id()));
        pool.sort_by_key(|t| t.body.nonce);
        let mut sim = self.chain.state.clone();
        let h = self.next_height();
        for t in pool {
            match apply_tx(&mut sim, &t, self.chain.chain_id, &[0; 32], h) {
                Ok(()) => self.mempool.push(t),
                Err(Reject::BadNonce { expected, got }) if got > expected => self.mempool.push(t),
                Err(_) => {}
            }
        }
        self.mempool_ids = self.mempool.iter().map(|t| t.id()).collect();
        self.late_votes = b.votes.iter().map(|v| (v.validator, v.clone())).collect();
        self.reset_height();
        let now_active = self.active();
        if now_active != self.was_active {
            self.log(format!("this node is {} a validator", if now_active { "now" } else { "no longer" }));
            self.was_active = now_active;
        }
        if announce {
            self.broadcast(Msg::Commit(b), from);
        }
        true
    }

    fn cast_vote(&mut self, header: &Header) {
        let hash = header.hash();
        let v = Vote { validator: self.me, sig: self.key.sign(&hash, CTX_VOTE) };
        self.votes.entry(hash).or_default().insert(self.me, v.clone());
        self.first_vote.entry(self.me).or_insert((header.clone(), v.clone()));
        self.broadcast(Msg::Vote { header: header.clone(), vote: v }, None);
    }

    fn on_proposal(&mut self, b: Block, from: Option<u64>) {
        if b.header.height != self.next_height() {
            return;
        }
        let hash = b.header.hash();
        if !self.proposals.contains_key(&hash) {
            if let Err(e) = self.chain.validate_proposal(&b) {
                self.log(format!("REJECT proposal {}: {:?}", short(&hash), e));
                if let Some(pid) = from {
                    self.reply_client(pid, format!("rejected proposal: {e:?}"));
                }
                return;
            }
            self.proposals.insert(hash, b.clone());
            self.broadcast(Msg::Proposal(b.clone()), from);
        }
        if self.active() {
            match self.locked {
                None => {
                    self.persist_lock(&b); // durable BEFORE the vote leaves this machine
                    self.locked = Some(hash);
                    self.log(format!("vote {} (round {}, {} txs)", short(&hash), b.header.round, b.txs.len()));
                    self.cast_vote(&b.header);
                }
                Some(l) if l == hash => self.cast_vote(&b.header),
                Some(l) => self.log(format!("refuse {}: already voted {} at this height", short(&hash), short(&l))),
            }
        }
        self.try_finalize(hash);
    }

    fn on_vote(&mut self, header: Header, v: Vote, from: u64) {
        let hash = header.hash();
        if header.height == self.chain.height() && hash == self.chain.tip().header.hash() {
            if !self.late_votes.contains_key(&v.validator)
                && self.chain.state.validators.get(&v.validator).is_some_and(|vi| verify(&vi.pk, &hash, &v.sig, CTX_VOTE))
            {
                self.late_votes.insert(v.validator, v.clone());
                self.broadcast(Msg::Vote { header, vote: v }, Some(from));
            }
            return;
        }
        if header.height != self.next_height() {
            return;
        }
        if self.votes.get(&hash).is_some_and(|m| m.contains_key(&v.validator)) {
            return;
        }
        let Some(vi) = self.chain.state.validators.get(&v.validator).filter(|vi| vi.active()) else {
            self.reply_client(from, "rejected vote: not an active validator".into());
            return;
        };
        if !verify(&vi.pk, &hash, &v.sig, CTX_VOTE) {
            self.log(format!("REJECT forged vote claiming validator {}", short(&v.validator)));
            self.reply_client(from, "rejected vote: bad signature".into());
            return;
        }
        match self.first_vote.get(&v.validator) {
            Some((h0, v0)) if h0.hash() != hash => {
                if self.reported.insert(v.validator) {
                    self.log(format!(
                        "DOUBLE-SIGN by {} at height {}: {} vs {} -> submitting evidence",
                        short(&v.validator), header.height, short(&h0.hash()), short(&hash)
                    ));
                    let e = Evidence { offender: v.validator, a: h0.clone(), sig_a: v0.sig.clone(), b: header.clone(), sig_b: v.sig.clone() };
                    self.submit_own(TxKind::Evidence(Box::new(e)));
                    self.reply_client(from, "double-sign detected: evidence submitted, you will be slashed".into());
                }
            }
            None => {
                self.first_vote.insert(v.validator, (header.clone(), v.clone()));
            }
            _ => {}
        }
        self.votes.entry(hash).or_default().insert(v.validator, v.clone());
        self.broadcast(Msg::Vote { header, vote: v }, Some(from));
        self.try_finalize(hash);
    }

    fn try_finalize(&mut self, hash: Hash) {
        let Some(vs) = self.votes.get(&hash) else { return };
        if !self.chain.has_quorum(vs.keys().copied()) {
            return;
        }
        if let Some(mut b) = self.proposals.get(&hash).cloned() {
            let active: HashSet<Address> = self.chain.state.active_set().into_iter().map(|(a, _)| a).collect();
            b.votes = vs.values().filter(|v| active.contains(&v.validator)).cloned().collect();
            self.commit_block(b, true, None);
        }
    }

    fn tick(&mut self) {
        if let Some(v) = self.chain.state.validators.get(&self.me) {
            let h = self.next_height();
            if v.jailed && !v.tombstoned && h >= v.jail_release && self.unjail_sent + 5 < h {
                self.unjail_sent = h;
                self.log("jail period over, submitting Unjail".into());
                self.submit_own(TxKind::Unjail);
            }
        }
        if !self.active() {
            return;
        }
        let h = self.next_height();
        if self.round_start.elapsed() > ROUND_TIMEOUT {
            self.round += 1;
            self.round_start = Instant::now();
            self.proposed_in = None;
            self.log(format!("round timeout -> round {} (leader {})", self.round, short(&self.chain.proposer_for(h, self.round))));
        }
        if let Some(l) = self.locked {
            if self.last_rebroadcast.elapsed() > REBROADCAST {
                self.last_rebroadcast = Instant::now();
                let b = self.proposals[&l].clone();
                self.broadcast(Msg::Proposal(b.clone()), None);
                self.cast_vote(&b.header);
            }
        }
        let leader = self.chain.proposer_for(h, self.round) == self.me;
        if leader && self.proposed_in != Some(self.round) && self.last_commit.elapsed() >= BLOCK_TIME {
            self.proposed_in = Some(self.round);
            let known = self.locked.or_else(|| {
                self.proposals.keys().max_by_key(|k| self.votes.get(*k).map(|m| m.len()).unwrap_or(0)).copied()
            });
            let b = match known {
                Some(k) => self.proposals[&k].clone(),
                None => {
                    let mut pool = self.mempool.clone();
                    pool.sort_by_key(|t| t.body.nonce);
                    let lc: Vec<Vote> = self.late_votes.values().cloned().collect();
                    let (b, dropped) = self.chain.propose(self.me, self.round, &pool, lc, now_ms());
                    for (id, e) in dropped {
                        self.log(format!("drop tx {}: {:?}", short(&id), e));
                        self.mempool_ids.remove(&id);
                        self.mempool.retain(|t| t.id() != id);
                    }
                    b
                }
            };
            self.broadcast(Msg::Proposal(b.clone()), None);
            self.on_proposal(b, None);
        }
    }

    fn on_tx(&mut self, tx: Tx, from: u64) {
        match self.admit_tx(tx, Some(from)) {
            Ok(m) => self.reply_client(from, m),
            Err(w) => self.reply_client(from, format!("rejected: {w}")),
        }
    }

    /// Validate a transaction and put it in the mempool. Ok(message) or Err(reason).
    fn admit_tx(&mut self, tx: Tx, from: Option<u64>) -> Result<String, String> {
        let id = tx.id();
        if self.mempool_ids.contains(&id) {
            return Ok(format!("accepted (already pending) {}", short(&id)));
        }
        let sender = tx.sender();
        let acct = self.chain.state.acct(&sender);
        let why = if tx.body.chain_id != self.chain.chain_id {
            Some("wrong chain id")
        } else if acct.pk.is_none() && tx.pk.is_none() {
            Some("unknown public key: include it in your first transaction")
        } else if !tx.sig_ok_with(acct.pk.as_deref()) {
            Some("bad signature")
        } else if tx.body.nonce < acct.nonce {
            Some("stale nonce (replay)")
        } else if tx.body.cost().is_none_or(|c| c > acct.balance) {
            Some("insufficient funds")
        } else if self.mempool.len() >= MEMPOOL_MAX {
            Some("mempool full")
        } else if self.mempool.iter().filter(|t| t.sender() == sender).count() >= MEMPOOL_PER_SENDER {
            Some("too many pending txs from this sender")
        } else {
            None
        };
        // staking-type txs: dry-run against current state so the sender gets the real reason at once
        // (transfers are covered by the cheap checks above; the dry run clones state, so it only
        // runs for validly-signed, non-transfer txs)
        let dry = if why.is_none() && !matches!(tx.body.kind, TxKind::Transfer { .. }) {
            let mut sim = self.chain.state.clone();
            match apply_tx(&mut sim, &tx, self.chain.chain_id, &[0; 32], self.next_height()) {
                Err(Reject::BadNonce { .. }) | Ok(()) => None,
                Err(e) => Some(format!("{e:?}")),
            }
        } else {
            None
        };
        if let Some(w) = why.map(String::from).or(dry) {
            self.log(format!("REJECT tx {}: {}", short(&id), w));
            return Err(w);
        }
        self.mempool_ids.insert(id);
        self.mempool.push(tx.clone());
        self.broadcast(Msg::Tx(tx), from);
        Ok(format!("accepted {}", short(&id)))
    }

    /// Token-bucket rate limit. Returns false if the peer was cut off.
    fn rate_ok(&mut self, pid: u64) -> bool {
        let Some(p) = self.peers.get_mut(&pid) else { return false };
        let (rate, burst) = if p.node { RATE_NODE } else { RATE_CLIENT };
        p.tokens = (p.tokens + p.refill.elapsed().as_secs_f64() * rate).min(burst);
        p.refill = Instant::now();
        p.tokens -= 1.0;
        if p.tokens >= 0.0 {
            return true;
        }
        let a = p.addr;
        self.net.banned.lock().unwrap().insert(a, Instant::now() + BAN_TIME);
        self.log(format!("RATE LIMIT: {} flooding, disconnected and banned {}s", short(&a), BAN_TIME.as_secs()));
        self.drop_peer(pid);
        false
    }

    fn handle(&mut self, ev: Ev) {
        match ev {
            Ev::Up { pid, tx, pk, dial } => {
                let addr = address_of(&pk);
                // one connection per peer: if both sides dialed, keep the one opened by the lower address
                if let Some((&old, _)) = self.peers.iter().find(|(_, p)| p.addr == addr) {
                    let opener = if dial { self.me } else { addr };
                    if opener == self.me.min(addr) {
                        self.drop_peer(old);
                    } else {
                        return; // dropping `tx` closes the new connection
                    }
                }
                let _ = tx.try_send(Msg::Hello { height: self.chain.height(), listen: self.advertise.clone() });
                let (_, burst) = RATE_CLIENT;
                self.peers.insert(pid, Peer { tx, addr, dial, node: false, listen: None, tokens: burst, refill: Instant::now() });
            }
            Ev::Down { pid } => {
                if let Some(p) = self.peers.get(&pid) {
                    if p.node {
                        self.log(format!("peer {} disconnected", short(&p.addr)));
                    }
                }
                self.drop_peer(pid);
            }
            Ev::Api { req, reply } => {
                let r = self.api(req);
                let _ = reply.send(r);
            }
            Ev::In { pid, msg } => {
                if !self.rate_ok(pid) {
                    return;
                }
                self.on_msg(pid, msg);
            }
        }
        for pid in self.kick.take() {
            self.log("peer send queue full (too slow), disconnecting".into());
            self.drop_peer(pid);
        }
    }

    fn on_msg(&mut self, pid: u64, msg: Msg) {
        match msg {
            Msg::Hello { height, listen } => {
                let Some(p) = self.peers.get_mut(&pid) else { return };
                if !p.node {
                    p.node = true;
                    let (_, burst) = RATE_NODE;
                    p.tokens = burst;
                    let a = p.addr;
                    if let Some(l) = listen.filter(|l| valid_peer_addr(l)) {
                        p.listen = Some(l.clone());
                        self.net.connected.lock().unwrap().insert(l.clone());
                        self.learn_peer(l);
                    }
                    self.log(format!("peer {} connected (PQ handshake ok)", short(&a)));
                    self.send(pid, Msg::GetPeers);
                    if let Some(l) = self.locked {
                        self.send(pid, Msg::Proposal(self.proposals[&l].clone()));
                    }
                }
                if height > self.chain.height() {
                    self.send(pid, Msg::GetBlocks { from: self.next_height() });
                }
            }
            Msg::GetPeers => {
                let list: Vec<String> = self.known_peers.iter().take(50).cloned().collect();
                self.send(pid, Msg::Peers(list));
            }
            Msg::Peers(list) => {
                for a in list.into_iter().take(50) {
                    self.learn_peer(a);
                }
            }
            Msg::Tx(tx) => self.on_tx(tx, pid),
            Msg::Proposal(b) => self.on_proposal(b, Some(pid)),
            Msg::Vote { header, vote } => self.on_vote(header, vote, pid),
            Msg::Commit(b) => {
                let h = b.header.height;
                if h == self.next_height() {
                    self.commit_block(b, true, Some(pid));
                } else if h > self.next_height() {
                    self.send(pid, Msg::GetBlocks { from: self.next_height() });
                }
            }
            Msg::GetBlocks { from } => {
                let start = from.max(1) as usize;
                // one extra block: its last_commit is the certificate of the last block we want to send
                let end = (start + SYNC_BATCH + 1).min(self.chain.blocks.len());
                if start < end {
                    self.send(pid, Msg::Blocks(self.chain.blocks[start..end].to_vec()));
                }
            }
            Msg::Blocks(mut v) => {
                let full = v.len() > SYNC_BATCH;
                // restore certificates from the following block; the last one stays stripped unless it is a tip with votes
                for i in 0..v.len().saturating_sub(1) {
                    if v[i].votes.is_empty() {
                        v[i].votes = v[i + 1].last_commit.clone();
                    }
                }
                let mut n = 0;
                for b in v {
                    if b.header.height == self.next_height() {
                        if b.votes.is_empty() {
                            break; // certificate arrives with the next batch
                        }
                        if !self.commit_block(b, false, Some(pid)) {
                            break;
                        }
                        n += 1;
                    }
                }
                if n > 0 {
                    self.log(format!("synced {n} blocks"));
                    self.last_commit = Instant::now() + SYNC_GRACE - BLOCK_TIME;
                }
                if full {
                    self.send(pid, Msg::GetBlocks { from: self.next_height() });
                }
            }
            Msg::GetAccount(a) => {
                let acct = self.chain.state.acct(&a);
                self.send(pid, Msg::Account { acct, height: self.chain.height() });
            }
            Msg::GetStatus => {
                let s = &self.chain.state;
                let m = Msg::Status {
                    height: self.chain.height(),
                    tip: self.chain.tip().header.hash(),
                    round: self.round,
                    mempool: self.mempool.len(),
                    peers: self.peers.values().filter(|p| p.node).count(),
                    active: s.active_set().len(),
                    power: s.total_power(),
                };
                self.send(pid, m)
            }
            Msg::GetValidators => {
                let s = &self.chain.state;
                let m = Msg::Validators {
                    height: self.chain.height(),
                    tip: self.chain.tip().header.hash(),
                    list: s.validators.iter().map(|(a, v)| (*a, v.clone())).collect(),
                    unbonding: s.unbonding.clone(),
                    delegations: s.delegations.iter().map(|((v, d), a)| (*v, *d, *a)).collect(),
                    minted: s.minted,
                    burned: s.burned,
                };
                self.send(pid, m)
            }
            Msg::Account { .. } | Msg::Status { .. } | Msg::Validators { .. } | Msg::Ack(_) => {}
        }
    }

    // ---------- HTTP API backend ----------
    fn api(&mut self, req: ApiReq) -> ApiReply {
        use crate::api::*;
        match req {
            ApiReq::Status => {
                let s = &self.chain.state;
                ok_json(serde_json::json!({
                    "chain_id": self.chain.chain_id,
                    "height": self.chain.height(),
                    "tip": hex::encode(self.chain.tip().header.hash()),
                    "round": self.round,
                    "peers": self.peers.values().filter(|p| p.node).count(),
                    "known_peers": self.known_peers.len(),
                    "mempool": self.mempool.len(),
                    "validators": s.active_set().len(),
                    "total_stake": s.total_power(),
                    "supply": s.supply(),
                    "minted": s.minted,
                    "burned": s.burned,
                    "faucet": self.faucet.as_ref().map(|f| serde_json::json!({
                        "address": hex::encode(f.address()),
                        "balance": s.acct(&f.address()).balance,
                        "amount": FAUCET_AMOUNT,
                    })),
                    "crypto": {"signatures": "ML-DSA-65 (FIPS 204)", "kem": "ML-KEM-768 (FIPS 203) + X25519", "hash": "SHA3-256"},
                }))
            }
            ApiReq::Blocks { limit } => {
                let n = self.chain.blocks.len();
                let list: Vec<_> = (n.saturating_sub(limit.min(100))..n).rev().filter_map(|i| self.chain.block_full(i)).map(|b| block_summary(&b)).collect();
                ok_json(serde_json::json!(list))
            }
            ApiReq::Block(h) => match self.chain.block_full(h as usize) {
                Some(b) => ok_json(block_full(&b)),
                None => err(404, "no such block"),
            },
            ApiReq::Validators => {
                let s = &self.chain.state;
                let total = s.total_power();
                let list: Vec<_> = s
                    .validators
                    .iter()
                    .map(|(a, v)| {
                        serde_json::json!({
                            "address": hex::encode(a),
                            "stake": v.stake,
                            "delegated": v.delegated,
                            "commission_bps": v.commission_bps,
                            "pending_commission": v.pending_commission.map(|(b, at)| serde_json::json!({"bps": b, "from_height": at})),
                            "power_pct": if v.active() && total > 0 { v.stake as f64 * 100.0 / total as f64 } else { 0.0 },
                            "missed": v.missed,
                            "status": v.status(),
                        })
                    })
                    .collect();
                let ub: Vec<_> = s.unbonding.iter().map(|u| serde_json::json!({"owner": hex::encode(u.owner), "amount": u.amount, "release": u.release})).collect();
                ok_json(serde_json::json!({"height": self.chain.height(), "total_stake": total, "validators": list, "unbonding": ub}))
            }
            ApiReq::AccountTxs(a) => {
                let involves = |t: &Tx| {
                    t.sender() == a
                        || match &t.body.kind {
                            TxKind::Transfer { to, .. } => *to == a,
                            TxKind::Delegate { validator, .. } | TxKind::Undelegate { validator, .. } => *validator == a,
                            TxKind::Evidence(e) => e.offender == a,
                            _ => false,
                        }
                };
                let mut out = vec![];
                'outer: for b in self.chain.blocks.iter().rev() {
                    for t in b.txs.iter().rev() {
                        if involves(t) {
                            out.push(tx_row(b, t));
                            if out.len() >= 100 {
                                break 'outer;
                            }
                        }
                    }
                }
                ok_json(serde_json::json!(out))
            }
            ApiReq::RecentTxs { limit } => {
                let limit = limit.clamp(1, 100);
                let mut out = vec![];
                'outer2: for b in self.chain.blocks.iter().rev() {
                    for t in b.txs.iter().rev() {
                        out.push(tx_row(b, t));
                        if out.len() >= limit {
                            break 'outer2;
                        }
                    }
                }
                ok_json(serde_json::json!(out))
            }
            ApiReq::Account(a) => {
                let s = &self.chain.state;
                let acct = s.acct(&a);
                let v = s.validators.get(&a);
                ok_json(serde_json::json!({
                    "address": hex::encode(a),
                    "balance": acct.balance,
                    "nonce": acct.nonce,
                    "stake": v.map(|v| v.stake).unwrap_or(0),
                    "validator_status": v.map(|v| v.status()),
                    "has_pubkey": acct.pk.is_some(),
                    "pending": self.mempool.iter().filter(|t| t.sender() == a).count(),
                    "delegations": s.delegations.iter().filter(|((_, d), _)| *d == a).map(|((v, _), amt)| serde_json::json!({"validator": hex::encode(v), "amount": amt})).collect::<Vec<_>>(),
                    "unbonding": s.unbonding.iter().filter(|u| u.owner == a).map(|u| serde_json::json!({"amount": u.amount, "release": u.release})).collect::<Vec<_>>(),
                    "height": self.chain.height(),
                }))
            }
            ApiReq::Tx(tx) => match self.admit_tx(tx, None) {
                Ok(m) => ok_json(serde_json::json!({"ok": true, "message": m})),
                Err(w) => err(400, &w),
            },
            ApiReq::Genesis => ApiReply { status: 200, ctype: "application/octet-stream", body: self.genesis_bytes.clone() },
            ApiReq::Faucet { to, ip } => {
                if self.faucet.is_none() {
                    return err(404, "this node runs no faucet");
                }
                let h = self.chain.height();
                let recent = |k: &String, m: &HashMap<String, u64>| m.get(k).is_some_and(|last| h < last + FAUCET_COOLDOWN_BLOCKS);
                let akey = hex::encode(to);
                if recent(&akey, &self.faucet_given) || recent(&ip, &self.faucet_given) {
                    return err(429, &format!("faucet already used by this address or IP; try again in {FAUCET_COOLDOWN_BLOCKS} blocks"));
                }
                let fa = self.faucet.as_ref().unwrap().address();
                let pending: u64 = self.mempool.iter().filter(|t| t.sender() == fa).count() as u64 * FAUCET_AMOUNT;
                if self.chain.state.acct(&fa).balance < FAUCET_AMOUNT + pending {
                    return err(503, "faucet is empty");
                }
                self.faucet_given.insert(akey.clone(), h);
                self.faucet_given.insert(ip, h);
                let tx = self.submit_signed(true, TxKind::Transfer { to, amount: FAUCET_AMOUNT });
                self.log(format!("faucet: {FAUCET_AMOUNT} -> {}", short(&to)));
                ok_json(serde_json::json!({"ok": true, "amount": FAUCET_AMOUNT, "to": akey, "tx": hex::encode(tx.id())}))
            }
        }
    }
}

pub struct NodeOpts {
    pub key: String,
    pub listen: String,
    pub external: Option<String>,
    pub seeds: Vec<String>,
    pub http: Option<String>,
    pub faucet: Option<String>,
}

pub fn run(dir: &Path, o: NodeOpts) {
    let genesis_bytes = fs::read(dir.join("genesis.bin")).expect("read genesis.bin");
    let g = load_genesis(dir);
    let key = Arc::new(Keypair::from_seed(&load_seed(dir, &o.key)));
    let faucet = o.faucet.as_ref().map(|f| Keypair::from_seed(&load_seed(dir, f)));
    let data = dir.join(format!("node-{}", o.key));
    fs::create_dir_all(&data).unwrap();

    // replay stored blocks (full re-validation, nothing trusted from disk)
    let mut chain = Chain::from_genesis(&g);
    // trusted Bitcoin-anchored checkpoints: "<height> <hex block hash>" per line
    for l in fs::read_to_string(dir.join("checkpoints.txt")).unwrap_or_default().lines() {
        let mut it = l.split_whitespace();
        if let (Some(h), Some(x)) = (it.next().and_then(|h| h.parse::<u64>().ok()), it.next().and_then(|x| hex::decode(x).ok())) {
            if let Ok(x) = <Hash>::try_from(x) {
                chain.checkpoints.insert(h, x);
            }
        }
    }
    if !chain.checkpoints.is_empty() {
        println!("[{}] {} trusted checkpoints loaded (latest at height {})", o.key, chain.checkpoints.len(), chain.checkpoints.keys().last().unwrap());
    }
    let path = data.join("blocks.bin");
    // blocks.bin: heights 1..h-1 without votes; tip.bin: block h with its votes
    let mut recs: Vec<(Block, usize)> = vec![];
    if let Ok(mut f) = File::open(&path) {
        let mut buf = vec![];
        f.read_to_end(&mut buf).unwrap();
        let mut i = 0;
        while i + 4 <= buf.len() {
            let len = u32::from_be_bytes(buf[i..i + 4].try_into().unwrap()) as usize;
            let Some(b) = buf.get(i + 4..i + 4 + len).and_then(de::<Block>) else { break };
            i += 4 + len;
            recs.push((b, i));
        }
    }
    let mut tipb: Option<Block> = fs::read(data.join("tip.bin")).ok().and_then(|x| de::<Block>(&x));
    // drop records the tip already covers (crash between the two writes)
    if let Some(t) = &tipb {
        while recs.last().is_some_and(|(b, _)| b.header.height >= t.header.height) {
            recs.pop();
        }
        if t.header.height != recs.len() as u64 + 1 {
            tipb = None; // gap: cannot trust it
        }
    }
    if tipb.is_none() {
        recs.pop(); // last stored block has no certificate without a tip
    }
    let mut seq: Vec<Block> = recs.iter().map(|(b, _)| b.clone()).collect();
    if let Some(t) = tipb {
        seq.push(t);
    }
    for i in 0..seq.len().saturating_sub(1) {
        seq[i].votes = seq[i + 1].last_commit.clone();
    }
    for b in seq {
        if chain.commit(b).is_err() {
            break;
        }
    }
    // normalize disk to what the chain accepted
    {
        let h = chain.height() as usize;
        let keep = if h >= 2 { recs.get(h - 2).map(|r| r.1).unwrap_or(0) } else { 0 };
        let f = OpenOptions::new().create(true).write(true).open(&path).unwrap();
        if f.metadata().unwrap().len() as usize != keep {
            println!("[{}] truncating store to the verified chain", o.key);
        }
        f.set_len(keep as u64).unwrap();
        if h >= 1 {
            write_tip(&data, chain.tip());
        }
    }
    let store = OpenOptions::new().create(true).append(true).open(&path).unwrap();
    let me = key.address();
    let is_val = chain.state.validators.get(&me).is_some_and(|v| v.active());
    // address we tell peers to dial: --external, else the listen address if it is concrete
    let advertise = o.external.clone().or_else(|| Some(o.listen.clone())).filter(|a| valid_peer_addr(a));
    println!(
        "[{}] qchain node up  addr={}  chain_id={}  height={}  validator={}  advertise={}  http={}",
        o.key, short(&me), g.chain_id, chain.height(), is_val,
        advertise.as_deref().unwrap_or("none"), o.http.as_deref().unwrap_or("off")
    );

    let (evtx, evrx) = channel::<Ev>();
    let net = Arc::new(Net {
        key: key.clone(),
        chain_id: g.chain_id,
        ev: evtx.clone(),
        connected: Mutex::new(HashSet::new()),
        dialing: Mutex::new(HashSet::new()),
        self_addrs: Mutex::new(advertise.iter().cloned().collect()),
        banned: Mutex::new(HashMap::new()),
        inbound: AtomicUsize::new(0),
    });

    let listener = TcpListener::bind(&o.listen).expect("bind");
    {
        let net = net.clone();
        thread::spawn(move || {
            for s in listener.incoming().flatten() {
                if net.inbound.load(Ordering::Relaxed) >= MAX_INBOUND {
                    continue; // full: drop the socket
                }
                let net = net.clone();
                thread::spawn(move || {
                    net.inbound.fetch_add(1, Ordering::Relaxed);
                    run_conn(s, None, net.clone());
                    net.inbound.fetch_sub(1, Ordering::Relaxed);
                });
            }
        });
    }
    if let Some(h) = &o.http {
        crate::api::serve(h, evtx.clone());
    }

    // seeds + remembered peers
    let mut known = BTreeSet::new();
    for a in fs::read_to_string(data.join("peers.txt")).unwrap_or_default().lines().chain(o.seeds.iter().map(|s| s.as_str())) {
        if valid_peer_addr(a.trim()) {
            known.insert(a.trim().to_string());
        }
    }
    for a in &known {
        net.ensure_dialer(a.clone());
    }

    let chain_tip_votes: BTreeMap<Address, Vote> = chain.tip().votes.iter().map(|v| (v.validator, v.clone())).collect();
    let mut n = Node {
        name: o.key.clone(),
        me,
        key,
        net,
        advertise,
        chain,
        genesis_bytes,
        data,
        store,
        peers: HashMap::new(),
        kick: RefCell::new(vec![]),
        known_peers: known,
        mempool: vec![],
        mempool_ids: HashSet::new(),
        round: 0,
        round_start: Instant::now(),
        last_commit: Instant::now(),
        proposed_in: None,
        last_rebroadcast: Instant::now(),
        proposals: HashMap::new(),
        votes: HashMap::new(),
        first_vote: HashMap::new(),
        reported: HashSet::new(),
        late_votes: chain_tip_votes,
        locked: None,
        unjail_sent: 0,
        was_active: is_val,
        faucet,
        faucet_given: HashMap::new(),
    };
    n.load_lock();
    loop {
        match evrx.recv_timeout(Duration::from_millis(100)) {
            Ok(ev) => n.handle(ev),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        n.tick();
    }
}
