//! Wallet / ops client: talks to a node over the same post-quantum encrypted transport.

use crate::chain::*;
use crate::crypto::*;
use crate::node::{load_genesis, load_seed};
use std::collections::HashMap;
use crate::p2p::{self, Msg, Reader, Writer};
use rand_core::{OsRng, RngCore};
use std::fs;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub struct Conn {
    r: Reader,
    w: Writer,
}

impl Conn {
    pub fn open(node: &str, key: &Keypair, chain_id: u32) -> std::io::Result<Conn> {
        let s = TcpStream::connect(node)?;
        let (r, w, _) = p2p::connect(s, key, chain_id)?;
        r.set_timeout(Some(Duration::from_secs(10)));
        Ok(Conn { r, w })
    }
    pub fn send(&mut self, m: Msg) {
        self.w.send(&m).expect("send");
    }
    /// Send a request and wait for the first reply matching `want`.
    pub fn ask(&mut self, m: Msg, want: fn(&Msg) -> bool) -> Msg {
        self.send(m);
        loop {
            let r = self.r.recv().expect("no reply from node");
            if want(&r) {
                return r;
            }
        }
    }
    pub fn account(&mut self, a: Address) -> (Account, u64) {
        match self.ask(Msg::GetAccount(a), |m| matches!(m, Msg::Account { .. })) {
            Msg::Account { acct, height } => (acct, height),
            _ => unreachable!(),
        }
    }
    pub fn ack(&mut self, m: Msg) -> String {
        match self.ask(m, |m| matches!(m, Msg::Ack(_))) {
            Msg::Ack(s) => s,
            _ => unreachable!(),
        }
    }
}

fn wallet(dir: &Path, name: &str) -> Keypair {
    Keypair::from_seed(&load_seed(dir, name))
}

/// Resolve a wallet name (keys/<name>.seed) or a hex address.
fn resolve(dir: &Path, who: &str) -> Address {
    if dir.join("keys").join(format!("{who}.seed")).exists() {
        return wallet(dir, who).address();
    }
    hex::decode(who).ok().and_then(|v| v.try_into().ok()).expect("unknown wallet name / bad hex address")
}

pub fn init(dir: &Path, validators: usize, wallets: &[String], chain_id: u32, pubkeys: &[PathBuf]) {
    fs::create_dir_all(dir.join("keys")).unwrap();
    let seed = |name: &str| {
        let mut s = [0u8; 32];
        OsRng.fill_bytes(&mut s);
        fs::write(dir.join("keys").join(format!("{name}.seed")), hex::encode(s)).unwrap();
        Keypair::from_seed(&s)
    };
    // genesis validators: either public keys supplied by their operators (private keys never meet), or generated here
    let vals: Vec<(Vec<u8>, u64)> = if pubkeys.is_empty() {
        (0..validators).map(|i| (seed(&format!("val{i}")).pk, 100_000)).collect()
    } else {
        let mut v: Vec<(Vec<u8>, u64)> = vec![];
        for f in pubkeys {
            let pk = hex::decode(fs::read_to_string(f).unwrap_or_else(|_| panic!("cannot read {}", f.display())).trim()).expect("pubkey file must be hex");
            assert_eq!(pk.len(), fips204::ml_dsa_65::PK_LEN, "{}: not an ML-DSA-65 public key", f.display());
            assert!(!v.iter().any(|(k, _)| *k == pk), "duplicate public key {}", f.display());
            println!("validator {}  from {}", hex::encode(address_of(&pk)), f.display());
            v.push((pk, 100_000));
        }
        v
    };
    let validators = vals.len();
    let mut alloc = vec![];
    for w in wallets {
        let k = seed(w);
        alloc.push((k.address(), 1_000_000));
        println!("wallet {:<8} {}  balance 1000000", w, hex::encode(k.address()));
    }
    let g = Genesis { chain_id, validators: vals, alloc };
    fs::write(dir.join("genesis.bin"), bincode::serialize(&g).unwrap()).unwrap();
    println!("genesis: chain_id={chain_id} validators={validators} x 100000 stake  -> {}", dir.display());
}

/// Create a key locally. The seed file stays on this machine; only the address is shown.
pub fn keygen(dir: &Path, name: &str) {
    fs::create_dir_all(dir.join("keys")).unwrap();
    let p = dir.join("keys").join(format!("{name}.seed"));
    if p.exists() {
        println!("keys/{name}.seed already exists, not overwriting. Address: {}", hex::encode(wallet(dir, name).address()));
        return;
    }
    let mut s = [0u8; 32];
    OsRng.fill_bytes(&mut s);
    fs::write(&p, hex::encode(s)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let pubf = dir.join("keys").join(format!("{name}.pub"));
    fs::write(&pubf, hex::encode(&Keypair::from_seed(&s).pk)).unwrap();
    println!("public key (safe to share, e.g. to be a genesis validator): {}", pubf.display());
    println!("key saved to {}  (BACK THIS FILE UP; anyone with it controls your coins)", p.display());
    println!("address: {}", hex::encode(Keypair::from_seed(&s).address()));
}

/// Fetch genesis.bin over plain HTTP (no TLS dependency). Verify the printed hash with the operator.
pub fn fetch_genesis(dir: &Path, http: &str) {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(http).expect("connect to http endpoint");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(s, "GET /api/genesis HTTP/1.1\r\nHost: {http}\r\nConnection: close\r\n\r\n").unwrap();
    let mut buf = vec![];
    s.read_to_end(&mut buf).expect("read");
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").expect("bad http reply") + 4;
    assert!(buf.starts_with(b"HTTP/1.1 200"), "node refused: {}", String::from_utf8_lossy(&buf[..split.min(60)]));
    let body = &buf[split..];
    let g: crate::chain::Genesis = de(body).expect("reply is not a valid genesis");
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("genesis.bin"), body).unwrap();
    println!("genesis saved: chain_id={} validators={}  sha3={}", g.chain_id, g.validators.len(), hex::encode(sha3(body)));
    println!("compare that hash with the one published by the network operator before trusting it");
}

pub fn status(dir: &Path, node: &str) {
    let g = load_genesis(dir);
    let mut c = Conn::open(node, &Keypair::generate(), g.chain_id).expect("connect");
    if let Msg::Status { height, tip, round, mempool, peers, active, power } = c.ask(Msg::GetStatus, |m| matches!(m, Msg::Status { .. })) {
        println!("{node}  height={height} tip={} round={round} mempool={mempool} peers={peers} validators={active} stake={power}", short(&tip));
    }
}

pub fn balance(dir: &Path, node: &str, who: &str) {
    let g = load_genesis(dir);
    let a = resolve(dir, who);
    let mut c = Conn::open(node, &Keypair::generate(), g.chain_id).expect("connect");
    let (acct, h) = c.account(a);
    println!("{who:<8} balance={:<9} nonce={}  (node {node} @ height {h})", acct.balance, acct.nonce);
}

/// address -> key name for every key in <dir>/keys
fn names(dir: &Path) -> HashMap<Address, String> {
    let mut m = HashMap::new();
    for e in fs::read_dir(dir.join("keys")).into_iter().flatten().flatten() {
        let f = e.file_name().to_string_lossy().to_string();
        if let Some(n) = f.strip_suffix(".seed") {
            m.insert(wallet(dir, n).address(), n.to_string());
        }
    }
    m
}

/// Sign, submit, and wait until the tx is final (sender nonce advances).
fn submit(dir: &Path, node: &str, from: &str, kind: TxKind, fee: u64, label: &str) -> bool {
    let g = load_genesis(dir);
    let k = wallet(dir, from);
    let mut c = Conn::open(node, &Keypair::generate(), g.chain_id).expect("connect");
    let (acct, _) = c.account(k.address());
    let mut tx = Tx::build(&k, kind, fee, acct.nonce, g.chain_id);
    if acct.pk.is_some() {
        tx = tx.without_pk(); // chain already knows our key
    }
    let t = Instant::now();
    let r = c.ack(Msg::Tx(tx));
    println!("{label}: {r}");
    if !r.starts_with("accepted") {
        return false;
    }
    while t.elapsed() < Duration::from_secs(25) {
        std::thread::sleep(Duration::from_millis(200));
        let (a, h) = c.account(k.address());
        if a.nonce > acct.nonce {
            println!("  FINALIZED in block #{h} after {} ms (irreversible)", t.elapsed().as_millis());
            return true;
        }
    }
    println!("  NOT finalized after 25 s (no quorum?) - tx stays pending");
    false
}

pub fn send(dir: &Path, node: &str, from: &str, to: &str, amount: u64, fee: u64) {
    let to_a = resolve(dir, to);
    submit(dir, node, from, TxKind::Transfer { to: to_a, amount }, fee, &format!("send {amount} {from} -> {to}"));
}

pub fn stake(dir: &Path, node: &str, from: &str, amount: u64) {
    submit(dir, node, from, TxKind::Stake { amount }, 1, &format!("stake {amount} by {from}"));
}

pub fn unstake(dir: &Path, node: &str, from: &str, amount: u64) {
    if submit(dir, node, from, TxKind::Unstake { amount }, 1, &format!("unstake {amount} by {from}")) {
        println!("  coins locked (still slashable) for {UNBOND_BLOCKS} blocks, then returned automatically");
    }
}

pub fn delegate(dir: &Path, node: &str, from: &str, validator: &str, amount: u64) {
    let v = resolve(dir, validator);
    submit(dir, node, from, TxKind::Delegate { validator: v, amount }, 1, &format!("delegate {amount} {from} -> validator {validator}"));
}

pub fn undelegate(dir: &Path, node: &str, from: &str, validator: &str, amount: u64) {
    let v = resolve(dir, validator);
    if submit(dir, node, from, TxKind::Undelegate { validator: v, amount }, 1, &format!("undelegate {amount} {from} from {validator}")) {
        println!("  coins locked (still slashable) for {UNBOND_BLOCKS} blocks, then returned automatically");
    }
}

pub fn commission(dir: &Path, node: &str, from: &str, bps: u64) {
    submit(dir, node, from, TxKind::SetCommission { bps }, 1, &format!("{from} sets commission to {}% (an increase applies after {COMMISSION_DELAY} blocks; a decrease at once)", bps as f64 / 100.0));
}

pub fn validators(dir: &Path, node: &str) {
    let g = load_genesis(dir);
    let nm = names(dir);
    let mut c = Conn::open(node, &Keypair::generate(), g.chain_id).expect("connect");
    if let Msg::Validators { height, list, unbonding, delegations, minted, burned, .. } =
        c.ask(Msg::GetValidators, |m| matches!(m, Msg::Validators { .. }))
    {
        let total: u64 = list.iter().filter(|(_, v)| v.active()).map(|(_, v)| v.stake).sum();
        println!("validators @ height {height}  (quorum = >2/3 of {total} active stake)");
        for (a, v) in &list {
            let pct = if v.active() && total > 0 { format!("{:.1}%", v.stake as f64 * 100.0 / total as f64) } else { "-".into() };
            let n = nm.get(a).cloned().unwrap_or_else(|| short(a));
            let own = v.stake - v.delegated;
            let rising = v.pending_commission.map(|(b, at)| format!(" -> {}% from #{at}", b as f64 / 100.0)).unwrap_or_default();
            let del = if v.delegated > 0 || !rising.is_empty() { format!("own={own} delegated={} comm={}%{rising}", v.delegated, v.commission_bps as f64 / 100.0) } else { String::new() };
            println!("  {n:<6} stake={:<7} power={:<6} missed={:<2} {:<22} {del}", v.stake, pct, v.missed, v.status());
        }
        for (val, del, amt) in &delegations {
            println!("  delegation: {} -> {} : {amt}", nm.get(del).cloned().unwrap_or_else(|| short(del)), nm.get(val).cloned().unwrap_or_else(|| short(val)));
        }
        for u in &unbonding {
            println!("  unbonding: {} {} -> released at #{}", nm.get(&u.owner).cloned().unwrap_or_else(|| short(&u.owner)), u.amount, u.release);
        }
        println!("  minted (block rewards)={minted}  burned (slashing)={burned}");
    }
}

/// Make validator `key` sign two different blocks at the same height (the cardinal BFT sin).
pub fn equivocate(dir: &Path, node: &str, key: &str) {
    let g = load_genesis(dir);
    let k = wallet(dir, key);
    // connect under a throwaway identity: the validator's own node already holds one under its key
    let mut c = Conn::open(node, &Keypair::generate(), g.chain_id).expect("connect");
    let tip = match c.ask(Msg::GetStatus, |m| matches!(m, Msg::Status { .. })) {
        Msg::Status { height, .. } => height,
        _ => unreachable!(),
    };
    let last = match c.ask(Msg::GetBlocks { from: tip }, |m| matches!(m, Msg::Blocks(_))) {
        Msg::Blocks(v) => v.into_iter().last().expect("tip block"),
        _ => unreachable!(),
    };
    let mut ha = last.header.clone();
    ha.height = tip + 1;
    ha.prev = last.header.hash();
    ha.time = 1;
    let mut hb = ha.clone();
    hb.time = 2; // different block, same height
    println!("{key} signs block {} AND block {} at height {}", short(&ha.hash()), short(&hb.hash()), tip + 1);
    let va = Vote { validator: k.address(), sig: k.sign(&ha.hash(), CTX_VOTE) };
    let vb = Vote { validator: k.address(), sig: k.sign(&hb.hash(), CTX_VOTE) };
    c.send(Msg::Vote { header: ha, vote: va });
    println!("  node says: {}", c.ack(Msg::Vote { header: hb, vote: vb }));
}

/// Hostile client: tries to cheat a live node over the network.
pub fn attack(dir: &Path, node: &str) {
    let g = load_genesis(dir);
    let eve = Keypair::generate();
    let alice = wallet(dir, "alice");
    let mut c = Conn::open(node, &eve, g.chain_id).expect("connect");
    let (a0, _) = c.account(alice.address());
    println!("attacker 'eve' {} connected to {node}", short(&eve.address()));

    // 1. steal: tx claiming to be from alice, signed by eve
    let mut t = Tx::new(&eve, eve.address(), 500_000, 1, a0.nonce, g.chain_id);
    t.body.from = alice.address();
    t.pk = Some(alice.pk.clone());
    println!("  1. spend alice's coins with eve's signature   -> {}", c.ack(Msg::Tx(t)));

    // 2. replay an old, real tx from the chain
    let old = match c.ask(Msg::GetBlocks { from: 1 }, |m| matches!(m, Msg::Blocks(_))) {
        Msg::Blocks(v) => v.into_iter().flat_map(|b| b.txs).next(),
        _ => None,
    };
    if let Some(tx) = old {
        println!("  2. replay an already-finalized tx             -> {}", c.ack(Msg::Tx(tx)));
    }

    // 3. forge a finalized block: fake votes from all validators, signed by eve
    let tip = match c.ask(Msg::GetStatus, |m| matches!(m, Msg::Status { .. })) {
        Msg::Status { height, .. } => height,
        _ => 0,
    };
    let last = match c.ask(Msg::GetBlocks { from: tip }, |m| matches!(m, Msg::Blocks(_))) {
        Msg::Blocks(v) => v.into_iter().last(),
        _ => None,
    };
    let last_header = last.as_ref().map(|b| b.header.clone()).expect("tip");
    if let Some(last) = last {
        let mut forged = last.clone();
        forged.header.height = tip + 1;
        forged.header.prev = last.header.hash();
        forged.txs.clear();
        forged.header.tx_root = tx_root(&[]);
        let vals = match c.ask(Msg::GetValidators, |m| matches!(m, Msg::Validators { .. })) {
            Msg::Validators { list, .. } => list,
            _ => vec![],
        };
        forged.votes = vals
            .iter()
            .filter(|(_, v)| v.active())
            .map(|(a, _)| Vote { validator: *a, sig: eve.sign(&forged.header.hash(), CTX_VOTE) })
            .collect();
        println!("  3. inject block with forged validator votes   -> {}", c.ack(Msg::Commit(forged)));
    }

    // 4. forge a single vote
    let mut fake = last_header.clone();
    fake.height = tip + 1;
    let v = Vote { validator: wallet(dir, "val0").address(), sig: eve.sign(&fake.hash(), CTX_VOTE) };
    println!("  4. forged vote impersonating val0             -> {}", c.ack(Msg::Vote { header: fake, vote: v }));

    // 5. wrong network
    let r = if Conn::open(node, &eve, g.chain_id + 1).is_err() { "refused: node closed the handshake" } else { "CONNECTED?!" };
    println!("  5. handshake with wrong chain id              -> {r}");

    let (a1, _) = c.account(alice.address());
    println!("  alice balance before={} after={}  ->  {}", a0.balance, a1.balance, if a0.balance == a1.balance { "UNTOUCHED" } else { "CHANGED!" });
}

/// Spam a node with requests as fast as possible; a protected node cuts us off.
pub fn flood(dir: &Path, node: &str) {
    let g = load_genesis(dir);
    let eve = Keypair::generate();
    let mut c = Conn::open(node, &eve, g.chain_id).expect("connect");
    let t = Instant::now();
    let mut sent = 0u32;
    for _ in 0..5000 {
        if c.w.send(&Msg::GetStatus).is_err() {
            break;
        }
        sent += 1;
    }
    c.r.set_timeout(Some(Duration::from_secs(2)));
    let mut answered = 0u32;
    while let Ok(m) = c.r.recv() {
        if matches!(m, Msg::Status { .. }) {
            answered += 1;
        }
    }
    println!(
        "flood: sent {sent} requests in {:?}; node answered {answered} then {}",
        t.elapsed(),
        if answered < sent { "CUT US OFF (rate limit)" } else { "kept serving (no protection!)" }
    );
    let r = Conn::open(node, &eve, g.chain_id);
    println!("flood: reconnect attempt by the same identity -> {}", match r {
        Ok(mut c2) => { if c2.w.send(&Msg::GetStatus).is_err() { "refused".into() } else {
            c2.r.set_timeout(Some(Duration::from_secs(2)));
            if c2.r.recv().is_ok() { "ACCEPTED (not banned)".to_string() } else { "banned (closed immediately)".into() } } }
        Err(_) => "refused".into(),
    });
}

/// Fetch the block at `h` from a node.
fn block_at(c: &mut Conn, h: u64) -> Option<Block> {
    match c.ask(Msg::GetBlocks { from: h }, |m| matches!(m, Msg::Blocks(_))) {
        Msg::Blocks(v) => v.into_iter().find(|b| b.header.height == h),
        _ => None,
    }
}

pub fn checkpoint(dir: &Path, node: &str) {
    use crate::anchor::*;
    let g = load_genesis(dir);
    let mut c = Conn::open(node, &Keypair::generate(), g.chain_id).expect("connect");
    let tip = match c.ask(Msg::GetStatus, |m| matches!(m, Msg::Status { .. })) {
        Msg::Status { height, .. } => height,
        _ => 0,
    };
    let h = tip / ANCHOR_INTERVAL * ANCHOR_INTERVAL;
    if h == 0 {
        return println!("chain height {tip}: no checkpoint yet (first one at height {ANCHOR_INTERVAL})");
    }
    let b = block_at(&mut c, h).expect("block");
    let hash = b.header.hash();
    let p = payload(h, &hash);
    println!("checkpoint  height={h}  block={}  (chain tip {tip})", hex::encode(hash));
    println!("OP_RETURN payload ({} bytes): {}", p.len(), hex::encode(&p));
    println!("\nWrite it to Bitcoin with any wallet that supports OP_RETURN, e.g. Bitcoin Core:");
    println!("  RAW=$(bitcoin-cli createrawtransaction '[]' '{{\"data\":\"{}\"}}')", hex::encode(&p));
    println!("  bitcoin-cli sendrawtransaction $(bitcoin-cli signrawtransactionwithwallet $(bitcoin-cli fundrawtransaction $RAW | jq -r .hex) | jq -r .hex)");
    println!("\nOnce it has ~6 confirmations, publish the Bitcoin txid and add this line to every");
    println!("node's <dir>/checkpoints.txt so it refuses any conflicting history:");
    println!("  {h} {}", hex::encode(hash));
}

pub fn verify_anchor(dir: &Path, node: &str, txhex: &str) {
    use crate::anchor::*;
    let g = load_genesis(dir);
    let raw = hex::decode(txhex.trim()).expect("txhex is not hex");
    let Some(datas) = op_returns(&raw) else { return println!("could not parse that as a Bitcoin transaction") };
    let mut c = Conn::open(node, &Keypair::generate(), g.chain_id).expect("connect");
    let mut found = false;
    for d in datas {
        let Some((h, hash)) = parse_payload(&d) else { continue };
        found = true;
        match block_at(&mut c, h) {
            Some(b) if b.header.hash() == hash => println!("MATCH     anchor says block {h} = {}; this node's block {h} is identical", short(&hash)),
            Some(b) => println!("MISMATCH  anchor says block {h} = {} but this node has {}  -> node is on a different history!", short(&hash), short(&b.header.hash())),
            None => println!("UNKNOWN   anchor is for height {h}, node has not reached it"),
        }
    }
    if !found {
        println!("no qchain anchor (QCHN) found in that transaction");
    }
}
