//! Offline self-test: consensus rules, tx/block attacks, staking and slashing, supply accounting.

use crate::chain::*;
use crate::crypto::*;
use std::time::Instant;

const CID: u32 = 7777;

fn finalize(vals: &[Keypair], mut b: Block, voters: &[usize]) -> Block {
    let hh = b.header.hash();
    for &i in voters {
        b.votes.push(Vote { validator: vals[i].address(), sig: vals[i].sign(&hh, CTX_VOTE) });
    }
    b
}

/// Build the next block from the current leader with full votes from `voters`.
fn next(c: &Chain, vals: &[Keypair], txs: &[Tx], voters: &[usize]) -> (Block, Vec<(Hash, Reject)>) {
    let leader = c.proposer_for(c.height() + 1, 0);
    let lc = c.tip().votes.clone();
    let (b, d) = c.propose(leader, 0, txs, lc, c.height() + 1);
    (finalize(vals, b, voters), d)
}

fn check(label: &str, r: Result<State, Reject>) {
    match r {
        Ok(_) => panic!("{label}: ACCEPTED (bug!)"),
        Err(e) => println!("  {label:<36} -> {e:?}"),
    }
}

pub fn selftest() {
    println!("== qchain selftest: post-quantum proof-of-stake ==\n");
    let t = Instant::now();
    let vals: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
    let (alice, bob, carol, dave) = (Keypair::generate(), Keypair::generate(), Keypair::generate(), Keypair::generate());
    println!("8 ML-DSA-65 keypairs in {:?}; pk {} B, sig {} B", t.elapsed(), alice.pk.len(), alice.sign(b"x", CTX_TX).len());

    let g = Genesis {
        chain_id: CID,
        validators: vals.iter().map(|v| (v.pk.clone(), 100_000)).collect(),
        alloc: vec![(alice.address(), 1_000_000), (bob.address(), 50_000), (dave.address(), 500_000)],
    };
    let mut c = Chain::from_genesis(&g);
    let genesis_supply = c.state.supply();
    let all = [0, 1, 2, 3];

    // block 1: transfers
    let txs = vec![
        Tx::new(&alice, bob.address(), 250_000, 10, 0, CID),
        Tx::new(&alice, carol.address(), 100_000, 10, 1, CID),
    ];
    let (b, d) = next(&c, &vals, &txs, &all);
    assert!(d.is_empty());
    c.commit(b).unwrap();
    println!("block 1 final: 2 transfers, 4/4 votes");

    // block 2: malicious mempool
    let mut forged = Tx::new(&alice, bob.address(), 1, 1, 2, CID);
    forged.body.kind = TxKind::Transfer { to: carol.address(), amount: 600_000 };
    let pool = vec![
        txs[0].clone(),
        forged,
        Tx::new(&carol, bob.address(), 10_000_000, 1, 0, CID),
        Tx::new(&alice, bob.address(), 1, 1, 2, 1),
        Tx::build(&bob, TxKind::Unstake { amount: 5 }, 1, 0, CID),
        Tx::new(&carol, alice.address(), 5_000, 1, 0, CID),
    ];
    let labels = ["replay", "tampered after signing", "overspend", "cross-chain replay", "unstake w/o stake", "valid"];
    let (b, d) = next(&c, &vals, &pool, &[0, 2, 3]);
    println!("\nblock 2 mempool (6 txs, 5 malicious), 1 validator offline:");
    for (i, tx) in pool.iter().enumerate() {
        match d.iter().find(|(id, _)| *id == tx.id()) {
            Some((_, e)) => println!("  REJECTED {:<26} -> {:?}", labels[i], e),
            None => println!("  accepted {:<26}", labels[i]),
        }
    }
    c.commit(b).unwrap();

    println!("\nblock-level attacks on height 3:");
    let tx = [Tx::new(&bob, carol.address(), 1_000, 1, 0, CID)];
    check("2/4 stake votes (below 2/3)", c.validate(&next(&c, &vals, &tx, &[0, 1]).0));
    let mut b = next(&c, &vals, &tx, &all).0;
    b.txs[0].body.kind = TxKind::Transfer { to: carol.address(), amount: 40_000 };
    check("tx modified after votes", c.validate(&b));
    let leader = c.proposer_for(3, 0);
    let (mut b, _) = c.propose(leader, 0, &tx, c.tip().votes.clone(), 3);
    b.header.state_root[0] ^= 1;
    check("lying state root", c.validate(&finalize(&vals, b, &all)));
    let mut b = next(&c, &vals, &tx, &[0, 1, 2]).0;
    b.votes.push(b.votes[0].clone());
    check("duplicated vote", c.validate(&b));
    let wrong = vals.iter().map(|v| v.address()).find(|a| *a != leader).unwrap();
    let (b, _) = c.propose(wrong, 0, &tx, c.tip().votes.clone(), 3);
    check("wrong proposer for slot", c.validate(&finalize(&vals, b, &all)));
    let mut b = next(&c, &vals, &tx, &all).0;
    b.last_commit.push(Vote { validator: alice.address(), sig: alice.sign(&c.tip().header.hash(), CTX_VOTE) });
    check("fake last_commit entry", c.validate(&b));
    let (b, _) = next(&c, &vals, &tx, &all);
    c.commit(b).unwrap();
    println!("  honest block                         -> committed #3");

    // staking: dave joins
    println!("\nstaking:");
    let (b, d) = next(&c, &vals, &[Tx::build(&dave, TxKind::Stake { amount: 200_000 }, 1, 0, CID)], &all);
    assert!(d.is_empty());
    c.commit(b).unwrap();
    let mut vals = vals;
    vals.push(dave);
    println!("  dave stakes 200000 -> active validators={} total stake={}", c.state.active_set().len(), c.state.total_power());
    let (b, _) = next(&c, &vals, &[], &[0, 1, 2]);
    check("3 validators, 300k of 600k stake", c.validate(&b));
    let (b, _) = next(&c, &vals, &[], &[0, 1, 4]);
    check("400k of 600k = exactly 2/3", c.validate(&b));
    let (b, _) = next(&c, &vals, &[], &[0, 1, 2, 4]);
    c.commit(b).unwrap();
    println!("  500k of 600k stake                   -> committed #5");

    // double-sign slashing
    println!("\ndouble-sign slashing:");
    let mut ha = c.tip().header.clone();
    ha.height += 1;
    ha.time = 111;
    let mut hb = ha.clone();
    hb.time = 222;
    let ev = Evidence {
        offender: vals[3].address(),
        sig_a: vals[3].sign(&ha.hash(), CTX_VOTE),
        sig_b: vals[3].sign(&hb.hash(), CTX_VOTE),
        a: ha.clone(),
        b: hb,
    };
    let mut fake = ev.clone();
    fake.sig_b = bob.sign(&fake.b.hash(), CTX_VOTE);
    let bob_before = c.state.acct(&bob.address()).balance;
    let pool = [
        Tx::build(&bob, TxKind::Evidence(Box::new(fake)), 0, 1, CID),
        Tx::build(&bob, TxKind::Evidence(Box::new(ev.clone())), 0, 1, CID),
        Tx::build(&carol, TxKind::Evidence(Box::new(ev)), 0, 1, CID),
    ];
    let (b, d) = next(&c, &vals, &pool, &[0, 1, 2, 4]);
    for (id, e) in &d {
        let which = if *id == pool[0].id() { "forged evidence" } else { "same evidence twice" };
        println!("  REJECTED {which:<26} -> {e:?}");
    }
    c.commit(b).unwrap();
    let v3 = &c.state.validators[&vals[3].address()];
    println!("  val3 status={} stake={}   reporter bob +{}   burned={}", v3.status(), v3.stake, c.state.acct(&bob.address()).balance - bob_before, c.state.burned);
    let (b, _) = next(&c, &vals, &[], &[0, 1, 3, 4]);
    check("slashed val3 still voting", c.validate(&b));
    let (b, _) = next(&c, &vals, &[], &[0, 1, 2, 4]);
    c.commit(b).unwrap();

    // unbonding + downtime
    println!("\nunbonding + downtime:");
    let (b, _) = next(&c, &vals, &[Tx::build(&vals[4], TxKind::Unstake { amount: 50_000 }, 0, 1, CID)], &[0, 1, 2, 4]);
    c.commit(b).unwrap();
    let unstake_h = c.height();
    let dave_bal = c.state.acct(&vals[4].address()).balance;
    // val2 goes offline for JAIL_AFTER_MISSED blocks
    // block k's state transition counts who signed block k-1, hence the +1
    for _ in 0..=JAIL_AFTER_MISSED {
        let (b, _) = next(&c, &vals, &[], &[0, 1, 4]);
        c.commit(b).unwrap();
    }
    println!("  val2 offline {} blocks -> {} stake={}", JAIL_AFTER_MISSED, c.state.validators[&vals[2].address()].status(), c.state.validators[&vals[2].address()].stake);
    let (b, d) = next(&c, &vals, &[Tx::build(&vals[2], TxKind::Unjail, 0, 0, CID)], &[0, 1, 4]);
    println!("  early unjail                         -> {:?}", d[0].1);
    c.commit(b).unwrap();
    while c.height() < unstake_h + UNBOND_BLOCKS {
        let (b, _) = next(&c, &vals, &[], &[0, 1, 4]);
        c.commit(b).unwrap();
    }
    let gained = c.state.acct(&vals[4].address()).balance - dave_bal;
    println!("  dave's 50000 unbonded after {UNBOND_BLOCKS} blocks; balance +{gained} (unbond + rewards)");
    let release = c.state.validators[&vals[2].address()].jail_release;
    while c.height() + 1 < release {
        let (b, _) = next(&c, &vals, &[], &[0, 1, 4]);
        c.commit(b).unwrap();
    }
    let (b, d) = next(&c, &vals, &[Tx::build(&vals[2], TxKind::Unjail, 0, 0, CID)], &[0, 1, 4]);
    assert!(d.is_empty(), "{d:?}");
    c.commit(b).unwrap();
    println!("  val2 unjails after jail period       -> {}", c.state.validators[&vals[2].address()].status());

    // accounting + resync
    let s = &c.state;
    println!("\nsupply: genesis {} + minted {} - burned {} = {}  (on-chain total {})",
        genesis_supply, s.minted, s.burned, genesis_supply + s.minted - s.burned, s.supply());
    assert_eq!(genesis_supply + s.minted - s.burned, s.supply());
    let t = Instant::now();
    c.replay_verify(&g).expect("resync");
    let bytes: usize = c.blocks.iter().map(|b| bincode::serialize(b).unwrap().len()).sum();
    dedupe_test(&g, &vals);
    println!("fresh-node resync: {} blocks re-verified in {:?} ({} KB)", c.blocks.len(), t.elapsed(), bytes / 1024);
    anchor_test();
    delegation_test();
    pubkey_test();
    println!("ALL CHECKS PASSED");
}

/// Long-range attack: all genesis validators (who later unstaked) secretly sign a different
/// history. A fresh node cannot tell the forks apart, unless it holds a Bitcoin-anchored checkpoint.
fn anchor_test() {
    use crate::anchor::*;
    println!("\nBitcoin anchoring + long-range attack:");
    let vals: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
    let (alice, mallory) = (Keypair::generate(), Keypair::generate());
    let g = Genesis {
        chain_id: CID,
        validators: vals.iter().map(|v| (v.pk.clone(), 100_000)).collect(),
        alloc: vec![(alice.address(), 1_000_000)],
    };
    let all = [0, 1, 2, 3];
    let build = |tx_to: Address| {
        let mut c = Chain::from_genesis(&g);
        for i in 0..ANCHOR_INTERVAL {
            let txs = if i == 2 { vec![Tx::new(&alice, tx_to, 500_000, 1, 0, CID)] } else { vec![] };
            let (b, _) = next(&c, &vals, &txs, &all);
            c.commit(b).unwrap();
        }
        c
    };
    let honest = build(Address::default());
    let forged = build(mallory.address()); // same keys, different history: alice's coins go to mallory
    let (h, hh) = (ANCHOR_INTERVAL, honest.tip().header.hash());
    println!("  two complete, fully-valid histories exist; both pass every signature check");
    println!("  honest block {h} = {}   forged block {h} = {}", short(&hh), short(&forged.tip().header.hash()));
    assert_ne!(hh, forged.tip().header.hash());
    forged.replay_verify(&g).expect("forged chain is internally valid");

    // payload round trip, through a real-format Bitcoin transaction
    let p = payload(h, &hh);
    let raw = raw_tx_with_data(&p);
    let found = op_returns(&raw).unwrap();
    assert_eq!(parse_payload(&found[0]), Some((h, hh)));
    println!("  anchor payload ({} B) -> Bitcoin tx -> parsed back: height {h}, hash {}", p.len(), short(&hh));

    // a new node that trusts the anchored checkpoint
    let mut fresh = Chain::from_genesis(&g);
    fresh.checkpoints.insert(h, hh);
    let mut rejected_at = None;
    for b in &forged.full_blocks()[1..] {
        if let Err(e) = fresh.commit(b.clone()) {
            rejected_at = Some((b.header.height, e));
            break;
        }
    }
    let (rh, e) = rejected_at.expect("forged history must be refused");
    println!("  node WITHOUT checkpoint accepts the forged history; node WITH it -> block {rh} refused: {e:?}");
    assert!(matches!(e, Reject::CheckpointMismatch));
    let mut ok = Chain::from_genesis(&g);
    ok.checkpoints.insert(h, hh);
    for b in &honest.full_blocks()[1..] {
        ok.commit(b.clone()).unwrap();
    }
    println!("  honest history still accepted by the checkpointed node ({} blocks)", ok.blocks.len() - 1);
}

fn invariants(c: &Chain, g_supply: u64) {
    let s = &c.state;
    for (a, v) in &s.validators {
        let sum: u64 = s.delegations.range((*a, [0u8; 32])..=(*a, [255u8; 32])).map(|(_, x)| *x).sum();
        assert_eq!(sum, v.delegated, "delegations of {} must sum to its delegated total", short(a));
        assert!(v.delegated <= v.stake);
    }
    assert_eq!(g_supply + s.minted - s.burned, s.supply(), "supply conservation");
}

fn delegation_test() {
    println!("\ndelegation:");
    let vals: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
    let (alice, bob, carol) = (Keypair::generate(), Keypair::generate(), Keypair::generate());
    let g = Genesis {
        chain_id: CID,
        validators: vals.iter().map(|v| (v.pk.clone(), 100_000)).collect(),
        alloc: vec![(alice.address(), 1_000_000), (bob.address(), 1_000_000), (carol.address(), 10_000), (vals[0].address(), 1000)],
    };
    let mut c = Chain::from_genesis(&g);
    let g_supply = c.state.supply();
    let all = [0, 1, 2, 3];
    let (v0, v1) = (vals[0].address(), vals[1].address());
    let run = |c: &mut Chain, txs: &[Tx], voters: &[usize]| -> Vec<(Hash, Reject)> {
        let (b, d) = next(c, &vals, txs, voters);
        c.commit(b).unwrap();
        d
    };

    run(&mut c, &[
        Tx::build(&alice, TxKind::Delegate { validator: v0, amount: 100_000 }, 1, 0, CID),
        Tx::build(&bob, TxKind::Delegate { validator: v1, amount: 50_000 }, 1, 0, CID),
    ], &all);
    let s = &c.state.validators[&v0];
    println!("  alice delegates 100000 to val0 -> val0 stake {} (own {} + delegated {}), commission {}%", s.stake, s.stake - s.delegated, s.delegated, s.commission_bps / 100);
    invariants(&c, g_supply);

    // rule checks
    let bad = [
        (Tx::build(&alice, TxKind::Delegate { validator: carol.address(), amount: 5 }, 1, 1, CID), "delegate to a non-validator"),
        (Tx::build(&vals[0], TxKind::Delegate { validator: v0, amount: 1 }, 1, 0, CID), "validator delegating to itself"),
        (Tx::build(&alice, TxKind::Undelegate { validator: v0, amount: 100_001 }, 1, 1, CID), "undelegate more than delegated"),
        (Tx::build(&carol, TxKind::Undelegate { validator: v0, amount: 1 }, 1, 0, CID), "undelegate without delegating"),
        (Tx::build(&vals[0], TxKind::Unstake { amount: 150_000 }, 1, 0, CID), "validator withdraws delegators' coins"),
        (Tx::build(&vals[0], TxKind::SetCommission { bps: 6000 }, 1, 0, CID), "commission above 50%"),
    ];
    let pool: Vec<Tx> = bad.iter().map(|(t, _)| t.clone()).collect();
    let d = run(&mut c, &pool, &all);
    for (t, label) in &bad {
        let e = d.iter().find(|(id, _)| *id == t.id()).map(|(_, e)| format!("{e:?}")).expect("must be rejected");
        println!("  REJECTED {label:<38} -> {e}");
    }
    let d = run(&mut c, &[Tx::build(&vals[0], TxKind::SetCommission { bps: 2000 }, 1, 0, CID)], &all);
    assert!(d.is_empty());
    let vi = &c.state.validators[&v0];
    assert_eq!(vi.commission_bps, 1000);
    assert!(vi.pending_commission.is_some_and(|(b, at)| b == 2000 && at == c.height() + COMMISSION_DELAY));
    println!("  val0 announces 20% (was 10%): still 10% now, takes effect at block #{} ({COMMISSION_DELAY} blocks notice)", c.height() + COMMISSION_DELAY);

    // rewards: run until val0 proposes several times
    let (a0, v0b0) = (c.state.acct(&alice.address()).balance, c.state.acct(&v0).balance);
    let mut v0_blocks = 0;
    for _ in 0..40 {
        let leader = c.proposer_for(c.height() + 1, 0);
        if leader == v0 { v0_blocks += 1; }
        run(&mut c, &[], &all);
    }
    let (a1, v0b1) = (c.state.acct(&alice.address()).balance, c.state.acct(&v0).balance);
    println!("  40 blocks, val0 proposed {v0_blocks}: alice earned {} (no server needed), val0 earned {} (own share + 20% commission)", a1 - a0, v0b1 - v0b0);
    assert!(a1 > a0 && v0b1 > v0b0 || v0_blocks == 0);
    assert_eq!(c.state.validators[&v0].commission_bps, 2000);
    assert!(c.state.validators[&v0].pending_commission.is_none());
    println!("  after the notice period the 20% commission is live");
    run(&mut c, &[Tx::build(&vals[0], TxKind::SetCommission { bps: 1500 }, 1, 1, CID)], &all);
    assert_eq!(c.state.validators[&v0].commission_bps, 1500);
    println!("  val0 lowers it to 15%: applies immediately");
    run(&mut c, &[Tx::build(&vals[0], TxKind::SetCommission { bps: 4000 }, 1, 2, CID)], &all);
    run(&mut c, &[Tx::build(&vals[0], TxKind::SetCommission { bps: 1000 }, 1, 3, CID)], &all);
    let vi = &c.state.validators[&v0];
    assert!(vi.commission_bps == 1000 && vi.pending_commission.is_none());
    println!("  announcing 40% then lowering to 10% cancels the pending raise");
    invariants(&c, g_supply);

    // undelegate -> unbonding
    let before = c.state.acct(&alice.address()).balance;
    run(&mut c, &[Tx::build(&alice, TxKind::Undelegate { validator: v0, amount: 40_000 }, 1, 1, CID)], &all);
    let s = &c.state.validators[&v0];
    println!("  alice undelegates 40000 -> val0 stake {} , coins locked {UNBOND_BLOCKS} blocks", s.stake);
    let uh = c.height();
    while c.height() < uh + UNBOND_BLOCKS { run(&mut c, &[], &all); }
    println!("  after unbonding alice balance +{} (40000 back plus rewards, minus fee)", c.state.acct(&alice.address()).balance - before);
    invariants(&c, g_supply);

    // downtime: val1 offline, its delegator pays 1% too
    let burned0 = c.state.burned;
    for _ in 0..=JAIL_AFTER_MISSED { run(&mut c, &[], &[0, 2, 3]); }
    let s = &c.state.validators[&v1];
    let bob_d = c.state.delegations[&(v1, bob.address())];
    println!("  val1 offline -> {} ; bob's delegation 50000 -> {bob_d} ; burned {}", s.status(), c.state.burned - burned0);
    assert_eq!(bob_d, 49_500);
    invariants(&c, g_supply);

    // double-sign: delegators lose everything delegated to the cheater
    let alice_stake_left = c.state.delegations[&(v0, alice.address())];
    let mut ha = c.tip().header.clone();
    ha.height += 1;
    ha.time = 111;
    let mut hb = ha.clone();
    hb.time = 222;
    let ev = Evidence { offender: v0, sig_a: vals[0].sign(&ha.hash(), CTX_VOTE), sig_b: vals[0].sign(&hb.hash(), CTX_VOTE), a: ha, b: hb };
    let burned1 = c.state.burned;
    let bob_before = c.state.acct(&bob.address()).balance;
    let total = c.state.validators[&v0].stake;
    run(&mut c, &[Tx::build(&bob, TxKind::Evidence(Box::new(ev)), 0, 1, CID)], &[0, 2, 3]);
    let s = &c.state.validators[&v0];
    println!("  val0 double-signs: {} stake {} ; alice's remaining {alice_stake_left} delegation GONE ({} entries left)",
        s.status(), s.stake, c.state.delegations.range((v0, [0u8; 32])..=(v0, [255u8; 32])).count());
    println!("  of {total} slashed: reporter bob +{} (10%), burned +{}", c.state.acct(&bob.address()).balance - bob_before - 0, c.state.burned - burned1);
    assert_eq!(s.stake, 0);
    assert_eq!(c.state.delegations.range((v0, [0u8; 32])..=(v0, [255u8; 32])).count(), 0);
    let d = run(&mut c, &[Tx::build(&alice, TxKind::Delegate { validator: v0, amount: 10 }, 1, 2, CID)], &[2, 3]);
    println!("  delegating to the slashed validator -> {:?}", d[0].1);
    invariants(&c, g_supply);
    println!("  delegations sum to delegated totals; supply = genesis + minted - burned: holds");
}

fn ser<T: serde::Serialize>(t: &T) -> usize {
    bincode::serialize(t).unwrap().len()
}

/// Where do the bytes go? Builds blocks of 10 transfers (4 validators) and breaks the last one down.
pub fn sizes() {
    println!("== block size breakdown (4 validators, 10 transfers per block, archived form: votes stored once) ==\n");
    let vals: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
    let users: Vec<Keypair> = (0..10).map(|_| Keypair::generate()).collect();
    let g = Genesis {
        chain_id: CID,
        validators: vals.iter().map(|v| (v.pk.clone(), 100_000)).collect(),
        alloc: users.iter().map(|u| (u.address(), 1_000_000)).collect(),
    };
    let mut c = Chain::from_genesis(&g);
    let to = Address::default();
    let mut first: Option<Block> = None;
    for round in 0..4u64 {
        let txs: Vec<Tx> = users.iter().map(|u| { let t = Tx::new(u, to, 10, 1, round, CID); if round > 0 { t.without_pk() } else { t } }).collect();
        let (b, d) = next(&c, &vals, &txs, &[0, 1, 2, 3]);
        assert!(d.is_empty());
        c.commit(b).unwrap();
        if round == 0 {
            let mut f = c.tip().clone();
            f.votes.clear(); // archived form: the certificate lives in the next block's last_commit
            first = Some(f);
        }
    }
    let show = |label: &str, b: &Block| {
        let total = ser(b);
        let tx_total: usize = b.txs.iter().map(ser).sum();
        let sigs: usize = b.txs.iter().map(|t| t.sig.len()).sum();
        let pks: usize = b.txs.iter().map(pk_bytes).sum();
        let votes = ser(&b.votes);
        let lc = ser(&b.last_commit);
        let hdr = ser(&b.header);
        println!("{label}: {total} bytes total");
        println!("  header                     {hdr:>7}  {:>5.1}%", hdr as f64 * 100.0 / total as f64);
        println!("  {} txs                     {tx_total:>7}  {:>5.1}%   ({} B per tx)", b.txs.len(), tx_total as f64 * 100.0 / total as f64, tx_total / b.txs.len().max(1));
        println!("     of which signatures     {sigs:>7}");
        println!("     of which public keys    {pks:>7}");
        println!("  finality votes ({})         {votes:>7}  {:>5.1}%", b.votes.len(), votes as f64 * 100.0 / total as f64);
        println!("  last_commit votes ({})      {lc:>7}  {:>5.1}%", b.last_commit.len(), lc as f64 * 100.0 / total as f64);
        total
    };
    let a = show("block with first-time senders", first.as_ref().unwrap());
    println!();
    let b = show("block with returning senders ", &c.blocks[c.blocks.len() - 2]);
    println!("\nA plain transfer carries ~{} bytes of cryptography; Bitcoin's is ~100.", {
        let t = &c.tip().txs[0];
        t.sig.len() + pk_bytes(t)
    });
    let _ = (a, b);
}

fn pk_bytes(t: &Tx) -> usize {
    t.pk.as_ref().map(|p| p.len()).unwrap_or(0)
}

fn pubkey_test() {
    println!("\npublic key revealed once:");
    let vals: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
    let (alice, eve) = (Keypair::generate(), Keypair::generate());
    let g = Genesis {
        chain_id: CID,
        validators: vals.iter().map(|v| (v.pk.clone(), 100_000)).collect(),
        alloc: vec![(alice.address(), 1_000_000)],
    };
    let mut c = Chain::from_genesis(&g);
    let to = Address::default();
    let first = Tx::new(&alice, to, 10, 1, 0, CID);
    let compact_early = Tx::new(&alice, to, 10, 1, 0, CID).without_pk();
    // eve signs, but claims alice's address and supplies alice's real key
    let mut spoof = Tx::new(&eve, to, 10, 1, 0, CID);
    spoof.body.from = alice.address();
    spoof.pk = Some(alice.pk.clone());
    // alice's address but eve's key
    let mut swap = Tx::new(&eve, to, 10, 1, 0, CID);
    swap.body.from = alice.address();
    let d = next(&c, &vals, &[compact_early.clone(), spoof, swap], &[0, 1, 2, 3]).1;
    for (label, (_, e)) in ["no key on first spend", "alice's address, eve's signature", "alice's address, eve's key"].iter().zip(&d) {
        println!("  REJECTED {label:<36} -> {e:?}");
    }
    assert_eq!(d.len(), 3);
    let (b, d) = next(&c, &vals, &[first.clone()], &[0, 1, 2, 3]);
    assert!(d.is_empty());
    let first_len = ser(&b.txs[0]);
    c.commit(b).unwrap();
    assert!(c.state.acct(&alice.address()).pk.as_deref() == Some(&alice.pk[..]));
    let second = Tx::new(&alice, to, 10, 1, 1, CID).without_pk();
    let (b, d) = next(&c, &vals, &[second], &[0, 1, 2, 3]);
    assert!(d.is_empty());
    let second_len = ser(&b.txs[0]);
    c.commit(b).unwrap();
    println!("  first spend {first_len} B (carries key), later spends {second_len} B (chain remembers it): {} B saved each", first_len - second_len);
    c.replay_verify(&g).expect("resync with compact txs");
}

/// Vote deduplication: the certificate of block N lives in block N+1's last_commit.
fn dedupe_test(g: &Genesis, vals: &[Keypair]) {
    println!("\nvote deduplication (certificate stored once):");
    let mut c = Chain::from_genesis(g);
    for _ in 0..6 {
        let (b, _) = next(&c, vals, &[], &[0, 1, 2, 3]);
        c.commit(b).unwrap();
    }
    let stripped = c.blocks[1..c.blocks.len() - 1].iter().all(|b| b.votes.is_empty());
    assert!(stripped && !c.tip().votes.is_empty());
    println!("  old blocks keep no votes of their own; tip keeps its votes   -> ok");
    let stored: usize = c.blocks.iter().map(|b| bincode::serialize(b).unwrap().len()).sum();
    let full: usize = c.full_blocks().iter().map(|b| bincode::serialize(b).unwrap().len()).sum();
    println!("  6 empty blocks: {} B stored vs {} B with duplicated votes ({:.0}% smaller)", stored, full, 100.0 - stored as f64 * 100.0 / full as f64);
    c.replay_verify(g).expect("replay from stripped storage");
    println!("  full replay from stripped blocks                              -> ok");

    // a proposer must carry a real quorum certificate for the tip
    let leader = c.proposer_for(c.height() + 1, 0);
    let few: Vec<Vote> = c.tip().votes.iter().take(2).cloned().collect(); // 2/4 stake
    let (b, _) = c.propose(leader, 0, &[], few, 99);
    check("last_commit below 2/3", c.validate_proposal(&b));
    let (b, _) = c.propose(leader, 0, &[], vec![], 99);
    check("empty last_commit", c.validate_proposal(&b));

    // sync: a stripped batch can be completed from the following block
    let mut fresh = Chain::from_genesis(g);
    let mut batch: Vec<Block> = c.blocks[1..].to_vec();
    for i in 0..batch.len() - 1 {
        if batch[i].votes.is_empty() {
            batch[i].votes = batch[i + 1].last_commit.clone();
        }
    }
    for b in batch {
        fresh.commit(b).unwrap();
    }
    assert_eq!(fresh.tip().header.hash(), c.tip().header.hash());
    println!("  fresh node synced {} blocks from stripped batch               -> ok", fresh.height());
}
