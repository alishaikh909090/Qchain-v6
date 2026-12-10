//! Ledger with proof-of-stake: accounts, staking, unbonding, slashing, BFT finality.
//!
//! Security economics:
//!   - validator set and voting power come from bonded stake recorded on-chain
//!   - finality needs > 2/3 of total active STAKE (not head-count)
//!   - double-signing (two votes at one height) = provable on-chain -> 100% of stake
//!     (including coins still unbonding) slashed, validator tombstoned forever
//!   - downtime (JAIL_AFTER_MISSED consecutive missed blocks) -> jailed + 1% slashed
//!   - unstaked coins stay slashable for UNBOND_BLOCKS, so you can't misbehave and run

use crate::crypto::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MIN_STAKE: u64 = 10_000;
pub const UNBOND_BLOCKS: u64 = 20;
pub const JAIL_AFTER_MISSED: u32 = 10;
pub const JAIL_BLOCKS: u64 = 15;
pub const DOWNTIME_SLASH_BPS: u64 = 100; // 1%
pub const REPORTER_REWARD_PCT: u64 = 10;
pub const BLOCK_REWARD: u64 = 1000;
/// A validator must keep this much of its OWN coins bonded (skin in the game), delegated or not.
pub const MIN_SELF_STAKE: u64 = 5_000;
pub const DEFAULT_COMMISSION_BPS: u64 = 1000; // 10%
pub const MAX_COMMISSION_BPS: u64 = 5000; // 50%
/// A commission INCREASE takes effect this many blocks after it is announced, so delegators can leave first.
/// A decrease is immediate.
pub const COMMISSION_DELAY: u64 = 20;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Genesis {
    pub chain_id: u32,
    /// (validator ML-DSA public key, initial bonded stake)
    pub validators: Vec<(Vec<u8>, u64)>,
    pub alloc: Vec<(Address, u64)>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum TxKind {
    Transfer { to: Address, amount: u64 },
    /// Bond coins; the sender's key becomes (or stays) a validator identity.
    Stake { amount: u64 },
    /// Start unbonding; coins return after UNBOND_BLOCKS (slashable until then).
    Unstake { amount: u64 },
    /// Return from jail after the jail period.
    Unjail,
    /// Bond coins behind a validator: earn a share of its rewards, share its slashing.
    Delegate { validator: Address, amount: u64 },
    /// Start unbonding a delegation (slashable for UNBOND_BLOCKS).
    Undelegate { validator: Address, amount: u64 },
    /// Validator sets the cut it keeps from its delegators' rewards (max MAX_COMMISSION_BPS).
    SetCommission { bps: u64 },
    /// Proof that a validator signed two different blocks at the same height.
    Evidence(Box<Evidence>),
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Evidence {
    pub offender: Address,
    pub a: Header,
    pub sig_a: Vec<u8>,
    pub b: Header,
    pub sig_b: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct TxBody {
    pub scheme: u8,
    /// Sender address = SHA3(scheme || public key). The key itself is revealed once, on first spend.
    pub from: Address,
    pub kind: TxKind,
    pub fee: u64,
    pub nonce: u64,
    pub chain_id: u32,
}

impl TxBody {
    /// Coins leaving the sender's spendable balance.
    pub fn cost(&self) -> Option<u64> {
        let base = match &self.kind {
            TxKind::Transfer { amount, .. } | TxKind::Stake { amount } | TxKind::Delegate { amount, .. } => *amount,
            _ => 0,
        };
        base.checked_add(self.fee)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Tx {
    pub body: TxBody,
    pub sig: Vec<u8>,
    /// Sender's public key: required on an account's first transaction, omitted afterwards
    /// (the chain stores it). Not signed: it is bound to the signed `from` by hashing.
    pub pk: Option<Vec<u8>>,
}

impl Tx {
    pub fn build(kp: &Keypair, kind: TxKind, fee: u64, nonce: u64, chain_id: u32) -> Tx {
        let body = TxBody { scheme: SCHEME_MLDSA65, from: kp.address(), kind, fee, nonce, chain_id };
        let sig = kp.sign(&bincode::serialize(&body).unwrap(), CTX_TX);
        Tx { body, sig, pk: Some(kp.pk.clone()) }
    }
    pub fn new(kp: &Keypair, to: Address, amount: u64, fee: u64, nonce: u64, chain_id: u32) -> Tx {
        Tx::build(kp, TxKind::Transfer { to, amount }, fee, nonce, chain_id)
    }
    pub fn id(&self) -> Hash {
        sha3(&bincode::serialize(self).unwrap())
    }
    pub fn sender(&self) -> Address {
        self.body.from
    }
    /// Drop the public key (use once the chain already knows it): saves ~2 KB per transaction.
    pub fn without_pk(mut self) -> Tx {
        self.pk = None;
        self
    }
    /// The key to verify with: the one carried, else the one the chain has stored; it must hash to `from`.
    pub fn resolve_pk<'a>(&'a self, known: Option<&'a [u8]>) -> Option<&'a [u8]> {
        let pk = self.pk.as_deref().or(known)?;
        (address_of(pk) == self.body.from).then_some(pk)
    }
    pub fn sig_ok_with(&self, known: Option<&[u8]>) -> bool {
        self.body.scheme == SCHEME_MLDSA65
            && self.resolve_pk(known).is_some_and(|pk| verify(pk, &bincode::serialize(&self.body).unwrap(), &self.sig, CTX_TX))
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Header {
    pub chain_id: u32,
    pub height: u64,
    /// Consensus round the block was proposed in (leader failover).
    pub round: u32,
    pub prev: Hash,
    pub tx_root: Hash,
    /// Commits to the previous block's full vote set (used for downtime tracking).
    pub last_commit_root: Hash,
    pub state_root: Hash,
    pub proposer: Address,
    pub time: u64,
}

impl Header {
    pub fn hash(&self) -> Hash {
        sha3(&bincode::serialize(self).unwrap())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Vote {
    pub validator: Address,
    pub sig: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Block {
    pub header: Header,
    pub txs: Vec<Tx>,
    /// Votes for the previous block, gathered by this proposer (incl. late ones).
    pub last_commit: Vec<Vote>,
    /// Finality certificate for THIS block: votes on the header hash.
    pub votes: Vec<Vote>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Account {
    pub balance: u64,
    pub nonce: u64,
    /// Public key, stored when the account first spends.
    pub pk: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ValInfo {
    pub pk: Vec<u8>,
    /// Total bonded = own stake + delegated.
    pub stake: u64,
    pub delegated: u64,
    pub commission_bps: u64,
    /// announced increase: (new bps, block height from which it applies)
    pub pending_commission: Option<(u64, u64)>,
    pub missed: u32,
    pub jailed: bool,
    pub jail_release: u64,
    pub tombstoned: bool,
}

impl ValInfo {
    pub fn active(&self) -> bool {
        !self.tombstoned && !self.jailed && self.stake >= MIN_STAKE && self.stake - self.delegated >= MIN_SELF_STAKE
    }
    pub fn status(&self) -> &'static str {
        if self.tombstoned {
            "SLASHED (tombstoned)"
        } else if self.jailed {
            "JAILED"
        } else if self.stake < MIN_STAKE || self.stake - self.delegated < MIN_SELF_STAKE {
            "inactive (stake < min)"
        } else {
            "active"
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Unbond {
    pub owner: Address,
    /// Validator this stake was bonded to (slashing follows it).
    pub from: Address,
    pub amount: u64,
    pub release: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct State {
    pub accounts: BTreeMap<Address, Account>,
    pub validators: BTreeMap<Address, ValInfo>,
    pub unbonding: Vec<Unbond>,
    /// (validator, delegator) -> amount
    pub delegations: BTreeMap<(Address, Address), u64>,
    pub minted: u64,
    pub burned: u64,
}

impl State {
    pub fn acct(&self, a: &Address) -> Account {
        self.accounts.get(a).cloned().unwrap_or_default()
    }
    pub fn active_set(&self) -> Vec<(Address, u64)> {
        self.validators.iter().filter(|(_, v)| v.active()).map(|(a, v)| (*a, v.stake)).collect()
    }
    pub fn total_power(&self) -> u64 {
        self.active_set().iter().map(|(_, s)| s).sum()
    }
    /// Every coin in existence: spendable + bonded + unbonding.
    pub fn supply(&self) -> u64 {
        self.accounts.values().map(|a| a.balance).sum::<u64>()
            + self.validators.values().map(|v| v.stake).sum::<u64>()
            + self.unbonding.iter().map(|u| u.amount).sum::<u64>()
    }
    fn credit(&mut self, a: Address, amt: u64) -> Result<(), Reject> {
        let acct = self.accounts.entry(a).or_default();
        acct.balance = acct.balance.checked_add(amt).ok_or(Reject::Overflow)?;
        Ok(())
    }
}

pub fn state_root(s: &State) -> Hash {
    sha3(&bincode::serialize(s).unwrap())
}

pub fn tx_root(txs: &[Tx]) -> Hash {
    let ids: Vec<u8> = txs.iter().flat_map(|t| t.id()).collect();
    sha3(&ids)
}

pub fn votes_root(v: &[Vote]) -> Hash {
    sha3(&bincode::serialize(v).unwrap())
}

/// Stake-weighted leader: unpredictable before the previous block exists, deterministic after.
pub fn pick_proposer(active: &[(Address, u64)], prev: &Hash, height: u64, round: u32) -> Address {
    let total: u64 = active.iter().map(|(_, s)| s).sum();
    if total == 0 {
        return [0; 32];
    }
    let mut m = prev.to_vec();
    m.extend_from_slice(&height.to_le_bytes());
    m.extend_from_slice(&round.to_le_bytes());
    let seed = sha3(&m);
    let mut r = u64::from_le_bytes(seed[..8].try_into().unwrap()) % total;
    for (a, s) in active {
        if r < *s {
            return *a;
        }
        r -= s;
    }
    unreachable!()
}

#[derive(Debug)]
pub enum Reject {
    BadSignature,
    WrongChain,
    BadNonce { expected: u64, got: u64 },
    InsufficientFunds,
    Overflow,
    BadHeight,
    BadPrev,
    WrongProposer,
    BadTxRoot,
    BadStateRoot,
    BadLastCommit,
    BadVote,
    NoQuorum { have: u64, need: u64 },
    ZeroAmount,
    NotValidator,
    InsufficientStake,
    Tombstoned,
    NotJailed,
    StillJailed { until: u64 },
    BadEvidence(&'static str),
    UnknownPubkey,
    SelfDelegation,
    NoDelegation,
    BadCommission,
    /// Block at a checkpointed height differs from the trusted (Bitcoin-anchored) checkpoint.
    CheckpointMismatch,
}

/// Apply one tx. All-or-nothing: on error the state is untouched.
pub fn apply_tx(s: &mut State, tx: &Tx, chain_id: u32, proposer: &Address, height: u64) -> Result<(), Reject> {
    if tx.body.chain_id != chain_id {
        return Err(Reject::WrongChain);
    }
    let from = tx.sender();
    let acct = s.acct(&from);
    if acct.pk.is_none() && tx.pk.is_none() {
        return Err(Reject::UnknownPubkey);
    }
    if !tx.sig_ok_with(acct.pk.as_deref()) {
        return Err(Reject::BadSignature);
    }
    let sender_pk: Vec<u8> = tx.resolve_pk(acct.pk.as_deref()).unwrap().to_vec();
    if tx.body.nonce != acct.nonce {
        return Err(Reject::BadNonce { expected: acct.nonce, got: tx.body.nonce });
    }
    let cost = tx.body.cost().ok_or(Reject::Overflow)?;
    if acct.balance < cost {
        return Err(Reject::InsufficientFunds);
    }

    let mut t = s.clone();
    let a = t.accounts.entry(from).or_default();
    a.balance -= cost;
    a.nonce += 1;
    if a.pk.is_none() {
        a.pk = Some(sender_pk.clone());
    }
    t.credit(*proposer, tx.body.fee)?;

    match &tx.body.kind {
        TxKind::Transfer { to, amount } => t.credit(*to, *amount)?,
        TxKind::Stake { amount } => {
            if *amount == 0 {
                return Err(Reject::ZeroAmount);
            }
            let v = t.validators.entry(from).or_insert(ValInfo {
                pk: sender_pk.clone(),
                stake: 0,
                delegated: 0,
                commission_bps: DEFAULT_COMMISSION_BPS,
                pending_commission: None,
                missed: 0,
                jailed: false,
                jail_release: 0,
                tombstoned: false,
            });
            if v.tombstoned {
                return Err(Reject::Tombstoned);
            }
            v.stake = v.stake.checked_add(*amount).ok_or(Reject::Overflow)?;
        }
        TxKind::Unstake { amount } => {
            if *amount == 0 {
                return Err(Reject::ZeroAmount);
            }
            let v = t.validators.get_mut(&from).ok_or(Reject::NotValidator)?;
            if v.stake - v.delegated < *amount {
                return Err(Reject::InsufficientStake); // only your own coins; delegators' are not yours
            }
            v.stake -= amount;
            t.unbonding.push(Unbond { owner: from, from, amount: *amount, release: height + UNBOND_BLOCKS });
        }
        TxKind::Delegate { validator, amount } => {
            if *amount == 0 {
                return Err(Reject::ZeroAmount);
            }
            if *validator == from {
                return Err(Reject::SelfDelegation);
            }
            let v = t.validators.get_mut(validator).ok_or(Reject::NotValidator)?;
            if v.tombstoned {
                return Err(Reject::Tombstoned);
            }
            v.stake = v.stake.checked_add(*amount).ok_or(Reject::Overflow)?;
            v.delegated += amount;
            *t.delegations.entry((*validator, from)).or_default() += amount;
        }
        TxKind::Undelegate { validator, amount } => {
            if *amount == 0 {
                return Err(Reject::ZeroAmount);
            }
            let d = t.delegations.get_mut(&(*validator, from)).ok_or(Reject::NoDelegation)?;
            if *d < *amount {
                return Err(Reject::InsufficientStake);
            }
            *d -= amount;
            if *d == 0 {
                t.delegations.remove(&(*validator, from));
            }
            let v = t.validators.get_mut(validator).ok_or(Reject::NotValidator)?;
            v.stake -= amount;
            v.delegated -= amount;
            t.unbonding.push(Unbond { owner: from, from: *validator, amount: *amount, release: height + UNBOND_BLOCKS });
        }
        TxKind::SetCommission { bps } => {
            if *bps > MAX_COMMISSION_BPS {
                return Err(Reject::BadCommission);
            }
            let v = t.validators.get_mut(&from).ok_or(Reject::NotValidator)?;
            if *bps <= v.commission_bps {
                v.commission_bps = *bps; // lowering is always immediate (and cancels a pending raise)
                v.pending_commission = None;
            } else {
                v.pending_commission = Some((*bps, height + COMMISSION_DELAY)); // raising waits, delegators can leave
            }
        }
        TxKind::Unjail => {
            let v = t.validators.get_mut(&from).ok_or(Reject::NotValidator)?;
            if v.tombstoned {
                return Err(Reject::Tombstoned);
            }
            if !v.jailed {
                return Err(Reject::NotJailed);
            }
            if height < v.jail_release {
                return Err(Reject::StillJailed { until: v.jail_release });
            }
            v.jailed = false;
            v.missed = 0;
        }
        TxKind::Evidence(e) => {
            if e.a.height != e.b.height {
                return Err(Reject::BadEvidence("different heights"));
            }
            if e.a.hash() == e.b.hash() {
                return Err(Reject::BadEvidence("same block"));
            }
            if e.a.chain_id != chain_id || e.b.chain_id != chain_id {
                return Err(Reject::BadEvidence("other chain"));
            }
            if e.a.height > height || height - e.a.height > UNBOND_BLOCKS {
                return Err(Reject::BadEvidence("outside evidence window"));
            }
            let v = t.validators.get(&e.offender).ok_or(Reject::BadEvidence("unknown validator"))?;
            if v.tombstoned {
                return Err(Reject::BadEvidence("already slashed"));
            }
            if !verify(&v.pk, &e.a.hash(), &e.sig_a, CTX_VOTE) || !verify(&v.pk, &e.b.hash(), &e.sig_b, CTX_VOTE) {
                return Err(Reject::BadEvidence("signature invalid"));
            }
            // slash everything: bonded + still-unbonding
            let v = t.validators.get_mut(&e.offender).unwrap();
            let mut total = std::mem::take(&mut v.stake); // includes everything delegated to it
            v.delegated = 0;
            v.tombstoned = true;
            t.delegations.retain(|(val, _), _| *val != e.offender);
            t.unbonding.retain(|u| {
                if u.from == e.offender {
                    total += u.amount;
                    false
                } else {
                    true
                }
            });
            let reward = total * REPORTER_REWARD_PCT / 100;
            t.credit(from, reward)?;
            t.burned += total - reward;
        }
    }
    *s = t;
    Ok(())
}

/// Block-level state transition that runs before the txs.
fn begin_block(s: &mut State, height: u64, last_commit: &[Vote], proposer: &Address) -> Result<(), Reject> {
    // 1. release matured unbonding
    let mut matured = vec![];
    s.unbonding.retain(|u| {
        if u.release <= height {
            matured.push((u.owner, u.amount));
            false
        } else {
            true
        }
    });
    for (o, a) in matured {
        s.credit(o, a)?;
    }
    // 1b. announced commission increases that have come due
    for v in s.validators.values_mut() {
        if let Some((bps, at)) = v.pending_commission {
            if at <= height {
                v.commission_bps = bps;
                v.pending_commission = None;
            }
        }
    }
    // 2. downtime: who failed to sign the previous block?
    if height > 1 {
        let signed: BTreeSet<Address> = last_commit.iter().map(|v| v.validator).collect();
        let mut burn = 0;
        for (a, v) in s.validators.iter_mut().filter(|(_, v)| v.active()) {
            if signed.contains(a) {
                v.missed = 0;
            } else {
                v.missed += 1;
                if v.missed >= JAIL_AFTER_MISSED {
                    // 1% of own stake AND of every delegation
                    let mut cut = (v.stake - v.delegated) * DOWNTIME_SLASH_BPS / 10_000;
                    let mut dcut = 0;
                    for (_, d) in s.delegations.range_mut((*a, [0u8; 32])..=(*a, [255u8; 32])) {
                        let c = *d * DOWNTIME_SLASH_BPS / 10_000;
                        *d -= c;
                        dcut += c;
                    }
                    v.delegated -= dcut;
                    cut += dcut;
                    v.stake -= cut;
                    burn += cut;
                    v.jailed = true;
                    v.jail_release = height + JAIL_BLOCKS;
                    v.missed = 0;
                }
            }
        }
        s.burned += burn;
    }
    // 3. block reward
    // delegators' share of the reward = their share of the proposer's stake, minus its commission
    let (vstake, deleg, comm) = s.validators.get(proposer).map(|v| (v.stake, v.delegated, v.commission_bps)).unwrap_or((0, 0, 0));
    let mut paid = 0u64;
    if deleg > 0 && vstake > 0 {
        let pool = (BLOCK_REWARD as u128 * deleg as u128 / vstake as u128) as u64;
        let net = pool - (pool as u128 * comm as u128 / 10_000) as u64;
        let dl: Vec<(Address, u64)> =
            s.delegations.range((*proposer, [0u8; 32])..=(*proposer, [255u8; 32])).map(|((_, d), a)| (*d, *a)).collect();
        for (d, a) in dl {
            let share = (net as u128 * a as u128 / deleg as u128) as u64;
            s.credit(d, share)?;
            paid += share;
        }
    }
    s.credit(*proposer, BLOCK_REWARD - paid)?; // validator: its own share + commission + rounding dust
    s.minted += BLOCK_REWARD;
    Ok(())
}

pub struct Chain {
    pub chain_id: u32,
    /// Trusted height -> block hash (anchored on Bitcoin). History conflicting with these is refused.
    pub checkpoints: std::collections::BTreeMap<u64, Hash>,
    pub blocks: Vec<Block>,
    pub state: State,
    /// Active set BEFORE the tip block was applied: the voters that certified the tip.
    /// The tip's certificate is carried by the next block's `last_commit`, so older blocks drop their own copy.
    pub prev_active: Vec<(Address, u64)>,
}

impl Chain {
    pub fn from_genesis(g: &Genesis) -> Chain {
        let mut state = State::default();
        for (a, amt) in &g.alloc {
            state.accounts.insert(*a, Account { balance: *amt, nonce: 0, pk: None });
        }
        for (pk, stake) in &g.validators {
            state.validators.insert(
                address_of(pk),
                ValInfo { pk: pk.clone(), stake: *stake, delegated: 0, commission_bps: DEFAULT_COMMISSION_BPS, pending_commission: None, missed: 0, jailed: false, jail_release: 0, tombstoned: false },
            );
        }
        let header = Header {
            chain_id: g.chain_id,
            height: 0,
            round: 0,
            prev: [0; 32],
            tx_root: tx_root(&[]),
            last_commit_root: votes_root(&[]),
            state_root: state_root(&state),
            proposer: [0; 32],
            time: 0,
        };
        let prev_active = state.active_set();
        Chain {
            chain_id: g.chain_id,
            checkpoints: Default::default(),
            blocks: vec![Block { header, txs: vec![], last_commit: vec![], votes: vec![] }],
            state,
            prev_active,
        }
    }

    pub fn tip(&self) -> &Block {
        self.blocks.last().unwrap()
    }
    pub fn height(&self) -> u64 {
        self.tip().header.height
    }

    /// Leader for the NEXT height (height must be tip+1).
    pub fn proposer_for(&self, height: u64, round: u32) -> Address {
        pick_proposer(&self.state.active_set(), &self.tip().header.hash(), height, round)
    }

    /// Does this vote set carry > 2/3 of active stake?
    pub fn has_quorum(&self, voters: impl Iterator<Item = Address>) -> bool {
        let vs: BTreeSet<Address> = voters.collect();
        let power: u64 = self.state.active_set().iter().filter(|(a, _)| vs.contains(a)).map(|(_, s)| s).sum();
        power * 3 > self.state.total_power() * 2
    }

    pub fn propose(&self, proposer: Address, round: u32, mempool: &[Tx], last_commit: Vec<Vote>, time: u64) -> (Block, Vec<(Hash, Reject)>) {
        let height = self.height() + 1;
        let mut s = self.state.clone();
        let last_commit: Vec<Vote> = last_commit.into_iter().filter(|v| self.prev_active.iter().any(|(a, _)| *a == v.validator)).collect();
        begin_block(&mut s, height, &last_commit, &proposer).expect("begin_block");
        let mut txs = vec![];
        let mut dropped = vec![];
        for tx in mempool {
            match apply_tx(&mut s, tx, self.chain_id, &proposer, height) {
                Ok(()) => txs.push(tx.clone()),
                Err(e) => dropped.push((tx.id(), e)),
            }
        }
        let header = Header {
            chain_id: self.chain_id,
            height,
            round,
            prev: self.tip().header.hash(),
            tx_root: tx_root(&txs),
            last_commit_root: votes_root(&last_commit),
            state_root: state_root(&s),
            proposer,
            time,
        };
        (Block { header, txs, last_commit, votes: vec![] }, dropped)
    }

    /// Everything except this block's finality votes (what a validator checks before voting).
    pub fn validate_proposal(&self, b: &Block) -> Result<State, Reject> {
        let h = &b.header;
        if h.chain_id != self.chain_id {
            return Err(Reject::WrongChain);
        }
        if h.height != self.height() + 1 {
            return Err(Reject::BadHeight);
        }
        if self.checkpoints.get(&h.height).is_some_and(|cp| *cp != h.hash()) {
            return Err(Reject::CheckpointMismatch);
        }
        if h.prev != self.tip().header.hash() {
            return Err(Reject::BadPrev);
        }
        if h.proposer != self.proposer_for(h.height, h.round) {
            return Err(Reject::WrongProposer);
        }
        if h.tx_root != tx_root(&b.txs) {
            return Err(Reject::BadTxRoot);
        }
        if h.last_commit_root != votes_root(&b.last_commit) {
            return Err(Reject::BadLastCommit);
        }
        // last_commit must be genuine votes for the tip, from distinct registered validators
        if h.height == 1 && !b.last_commit.is_empty() {
            return Err(Reject::BadLastCommit);
        }
        // ...and it IS the finality certificate of the tip: voters of the previous active set, > 2/3 of its power.
        let tip = self.tip().header.hash();
        let mut seen = BTreeSet::new();
        for v in &b.last_commit {
            let ok = seen.insert(v.validator)
                && self.prev_active.iter().any(|(a, _)| *a == v.validator)
                && self.state.validators.get(&v.validator).is_some_and(|vi| verify(&vi.pk, &tip, &v.sig, CTX_VOTE));
            if !ok {
                return Err(Reject::BadLastCommit);
            }
        }
        if h.height > 1 {
            let total: u64 = self.prev_active.iter().map(|(_, s)| s).sum();
            let have: u64 = self.prev_active.iter().filter(|(a, _)| seen.contains(a)).map(|(_, s)| s).sum();
            if have * 3 <= total * 2 {
                return Err(Reject::BadLastCommit);
            }
        }
        let mut s = self.state.clone();
        begin_block(&mut s, h.height, &b.last_commit, &h.proposer)?;
        for tx in &b.txs {
            apply_tx(&mut s, tx, self.chain_id, &h.proposer, h.height)?;
        }
        if state_root(&s) != h.state_root {
            return Err(Reject::BadStateRoot);
        }
        Ok(s)
    }

    /// Finality certificate: distinct ACTIVE validators, valid ML-DSA votes, > 2/3 of stake.
    pub fn check_votes(&self, b: &Block) -> Result<(), Reject> {
        let hh = b.header.hash();
        let mut seen = BTreeSet::new();
        for v in &b.votes {
            let vi = self.state.validators.get(&v.validator).filter(|vi| vi.active()).ok_or(Reject::BadVote)?;
            if !seen.insert(v.validator) || !verify(&vi.pk, &hh, &v.sig, CTX_VOTE) {
                return Err(Reject::BadVote);
            }
        }
        if !self.has_quorum(seen.iter().copied()) {
            let have = self.state.active_set().iter().filter(|(a, _)| seen.contains(a)).map(|(_, s)| s).sum();
            return Err(Reject::NoQuorum { have, need: self.state.total_power() * 2 / 3 + 1 });
        }
        Ok(())
    }

    pub fn validate(&self, b: &Block) -> Result<State, Reject> {
        self.check_votes(b)?;
        self.validate_proposal(b)
    }

    pub fn commit(&mut self, b: Block) -> Result<(), Reject> {
        let s = self.validate(&b)?;
        let pre = self.state.active_set();
        self.state = s;
        self.blocks.push(b);
        self.prev_active = pre;
        // the previous tip's certificate now lives in this block's last_commit: drop the duplicate
        let n = self.blocks.len();
        if n >= 3 {
            self.blocks[n - 2].votes = vec![];
        }
        Ok(())
    }

    /// One block with its certificate restored.
    pub fn block_full(&self, h: usize) -> Option<Block> {
        let mut b = self.blocks.get(h)?.clone();
        if h >= 1 {
            if let Some(next) = self.blocks.get(h + 1) {
                b.votes = next.last_commit.clone();
            }
        }
        Some(b)
    }

    /// Blocks with certificates restored (block i's votes = block i+1's last_commit).
    pub fn full_blocks(&self) -> Vec<Block> {
        let mut v = self.blocks.clone();
        for i in 1..v.len().saturating_sub(1) {
            v[i].votes = self.blocks[i + 1].last_commit.clone();
        }
        v
    }

    /// Re-verify the entire chain from genesis (what a fresh node does on sync).
    pub fn replay_verify(&self, g: &Genesis) -> Result<(), (u64, Reject)> {
        let mut c = Chain::from_genesis(g);
        for b in &self.full_blocks()[1..] {
            c.commit(b.clone()).map_err(|e| (b.header.height, e))?;
        }
        Ok(())
    }
}
