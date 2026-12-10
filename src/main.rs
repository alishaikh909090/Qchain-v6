//! qchain — post-quantum L1 blockchain prototype.
#![allow(dead_code)]

mod anchor;
mod api;
mod chain;
mod client;
mod crypto;
mod demo;
mod node;
mod p2p;

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "qchain", about = "Post-quantum proof-of-stake blockchain: ML-DSA signatures, ML-KEM transport, BFT finality, slashing")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create genesis + keys for a new network
    Init {
        #[arg(long, default_value = "net")]
        dir: PathBuf,
        #[arg(long, default_value_t = 4)]
        validators: usize,
        #[arg(long, value_delimiter = ',', default_value = "alice,bob,carol")]
        wallets: Vec<String>,
        #[arg(long, default_value_t = 7777)]
        chain_id: u32,
        /// genesis validators' PUBLIC key files (from `keygen`, comma separated); each operator keeps their own private key
        #[arg(long, value_delimiter = ',')]
        pubkeys: Vec<PathBuf>,
    },
    /// Run a validator node
    Node {
        #[arg(long, default_value = "net")]
        dir: PathBuf,
        /// key name in <dir>/keys (val0.., or any wallet that staked)
        #[arg(long)]
        key: String,
        #[arg(long)]
        listen: String,
        /// public address other nodes should dial (ip:port); default = --listen
        #[arg(long)]
        external: Option<String>,
        /// seed nodes to bootstrap from (ip:port, comma separated); more peers are discovered
        #[arg(long, alias = "peers", value_delimiter = ',')]
        seeds: Vec<String>,
        /// serve explorer + JSON API here, e.g. 0.0.0.0:8080
        #[arg(long)]
        http: Option<String>,
        /// key name whose coins this node hands out through the faucet
        #[arg(long)]
        faucet: Option<String>,
    },
    /// Create your own key on this machine (never leaves it) and print your address
    Keygen {
        #[arg(long, default_value = "net")]
        dir: PathBuf,
        #[arg(long)]
        name: String,
    },
    /// Download genesis.bin from a public node's HTTP API
    FetchGenesis {
        #[arg(long, default_value = "net")]
        dir: PathBuf,
        /// e.g. 203.0.113.5:8080
        #[arg(long)]
        http: String,
    },
    /// Send coins and wait for finality
    Send {
        #[arg(long, default_value = "net")]
        dir: PathBuf,
        #[arg(long)]
        node: String,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u64,
        #[arg(long, default_value_t = 1)]
        fee: u64,
    },
    /// Query a balance (wallet name or hex address)
    Balance {
        #[arg(long, default_value = "net")]
        dir: PathBuf,
        #[arg(long)]
        node: String,
        #[arg(long)]
        who: String,
    },
    /// Node status
    Status {
        #[arg(long, default_value = "net")]
        dir: PathBuf,
        #[arg(long)]
        node: String,
    },
    /// Run hostile-client attacks against a live node
    Attack {
        #[arg(long, default_value = "net")]
        dir: PathBuf,
        #[arg(long)]
        node: String,
    },
    /// Bond coins to become / grow a validator
    Stake {
        #[arg(long, default_value = "net")]
        dir: PathBuf,
        #[arg(long)]
        node: String,
        #[arg(long)]
        from: String,
        #[arg(long)]
        amount: u64,
    },
    /// Start unbonding stake
    Unstake {
        #[arg(long, default_value = "net")]
        dir: PathBuf,
        #[arg(long)]
        node: String,
        #[arg(long)]
        from: String,
        #[arg(long)]
        amount: u64,
    },
    /// Bond coins behind a validator (earn rewards, share its slashing risk)
    Delegate {
        #[arg(long, default_value = "net")]
        dir: PathBuf,
        #[arg(long)]
        node: String,
        #[arg(long)]
        from: String,
        /// validator key name or hex address
        #[arg(long)]
        validator: String,
        #[arg(long)]
        amount: u64,
    },
    /// Start unbonding a delegation
    Undelegate {
        #[arg(long, default_value = "net")]
        dir: PathBuf,
        #[arg(long)]
        node: String,
        #[arg(long)]
        from: String,
        #[arg(long)]
        validator: String,
        #[arg(long)]
        amount: u64,
    },
    /// Validators: set your commission in basis points (1000 = 10%, max 5000)
    Commission {
        #[arg(long, default_value = "net")]
        dir: PathBuf,
        #[arg(long)]
        node: String,
        #[arg(long)]
        from: String,
        #[arg(long)]
        bps: u64,
    },
    /// Show validator set, stake, jail/slash status, unbonding
    Validators {
        #[arg(long, default_value = "net")]
        dir: PathBuf,
        #[arg(long)]
        node: String,
    },
    /// Make a validator key double-sign (to demonstrate slashing)
    Equivocate {
        #[arg(long, default_value = "net")]
        dir: PathBuf,
        #[arg(long)]
        node: String,
        #[arg(long)]
        key: String,
    },
    /// Flood a node with requests to test its rate limiting
    Flood {
        #[arg(long, default_value = "net")]
        dir: PathBuf,
        #[arg(long)]
        node: String,
    },
    /// Print the latest Bitcoin-anchor payload (OP_RETURN data) for this chain
    Checkpoint {
        #[arg(long, default_value = "net")]
        dir: PathBuf,
        #[arg(long)]
        node: String,
    },
    /// Check a raw Bitcoin transaction (hex) against this chain's history
    VerifyAnchor {
        #[arg(long, default_value = "net")]
        dir: PathBuf,
        #[arg(long)]
        node: String,
        /// raw transaction hex (bitcoin-cli getrawtransaction <txid>)
        #[arg(long)]
        txhex: String,
    },
    /// Break down where block bytes go
    Sizes,
    /// Offline consensus + attack self-test (v0 demo)
    Selftest,
}

fn main() {
    match Cli::parse().cmd {
        Cmd::Init { dir, validators, wallets, chain_id, pubkeys } => client::init(&dir, validators, &wallets, chain_id, &pubkeys),
        Cmd::Node { dir, key, listen, external, seeds, http, faucet } => node::run(
            &dir,
            node::NodeOpts { key, listen, external, seeds: seeds.into_iter().filter(|p| !p.is_empty()).collect(), http, faucet },
        ),
        Cmd::Keygen { dir, name } => client::keygen(&dir, &name),
        Cmd::FetchGenesis { dir, http } => client::fetch_genesis(&dir, &http),
        Cmd::Send { dir, node, from, to, amount, fee } => client::send(&dir, &node, &from, &to, amount, fee),
        Cmd::Balance { dir, node, who } => client::balance(&dir, &node, &who),
        Cmd::Status { dir, node } => client::status(&dir, &node),
        Cmd::Attack { dir, node } => client::attack(&dir, &node),
        Cmd::Stake { dir, node, from, amount } => client::stake(&dir, &node, &from, amount),
        Cmd::Unstake { dir, node, from, amount } => client::unstake(&dir, &node, &from, amount),
        Cmd::Validators { dir, node } => client::validators(&dir, &node),
        Cmd::Equivocate { dir, node, key } => client::equivocate(&dir, &node, &key),
        Cmd::Flood { dir, node } => client::flood(&dir, &node),
        Cmd::Checkpoint { dir, node } => client::checkpoint(&dir, &node),
        Cmd::VerifyAnchor { dir, node, txhex } => client::verify_anchor(&dir, &node, &txhex),
        Cmd::Delegate { dir, node, from, validator, amount } => client::delegate(&dir, &node, &from, &validator, amount),
        Cmd::Undelegate { dir, node, from, validator, amount } => client::undelegate(&dir, &node, &from, &validator, amount),
        Cmd::Commission { dir, node, from, bps } => client::commission(&dir, &node, &from, bps),
        Cmd::Sizes => demo::sizes(),
        Cmd::Selftest => demo::selftest(),
    }
}
