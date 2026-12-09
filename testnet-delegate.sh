#!/usr/bin/env bash
# Live delegation: alice and bob back validators without running servers; rewards flow;
# a validator double-signs and its delegator loses her coins too.
set -u
cd "$(dirname "$0")"
cargo build --release -q || exit 1
B=./target/release/qchain; D=net
rm -rf $D; pkill -f "qchain node" 2>/dev/null; sleep 0.5
hr() { echo; echo "=== $* ==="; }
N() { echo 127.0.0.1:$((9100+$1)); }
$B init --dir $D --validators 4 --wallets alice,bob >/dev/null
$B node --dir $D --key val0 --listen $(N 0) > $D/log0.txt 2>&1 &
for i in 1 2 3; do $B node --dir $D --key val$i --listen $(N $i) --seeds $(N 0) > $D/log$i.txt 2>&1 & done
sleep 6
hr "1. alice delegates 100000 to val0; bob delegates 60000 to val3 (neither runs a node)"
$B delegate --dir $D --node $(N 1) --from alice --validator val0 --amount 100000
$B delegate --dir $D --node $(N 2) --from bob   --validator val3 --amount 60000
hr "   (validators need a few coins for fees: alice sends 100 each)"
$B send --dir $D --node $(N 1) --from alice --to val0 --amount 100 | tail -1
$B send --dir $D --node $(N 1) --from alice --to val3 --amount 100 | tail -1
$B commission --dir $D --node $(N 3) --from val3 --bps 500
$B validators --dir $D --node $(N 0)
hr "2. a validator can't take its delegators' coins, and commission is capped"
$B unstake --dir $D --node $(N 0) --from val0 --amount 150000
$B commission --dir $D --node $(N 0) --from val0 --bps 9000
hr "3. rewards flow to delegators automatically (alice earned this while doing nothing)"
$B balance --dir $D --node $(N 0) --who alice
sleep 30
$B balance --dir $D --node $(N 0) --who alice
$B balance --dir $D --node $(N 0) --who bob
hr "4. val3 double-signs; bob, who backed it, loses his delegation too"
$B balance --dir $D --node $(N 0) --who bob
$B equivocate --dir $D --node $(N 0) --key val3
sleep 5
$B validators --dir $D --node $(N 0)
$B balance --dir $D --node $(N 0) --who bob
hr "5. alice undelegates half; coins return after the unbonding period"
$B undelegate --dir $D --node $(N 0) --from alice --validator val0 --amount 50000
$B validators --dir $D --node $(N 0) | grep -i "unbonding\|delegation"
pkill -f "qchain node"
