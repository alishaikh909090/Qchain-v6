#!/usr/bin/env bash
# Live qchain proof-of-stake testnet on localhost:
# transfers, a new validator joins by staking, double-sign slashing, downtime jailing,
# auto-unjail, unbonding, hostile-client attacks, and full agreement across nodes.
set -u
cd "$(dirname "$0")"
cargo build --release -q || exit 1
B=./target/release/qchain
D=net
rm -rf $D
pkill -f "qchain node" 2>/dev/null; sleep 0.5

KEYS=(val0 val1 val2 val3 dave)
port() { echo $((9100 + $1)); }
N() { echo 127.0.0.1:$(port $1); }
start() { # node i dials all lower-numbered nodes
  local peers=""; for ((j=0;j<$1;j++)); do peers+="$(N $j),"; done
  $B node --dir $D --key ${KEYS[$1]} --listen $(N $1) --peers "${peers%,}" >> $D/log-${KEYS[$1]}.txt 2>&1 &
  echo $! > $D/pid$1
}
stop() { kill "$(cat $D/pid$1)" 2>/dev/null; }
hr() { echo; echo "=== $* ==="; }
statusall() { for i in "$@"; do $B status --dir $D --node $(N $i) 2>/dev/null || echo "$(N $i)  DOWN"; done; }
vals() { $B validators --dir $D --node $(N 0); }
waitfor() { # waitfor <pattern> <seconds>
  for ((s=0;s<$2;s++)); do vals | grep -q "$1" && return 0; sleep 1; done; echo "  (timed out waiting for: $1)"; }

hr "1. genesis: 4 validators x 100k stake"
$B init --dir $D --validators 4 --wallets alice,bob,carol,dave
for i in 0 1 2 3; do start $i; done
sleep 4
statusall 0 1 2 3

hr "2. transfers"
$B send --dir $D --node $(N 0) --from alice --to bob   --amount 1000
$B send --dir $D --node $(N 2) --from bob   --to carol --amount 250

hr "3. dave joins: stakes 150k and starts a node"
$B stake --dir $D --node $(N 1) --from dave --amount 150000
start 4; sleep 4
vals
$B send --dir $D --node $(N 4) --from carol --to alice --amount 77
grep -h "FINAL" $D/log-val0.txt | tail -1

hr "4. val3 double-signs  ->  network detects it, submits evidence, slashes 100%"
$B equivocate --dir $D --node $(N 0) --key val3
waitfor "SLASHED" 20
vals
grep -h "DOUBLE-SIGN\|SLASHED" $D/log-*.txt | sort -u | head -4
$B balance --dir $D --node $(N 0) --who val0

hr "5. val2 goes offline  ->  jailed after ${JAIL:-10} missed blocks (1% slashed)"
stop 2
$B send --dir $D --node $(N 1) --from alice --to carol --amount 42
waitfor "JAILED" 90
vals

hr "6. val2 comes back  ->  syncs, auto-unjails when jail period ends"
start 2
waitfor "val2.*active" 90
vals
grep -h "Unjail\|ACTIVE" $D/log-val2.txt | tail -2

hr "7. dave unstakes 50k  ->  locked for 20 blocks (still slashable), then returned"
$B balance --dir $D --node $(N 0) --who dave
$B unstake --dir $D --node $(N 4) --from dave --amount 50000
vals | grep -i "unbonding\|dave"
for ((s=0;s<60;s++)); do vals | grep -q unbonding || break; sleep 1; done
$B balance --dir $D --node $(N 0) --who dave

hr "8. hostile client"
$B attack --dir $D --node $(N 1)

hr "9. all 5 nodes agree (slashed val3 still runs as a full node)"
sleep 2
statusall 0 1 2 3 4
for w in alice bob carol dave; do $B balance --dir $D --node $(N 3) --who $w; done

for i in 0 1 2 3 4; do stop $i; done
echo; echo "logs: $D/log-*.txt"
