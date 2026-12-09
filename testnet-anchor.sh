#!/usr/bin/env bash
# Live anchor workflow: get a checkpoint payload, wrap it in a Bitcoin-format transaction,
# verify it against the chain, show a tampered anchor being caught, restart with checkpoints.txt.
set -u
cd "$(dirname "$0")"
cargo build --release -q || exit 1
B=./target/release/qchain; D=net
rm -rf $D; pkill -f "qchain node" 2>/dev/null; sleep 0.5
hr() { echo; echo "=== $* ==="; }
$B init --dir $D --validators 4 --wallets alice >/dev/null
$B node --dir $D --key val0 --listen 127.0.0.1:9100 > $D/log0.txt 2>&1 &
for i in 1 2 3; do $B node --dir $D --key val$i --listen 127.0.0.1:910$i --seeds 127.0.0.1:9100 > $D/log$i.txt 2>&1 & done
hr "1. run until height 25"
until [ "$($B status --dir $D --node 127.0.0.1:9100 | sed -n 's/.*height=\([0-9]*\).*/\1/p')" -ge 25 ] 2>/dev/null; do sleep 1; done
$B status --dir $D --node 127.0.0.1:9100
hr "2. latest checkpoint -> OP_RETURN payload"
OUT=$($B checkpoint --dir $D --node 127.0.0.1:9100); echo "$OUT" | head -3
PAYLOAD=$(echo "$OUT" | sed -n 's/^OP_RETURN payload.*: //p')
LINE=$(echo "$OUT" | tail -1 | sed 's/^ *//')
mkraw() { python3 -c "
d=bytes.fromhex('$1')
t=bytes([2,0,0,0,1])+bytes([7]*32)+bytes([0,0,0,0,0,255,255,255,255])+bytes([1,0,0,0,0,0,0,0,0])
s=bytes([0x6a,len(d)])+d
print((t+bytes([len(s)])+s+bytes(4)).hex())"; }
hr "3. as a Bitcoin transaction (format bitcoin-cli produces); verify against the chain"
RAW=$(mkraw $PAYLOAD); echo "raw tx: ${RAW:0:60}..."
$B verify-anchor --dir $D --node 127.0.0.1:9101 --txhex $RAW
hr "4. a tampered anchor (one wrong byte in the hash) is caught"
BAD="${PAYLOAD:0:30}ff${PAYLOAD:32}"
$B verify-anchor --dir $D --node 127.0.0.1:9101 --txhex $(mkraw $BAD)
hr "5. a Bitcoin transaction with no qchain data"
$B verify-anchor --dir $D --node 127.0.0.1:9101 --txhex $(mkraw 68656c6c6f)
hr "6. node restarts with checkpoints.txt: loads it and keeps running"
echo "$LINE" > $D/checkpoints.txt; cat $D/checkpoints.txt
pkill -f "qchain node"; sleep 1
$B node --dir $D --key val0 --listen 127.0.0.1:9100 > $D/log0b.txt 2>&1 &
for i in 1 2 3; do $B node --dir $D --key val$i --listen 127.0.0.1:910$i --seeds 127.0.0.1:9100 > $D/log${i}b.txt 2>&1 & done
sleep 8; grep -h "checkpoints loaded" $D/log0b.txt
$B status --dir $D --node 127.0.0.1:9100
pkill -f "qchain node"
