#!/bin/bash
# Genesis without a trusted key-holder: each of 3 operators makes their own key and shares ONLY the public key.
set -e
B=./target/release/qchain; R=${R:-gen}; rm -rf $R; mkdir -p $R
echo "=== 1. three operators each create a key on their own 'machine' ==="
for n in a b c; do $B keygen --dir $R/$n --name val | grep -E "public key"; done
echo; echo "=== 2. founder builds genesis from the three PUBLIC keys only ==="
$B init --dir $R/net --pubkeys $R/a/keys/val.pub,$R/b/keys/val.pub,$R/c/keys/val.pub --wallets faucet
echo "founder's keys dir holds: $(ls $R/net/keys | tr '\n' ' ') (no validator private keys)"
echo; echo "=== 3. operators receive genesis.bin and start their own nodes ==="
i=0; for n in a b c; do cp $R/net/genesis.bin $R/$n/; done
$B node --dir $R/a --key val --listen 127.0.0.1:9200 > $R/a.log 2>&1 &
sleep 1
$B node --dir $R/b --key val --listen 127.0.0.1:9201 --seeds 127.0.0.1:9200 > $R/b.log 2>&1 &
$B node --dir $R/c --key val --listen 127.0.0.1:9202 --seeds 127.0.0.1:9200 > $R/c.log 2>&1 &
sleep 12
for p in 9200 9201 9202; do $B status --dir $R/a --node 127.0.0.1:$p; done
pkill -f "qchain node" || true
H=$(grep -c FINAL $R/a.log); echo "blocks finalized on node a: $H"
[ "$H" -ge 3 ] && echo "PASS: chain runs with validators nobody but themselves ever held keys for"
