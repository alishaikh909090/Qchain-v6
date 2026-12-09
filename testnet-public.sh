#!/usr/bin/env bash
# Public-join rehearsal on localhost: an OUTSIDER with no access to the founders' files
# creates their own key, downloads genesis over HTTP, gets faucet coins, joins through ONE
# seed node, discovers the rest, stakes, and becomes a validator. Plus a flood attack.
set -u
cd "$(dirname "$0")"
cargo build --release -q || exit 1
B=./target/release/qchain
D=net; O=outsider
rm -rf $D $O
pkill -f "qchain node" 2>/dev/null; sleep 0.5
hr() { echo; echo "=== $* ==="; }
api() { curl -s "127.0.0.1:$1$2" ; }

hr "1. founders create the network (4 validators); val0 is the public seed + faucet + explorer"
$B init --dir $D --validators 4 --wallets faucet | tail -2
$B node --dir $D --key val0 --listen 127.0.0.1:9100 --http 127.0.0.1:8080 --faucet faucet > $D/log-val0.txt 2>&1 &
sleep 1
for i in 1 2 3; do $B node --dir $D --key val$i --listen 127.0.0.1:910$i --seeds 127.0.0.1:9100 > $D/log-val$i.txt 2>&1 & done
sleep 6
api 8080 /api/status | python3 -c "import sys,json;s=json.load(sys.stdin);print('seed status: height',s['height'],'validators',s['validators'],'peers',s['peers'],'(every node was given ONLY the seed address)')"

hr "2. an outsider, in an empty directory, creates their own key"
KG=$($B keygen --dir $O --name me); echo "$KG"
ADDR=$(echo "$KG" | sed -n 's/^address: //p')
echo "outsider address: ${ADDR:0:16}..."

hr "3. outsider downloads genesis from the seed's HTTP API"
$B fetch-genesis --dir $O --http 127.0.0.1:8080
echo "operator's copy:  sha3=$(python3 -c "import hashlib;print(hashlib.sha3_256(open('$D/genesis.bin','rb').read()).hexdigest())")"

hr "4. outsider requests faucet coins (then tries again, then another address)"
curl -s -X POST 127.0.0.1:8080/api/faucet -d "{\"address\":\"$ADDR\"}"; echo
sleep 3
curl -s -X POST 127.0.0.1:8080/api/faucet -d "{\"address\":\"$ADDR\"}"; echo
OTHER=$(python3 -c "print('ab'*32)")
curl -s -X POST 127.0.0.1:8080/api/faucet -d "{\"address\":\"$OTHER\"}"; echo
api 8080 /api/account/$ADDR; echo

hr "5. outsider starts a node knowing only the seed -> discovers the other validators"
$B node --dir $O --key me --listen 127.0.0.1:9110 --http 127.0.0.1:8081 --seeds 127.0.0.1:9100 > $O/log.txt 2>&1 &
sleep 8
api 8081 /api/status | python3 -c "import sys,json;s=json.load(sys.stdin);print('outsider node: height',s['height'],'peers',s['peers'],'known_peers',s['known_peers'])"
grep -h "synced\|connected" $O/log.txt | head -6

hr "6. outsider stakes 15000 and becomes a validator (no one approves it)"
$B stake --dir $O --node 127.0.0.1:9110 --from me --amount 15000
sleep 3
api 8080 /api/validators | python3 -c "
import sys,json;v=json.load(sys.stdin)
print('validators:',len([x for x in v['validators'] if x['status']=='active']),' total stake',v['total_stake'])
for x in v['validators']: print('  ',x['address'][:12],x['stake'],x['status'])"
grep -h "ACTIVE\|now a validator" $O/log.txt | head -2

hr "7. outsider's node votes; blocks carry its signature"
sleep 6
grep -c "vote " $O/log.txt | xargs echo "votes cast by outsider:"
api 8080 /api/blocks?limit=1 | python3 -c "import sys,json;b=json.load(sys.stdin)[0];print('latest block',b['height'],'votes',b['votes'],'bytes',b['bytes'])"

hr "8. flood attack on the seed (5000 requests as fast as possible)"
$B flood --dir $D --node 127.0.0.1:9100
grep -h "RATE LIMIT" $D/log-val0.txt | head -1
api 8080 /api/status | python3 -c "import sys,json;s=json.load(sys.stdin);print('seed still healthy: height',s['height'])"

hr "9. all nodes agree"
for p in 8080 8081; do api $p /api/status | python3 -c "import sys,json;s=json.load(sys.stdin);print('http $p: height',s['height'],'tip',s['tip'][:12],'supply',s['supply'])"; done
echo "explorer: http://127.0.0.1:8080/"
if [ "${KEEP:-0}" = 1 ]; then echo "(left running)"; exit 0; fi
pkill -f "qchain node"
