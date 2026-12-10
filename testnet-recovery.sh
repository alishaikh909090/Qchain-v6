#!/bin/bash
B=./target/release/qchain; R=/tmp/claude-0/rec; rm -rf $R; mkdir -p $R
for n in a b c; do $B keygen --dir $R/$n --name val >/dev/null; done
$B init --dir $R/net --pubkeys $R/a/keys/val.pub,$R/b/keys/val.pub,$R/c/keys/val.pub --wallets x >/dev/null
for n in a b c; do cp $R/net/genesis.bin $R/$n/; done
start(){ $B node --dir $R/$1 --key val --listen 127.0.0.1:$2 ${3:+--seeds $3} >> $R/$1.log 2>&1 & echo $! > $R/$1.pid; }
h(){ $B status --dir $R/a --node 127.0.0.1:$1 2>&1 | grep -o "height=[0-9]*"; }
start a 9300; sleep 1; start b 9301 127.0.0.1:9300; start c 9302 127.0.0.1:9300; sleep 14
echo "healthy: a $(h 9300) b $(h 9301) c $(h 9302)"
D=$R/c/node-val
for case in delete_tip stale_tip garbage_tail; do
  kill -9 $(cat $R/c.pid); sleep 1
  cp $D/tip.bin $R/tip.old 2>/dev/null
  case $case in
   delete_tip) rm $D/tip.bin;;
   stale_tip) sleep 4; cp $R/tip.old $D/tip.bin;;   # tip.bin older than blocks.bin tail
   garbage_tail) head -c 777 /dev/urandom >> $D/blocks.bin;;
  esac
  start c 9302 127.0.0.1:9300; sleep 9
  echo "$case: c restarted -> a $(h 9300) c $(h 9302)  | $(grep -c 'REJECT' $R/c.log) rejects; $(tail -n 30 $R/c.log | grep -i 'truncat\|panic' | tail -1)"
done
pkill -f "qchain node"
