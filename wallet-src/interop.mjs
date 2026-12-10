import * as W from './core.mjs';
const api = (p, o) => fetch('http://127.0.0.1:8080' + p, o).then(async r => ({ s: r.status, j: await r.json() }));
const wait = (ms) => new Promise(r => setTimeout(r, ms));
const seed = W.newSeed();
const words = W.seedToWords(seed);
console.log('words:', words.split(' ').length, 'roundtrip', W.hex(W.wordsToSeed(words)) === W.hex(seed));
const k = W.keysFromSeed(seed);
console.log('address', k.address);
import('node:child_process').then(()=>{});
const { execSync } = await import('node:child_process');
console.log(execSync(`/home/claude/qchain/target/release/qchain send --dir /home/claude/qchain/net --node 127.0.0.1:9100 --from faucet --to ${k.address} --amount 20000 2>&1 | tail -2`).toString());
let a; for (let i = 0; i < 20; i++) { await wait(1000); a = (await api('/api/account/' + k.address)).j; if (a.balance > 0) break; }
console.log('balance', a.balance, 'has_pubkey', a.has_pubkey);
const st = (await api('/api/status')).j;
const to = '11'.repeat(32);
const tx = W.buildTx(seed, { type: 'transfer', to, amount: 123 }, { fee: 1, nonce: a.nonce + a.pending, chainId: st.chain_id, includePk: !a.has_pubkey });
console.log('tx bytes', tx.hex.length / 2);
console.log('submit', JSON.stringify(await api('/api/tx', { method: 'POST', body: JSON.stringify({ tx: tx.hex }) })));
for (let i = 0; i < 15; i++) { await wait(1000); a = (await api('/api/account/' + k.address)).j; if (a.nonce > 0) break; }
console.log('after: balance', a.balance, 'nonce', a.nonce, 'has_pubkey', a.has_pubkey, '(expect balance', 20000 - 124, ')');
console.log('recipient', JSON.stringify((await api('/api/account/' + to)).j.balance));
// second tx without pk (chain remembers it) + a stake
const tx2 = W.buildTx(seed, { type: 'stake', amount: 15000 }, { fee: 1, nonce: a.nonce, chainId: st.chain_id, includePk: false });
console.log('stake tx bytes', tx2.hex.length / 2, JSON.stringify(await api('/api/tx', { method: 'POST', body: JSON.stringify({ tx: tx2.hex }) })));
// bad: wrong chain id, bad signature (tampered)
const bad = W.buildTx(seed, { type: 'transfer', to, amount: 1 }, { fee: 1, nonce: 99, chainId: 1, includePk: false });
console.log('wrong chain ->', JSON.stringify(await api('/api/tx', { method: 'POST', body: JSON.stringify({ tx: bad.hex }) })));
const t3 = W.buildTx(seed, { type: 'transfer', to, amount: 1 }, { fee: 1, nonce: 5, chainId: st.chain_id, includePk: false });
const tampered = t3.hex.slice(0, 80) + (t3.hex[80] === '0' ? '1' : '0') + t3.hex.slice(81);
console.log('tampered ->', JSON.stringify(await api('/api/tx', { method: 'POST', body: JSON.stringify({ tx: tampered }) })));
// vault
const v = await W.sealSeed(seed, 'pw123');
console.log('vault ok', W.hex(await W.openSeed(v, 'pw123')) === W.hex(seed));
try { await W.openSeed(v, 'nope'); } catch (e) { console.log('wrong pw ->', e.message); }
