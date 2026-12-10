# Block size: where the bytes go, what we saved, what STARK aggregation would take

Measured with `qchain sizes` (4 validators, 10 transfers per block).

| | Before (v5) | After (v6) |
|---|---|---|
| Transfer from a returning sender | 5,342 B | 3,415 B (-36%) |
| Block, 10 returning senders | 80,420 B | 61,150 B (-24%) |
| Bitcoin transfer, for scale | ~250 B | |

Per-transfer cryptography is now one 3,309 B ML-DSA-65 signature (was signature + 1,952 B public key).

## Done in v6: reveal the public key once
A transaction names its sender by address (a SHA3 hash of the key). The full key travels only
with an account's first transaction; the chain stores it and verifies later transactions
against the stored key. Tested: missing key on first spend, wrong key for the address, and
a signature by someone else are all rejected; resync from genesis works with compact txs.

## Next savings, cheapest first (not built)
1. ~~Votes are stored twice~~ **DONE (v7).** Block N+1's `last_commit` is now the finality
   certificate for block N (it must carry > 2/3 of the previous active set, or the block is
   invalid). Older blocks drop their own copy: -45% on empty blocks, -22% on a 10-transfer block.
   On disk: `blocks.bin` holds stripped blocks, `tip.bin` the newest block with its votes. On the
   wire, sync batches send one extra block so the receiver can rebuild the last certificate.
2. **ML-DSA-44 for ordinary transfers.** 2,420 B signature (-27%) at NIST security level 2
   instead of 3. A policy decision, not an engineering one.
3. **A smaller signature scheme (Falcon / FN-DSA, ~666 B signature).** Largest single cut
   (-80% signature), but the standard is still being finalized and its signing needs careful
   constant-time floating-point handling. Re-evaluate when FIPS 206 is final.

## STARK aggregation: what it is and why it is not built yet
Idea: one hash-based proof says "these N ML-DSA signatures all verified", replacing N x 3.3 KB.
STARKs rely only on hashes, so they are quantum-safe (SNARK wrappers such as Groth16 are
not, and must be avoided).

What it takes:
- A prover that runs ML-DSA verification (lattice arithmetic, NTT, SHAKE hashing) inside a
  proof system, normally via a zkVM (e.g. RISC Zero or SP1) or a hand-written circuit.
- Recursion/aggregation so proofs of many blocks fold into one.
- Heavy proving hardware; proving time per block is the real cost.

Why not now (approximate figures from general knowledge, not measured here): a STARK proof is
typically tens to a few hundred KB, so it only beats raw signatures once a proof covers
roughly 30-100+ signatures. A block today has about 14 (10 txs + 4 votes). It pays off at higher
throughput, and the three savings above are bigger wins for the next year of testnet.

Recommended: ship items 1-2, measure real traffic, and fund a specialist ZK engineer (or
vendor) for aggregation when blocks regularly carry hundreds of signatures.
