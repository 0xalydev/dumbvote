# Dumbvote

Toly called it "the dumbest way to do this". This is that way, built.

A working build of the quantum-safe vote Toly sketched for Solana on 18 December 2026
([post](https://x.com/toly/status/2133938052234084524)): validators sign votes with one-time hash
signatures and the votes go into the block as plain transactions. His estimate was 400 bytes a vote,
800 KB a block, 4 MB/s, and 20 MB/s per validator with a x5 allowance for repair.

This repo runs that design with 2,000 validators and real signatures, and measures it.

## What came out

- At 128-bit hashes the design is under its own budget: 360-byte votes, 720 KB blocks, 3.6 MB/s, 18 MB/s with the x5 multiplier.
- At the 192-bit level Anza chose for Ax, the same design needs 704 to 1,064 bytes a vote: 35 to 53 MB/s with the multiplier.
- The small signature is paid for in hashes. Checking a 2,000-vote block at 128-bit, w=256 is 2.6 million hashes: 146 ms on one 2.3 GHz core, against a 200 ms slot. With w=32 it is 30 ms, at 520 bytes a vote.
- A signer that writes the key number to disk before signing reused no key in 5 million votes with 100,000 random crashes. One that writes afterwards did.
- Two epochs of pre-allocated keys is about 14 MB of state per validator. A 32-key buffer was enough in our runs, because every vote carries its replacement.

Everything is in [RESULTS.md](RESULTS.md), produced by `sh run_all.sh`.

## How it maps to the post

| The post | Here |
|---|---|
| "Wots with 4 spends" | Target-sum Winternitz. Each key is four one-time keys under a 2-level hash tree, so a signature carries two extra hashes. |
| 325-byte signature | 304 bytes at 128-bit, w=256 (16 chains x 16 B + 16 B randomizer + 2 x 16 B path). |
| 32 bytes for the bank hash | Same. |
| 32 bytes for the next key | The next key's root, 16 or 24 bytes. It is covered by the signature. |
| "a couple of bytes for indexes" | 8 bytes: validator, key number, spend number, vote type. |
| Unspent buffer, one key added per spend | A per-validator window of keys with four spend bits each. A vote names a key, the chain checks the bit, sets it, and appends the next key. |
| 2,000 txs per block, 200 ms slots | Same. |
| x5 for Turbine repair | Applied to the measured bytes as a multiplier. The network is not simulated. |

## Layout

- `src/sha256.c` SHA-256, portable and SHA-NI, with a counter on every compression
- `src/wots.c` the signature scheme and the four parameter sets
- `src/vote.c` vote format and the on-chain key buffer rule
- `src/sim.c` the validator run
- `test/crash.c` crash and key-reuse test
- `src/wasm.c`, `docs/` the browser build that verifies a real exported block

## Run

```
make
./bin/selftest
./bin/crash
./bin/sim --set 128-w256 --validators 2000 --slots 50
sh run_all.sh         # every number in RESULTS.md, about 12 minutes on 2 cores
```

`sim` options: `--set`, `--validators`, `--slots`, `--depth` (key buffer size), `--loss` (share of votes dropped),
`--fallback` (share of validators using all four spends), `--dump FILE SLOT` (export a block for the browser).

Browser build: `clang --target=wasm32 -O3 -nostdlib -ffreestanding -fno-builtin -Wl,--no-entry -Wl,--strip-all -Wl,--initial-memory=8388608 -o docs/dumbvote.wasm src/wasm.c src/sha256.c src/wots.c src/vote.c`,
then `python3 tools/make_results.py` and serve `docs/`.

## Limits

- One machine. No networking, Turbine, repair, forks, leaders or stake weights.
- Not part of Agave and not a proposal. It is the post, built.
- The signature code is ours and unaudited. The two 192-bit target sums are from Table 13 of the Alpenglow white paper v1.2; the 128-bit ones follow the same rule.
- Clones of one validator signing with the same key are not prevented. The chain refuses the second spend on a fork; it cannot stop both signatures from existing.

## License

Apache-2.0
