# Results

2,000 validators, 50 slots, one vote per validator per slot, every vote verified. Bytes and hash counts are exact.
Times are from one 2.3 GHz Xeon core with SHA-NI (55 to 61 ns per hash across the four runs).

| Setting | Signature | Vote | Block | MB/s | MB/s x5 | Verify hashes | Block check, 1 core | Sign hashes | Hashes per key |
|---|---|---|---|---|---|---|---|---|---|
| 128-bit, w=256 | 304 B | 360 B | 720 KB | 3.6 | 18.0 | 1318 | 146 ms | 19114 | 16407 |
| 128-bit, w=32 | 464 B | 520 B | 1040 KB | 5.2 | 26.0 | 270 | 30 ms | 17316 | 3359 |
| 192-bit, w=256 | 640 B | 704 B | 1408 KB | 7.0 | 35.2 | 2208 | 270 ms | 20386 | 24622 |
| 192-bit, w=32 | 1000 B | 1064 B | 2128 KB | 10.6 | 53.2 | 452 | 56 ms | 17242 | 5058 |

Toly's post: 325 B signature, 400 B vote, 800 KB block, 4 MB/s, 20 MB/s with the x5 multiplier.

## Dropped votes

128-bit, w=256, 2% of votes dropped: 99963 transactions for 98017 landed votes (2.0% extra, the refills). Lowest unspent-key count seen: 27 of a 32-key buffer. Rejected: 0.

## All four spends, every slot

8000 transactions and 2.88 MB per block, 14.4 MB/s before any multiplier, 576 ms to check on one core.

## Crash test

5000000 votes per mode, 100078 crashes each.

| Signer | Keys signed twice | Double-signs that left the machine | Keys burned unused |
|---|---|---|---|
| Writes key number before signing | 0 | 0 | 25116 |
| Writes after sending | 50110 | 24994 | 0 |

With real signatures (2000 pairs): both signatures of a reused key verify in 2000 of 2000 pairs. When the first vote had landed, the chain refused the second as spent in 1000 of 1000. When the first never landed, the second was accepted in 1000 of 1000. Restart to a signed vote: 1.5 ms.
