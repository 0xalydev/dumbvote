#!/bin/sh
# Reproduces every number in RESULTS.md. Takes about 12 minutes on 2 cores.
set -e
mkdir -p results
make -s all
./bin/selftest
./bin/crash results/crash.json
for s in 128-w32 192-w32 128-w256 192-w256; do
  ./bin/sim --set $s --validators 2000 --slots 50 --out results/base-$s.json --dump docs/block-$s.bin 40
done
./bin/sim --set 128-w256 --validators 2000 --slots 50 --loss 0.02 --out results/loss2-128-w256.json
./bin/sim --set 128-w256 --validators 2000 --slots 12 --fallback 1.0 --out results/allspends-128-w256.json
echo done
