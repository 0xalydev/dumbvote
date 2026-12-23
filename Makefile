CC ?= gcc
CFLAGS ?= -O3 -march=native -Wall -Wextra
CORE = src/sha256.c src/wots.c src/vote.c
all: bin/sim bin/selftest bin/crash
bin/sim: src/sim.c $(CORE) src/*.h ; @mkdir -p bin ; $(CC) $(CFLAGS) -o $@ src/sim.c $(CORE) -lpthread
bin/selftest: test/selftest.c $(CORE) src/*.h ; @mkdir -p bin ; $(CC) $(CFLAGS) -o $@ test/selftest.c src/sha256.c src/wots.c
bin/crash: test/crash.c $(CORE) src/*.h ; @mkdir -p bin ; $(CC) $(CFLAGS) -o $@ test/crash.c $(CORE)
test: all ; ./bin/selftest && ./bin/crash
clean: ; rm -rf bin
