CC = $(if $(shell which clang),clang,gcc)
CFLAGS= -O3 -pedantic -Wall -Wextra -std=c99
CBMC = cbmc
TARGET = sha256

.PHONY: all test test99 bench99 fuzz99 verify verify99 clean

$(TARGET).o: sha256.c sha256.h
	$(CC) $(CFLAGS) -c -o $@ $<

sha99.o: sha99.c sha99.h sha256.h
	$(CC) $(CFLAGS) -c -o $@ $<

test: sha256.c sha256.h
	$(CC) $(CFLAGS) -o $(TARGET) -DSHA256_SELF_TEST__ $<

test99: sha99.c sha99.h sha256.c sha256.h
	$(CC) $(CFLAGS) -o sha99 -DSHA99_SELF_TEST__ sha99.c sha256.c

bench99: sha99.c sha99.h sha256.c sha256.h
	$(CC) $(CFLAGS) -o sha99-bench -DSHA99_BENCH__ sha99.c sha256.c

fuzz99: fuzz99.c sha99.c sha99.h sha256.c sha256.h
	@if $(CC) -O1 -g -fsanitize=fuzzer,address -std=c99 \
		-fno-omit-frame-pointer -o sha99-fuzz fuzz99.c sha99.c sha256.c 2>/dev/null; then \
		echo "libFuzzer harness built: ./sha99-fuzz"; \
	else \
		gcc -O1 -g -fsanitize=address -DFUZZ_STANDALONE -std=c99 \
			-o sha99-fuzz fuzz99.c sha99.c sha256.c && \
		echo "ASan standalone fuzz driver built: ./sha99-fuzz"; \
	fi

verify99:
	$(CBMC) sha99.c -DSHA99_SELF_TEST__ $(if $(FUNC),--function $(FUNC),) \
		--unwind 64 --partial-loops \
		--bounds-check --pointer-check --pointer-primitive-check \
		--memory-leak-check --malloc-may-fail --malloc-fail-null \
		--signed-overflow-check --unsigned-overflow-check

all: test test99 bench99 $(TARGET).o sha99.o

clean:
	rm -f $(TARGET) sha99 sha99-bench sha99-fuzz *.o

verify:
	$(CBMC) sha256.c -DSHA256_SELF_TEST__ -D_cbmc_ $(if $(FUNC),--function $(FUNC),) \
		--unwind 64 --partial-loops \
		--bounds-check \
		--memory-leak-check --malloc-may-fail --malloc-fail-null \
		--pointer-check --pointer-primitive-check --pointer-overflow-check \
		--div-by-zero-check --conversion-check \
		--signed-overflow-check --unsigned-overflow-check \
		--undefined-shift-check --float-overflow-check
