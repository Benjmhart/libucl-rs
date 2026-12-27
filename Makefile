CC ?= cc
CFLAGS ?= -O2 -std=gnu11 -Wall -Wextra

.PHONY: all test clean
all: target/c-oracle

target/c-oracle: tests/c_oracle.c upstream/src/ucl_parser.c upstream/src/ucl_emitter.c upstream/src/ucl_emitter_streamline.c upstream/src/ucl_emitter_utils.c upstream/src/ucl_hash.c upstream/src/ucl_msgpack.c upstream/src/ucl_util.c upstream/src/ucl_sexp.c
	@mkdir -p target
	$(CC) $(CFLAGS) -Iupstream/include -Iupstream/src -Iupstream/uthash -Iupstream/klib tests/c_oracle.c upstream/src/ucl_parser.c upstream/src/ucl_emitter.c upstream/src/ucl_emitter_streamline.c upstream/src/ucl_emitter_utils.c upstream/src/ucl_hash.c upstream/src/ucl_msgpack.c upstream/src/ucl_util.c upstream/src/ucl_sexp.c -o $@ -lm

test: all
	cargo test -j 2

clean:
	cargo clean
	rm -rf target
