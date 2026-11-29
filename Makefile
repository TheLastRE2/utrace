CC      ?= gcc
CFLAGS  := -std=c17 -Wall -Wextra -Werror -O2 -Iinclude
PREFIX  ?= /usr/local

SRCS    := src/main.c src/tracer.c src/maps.c src/cyclic.c src/syscalls_x64.c
LIBSRCS := src/tracer.c src/maps.c src/cyclic.c src/syscalls_x64.c

.PHONY: all test install clean

all: bin/utrace

bin/utrace: $(SRCS) include/utrace.h
	@mkdir -p bin
	$(CC) $(CFLAGS) $(SRCS) -o $@

bin/test_unit: tests/test_unit.c $(LIBSRCS) include/utrace.h
	@mkdir -p bin
	$(CC) $(CFLAGS) tests/test_unit.c $(LIBSRCS) -o $@

bin/fault_fixture: tests/fault_fixture.c
	@mkdir -p bin
	$(CC) $(CFLAGS) tests/fault_fixture.c -o $@

test: bin/utrace bin/test_unit bin/fault_fixture
	./bin/test_unit
	./bin/utrace --version | grep -q "0.2.0"
	./bin/utrace --no-color -S -c -- ./bin/fault_fixture
	@set +e; ./bin/utrace --no-color -j bin/crash.json -- ./bin/fault_fixture fault; rc=$$?; \
		if [ $$rc -eq 139 ]; then echo "[PASS] end-to-end SIGSEGV ptrace triage & JSON export"; else exit 1; fi
	@grep -q '"signal": 11' bin/crash.json && rm -f bin/crash.json

install: bin/utrace
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 bin/utrace $(DESTDIR)$(PREFIX)/bin/utrace

clean:
	rm -rf bin
