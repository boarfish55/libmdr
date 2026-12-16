CC = cc
EXTRA_CFLAGS ?=
VERSION = 0.11.1
VERSION_MAJOR = $(shell echo ${VERSION} | cut -d. -f 1)
DEPDIR = .deps

# Project-mandatory flags. We *append* to CFLAGS/CPPFLAGS/LDFLAGS so that any
# flags supplied through the environment (notably dpkg-buildflags under Debian:
# hardening, -D_FORTIFY_SOURCE, -ffile-prefix-map, ...) are preserved instead of
# being clobbered. Libraries go in LIBS, not LDFLAGS.
CFLAGS += -Wall -Wmissing-prototypes -g -I. -pie -fstack-protector-strong \
	 -fstack-clash-protection -DYY_NO_LEAKS=1 -fcf-protection \
	 $(shell pkg-config --cflags libbsd-overlay libbsd-ctor \
	 libssl libcrypto)
LDFLAGS += -Wl,-z,relro -Wl,-z,now
LIBS = $(shell pkg-config --libs libbsd-overlay libbsd-ctor libssl libcrypto)
# Shared objects must not pull in libbsd-ctor: its constructor (libbsd_init_func)
# belongs in the final executable, not in libmdr.so's exported ABI.
SOLIBS = $(shell pkg-config --libs libbsd-overlay libssl libcrypto)
DEPFLAGS = -MMD -MP -MF $(DEPDIR)/$@.d
YACC = byacc

PREFIX ?= /usr/local
DESTDIR ?=
LIBDIRSUFFIX ?= lib
BINDIR = $(PREFIX)/bin
SBINDIR = $(PREFIX)/sbin
LIBDIR = $(PREFIX)/$(LIBDIRSUFFIX)
INCLUDEDIR = $(PREFIX)/include
MANDIR = $(PREFIX)/share/man
DOCDIR ?= $(PREFIX)/share/doc/libmdr

MDR_LIBOBJS = mdr.pic.o mdr_mdrd.pic.o tlsev.pic.o idxheap.pic.o \
	      idxdllist.pic.o util.pic.o xlog.pic.o mdr_reg.pic.o
MDR_AROBJS = mdr.o mdr_mdrd.o tlsev.o idxheap.o idxdllist.o util.o xlog.o \
	     mdr_reg.o
MDRD_OBJS = mdrd.o idxheap.o idxdllist.o flatconf.o mdr_reg.o mdr.o \
	    mdr_mdrd.o mdrd_client.o tlsev.o util.o xlog.o
MDRC_OBJS = mdrc.o mdr.o mdr_reg.o util.o xlog.o
MDRFSERVE_OBJS = mdrfserve.o mdr.o mdr_reg.o util.o xlog.o
BE_ECHO_OBJS = mdrd_backend_echo.o mdr.o mdr_mdrd.o xlog.o util.o idxdllist.o \
	       mdr_reg.o
BE_FILESERVE_OBJS = mdrd_backend_fileserve.o mdr.o mdr_mdrd.o xlog.o util.o \
		    idxdllist.o mdr_reg.o
MDR_TESTS_OBJS = mdr_tests.o mdr.o util.o xlog.o mdr_reg.o
XLOG_TESTS_OBJS = xlog_tests.o xlog.o

all: mdrc mdrfserve mdr_tests xlog_tests flatconf_tests mdrd mdrd_backend_echo \
	mdrd_backend_fileserve \
	libmdr.a \
	libflatconf.a \
	libmdr.so libmdr.so.${VERSION} libmdr.so.${VERSION_MAJOR} \
	libflatconf.so libflatconf.so.${VERSION} libflatconf.so.${VERSION_MAJOR}

.SUFFIXES: .c .o .pic.o
.c.pic.o:
	@mkdir -p $(DEPDIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(EXTRA_CFLAGS) $(DEPFLAGS) -c -fPIC $< -o $@
.c.o:
	@mkdir -p $(DEPDIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(EXTRA_CFLAGS) $(DEPFLAGS) -c $< -o $@

libflatconf.a: flatconf.o
	ar cr $@ flatconf.o

libflatconf.so.${VERSION}: flatconf.pic.o
	${CC} -shared $(LDFLAGS) \
		-Wl,-soname,libflatconf.so.${VERSION_MAJOR} \
		-o $@ flatconf.pic.o

libflatconf.so.${VERSION_MAJOR}: libflatconf.so.${VERSION}
	ln -fs libflatconf.so.${VERSION} $@

libflatconf.so: libflatconf.so.${VERSION}
	ln -fs libflatconf.so.${VERSION} $@

libmdr.a: ${MDR_AROBJS}
	ar cr $@ ${MDR_AROBJS}

libmdr.so.${VERSION}: ${MDR_LIBOBJS}
	${CC} -shared $(LDFLAGS) \
		-Wl,-soname,libmdr.so.${VERSION_MAJOR} \
		-o $@ ${MDR_LIBOBJS} $(SOLIBS)

libmdr.so.${VERSION_MAJOR}: libmdr.so.${VERSION}
	ln -fs libmdr.so.${VERSION} $@

libmdr.so: libmdr.so.${VERSION}
	ln -fs libmdr.so.${VERSION} $@

flatconf.c: flatconf.y mdr/flatconf.h
	${YACC} -p flatconf_yy -o flatconf.c flatconf.y

mdr_reg.c: mdr_reg.y mdr_reg.h
	${YACC} -p mdr_reg_yy -o mdr_reg.c mdr_reg.y

flatconf_tests: flatconf_tests.c flatconf.o
	$(CC) $(CPPFLAGS) $(CFLAGS) flatconf_tests.c -o flatconf_tests \
		flatconf.o $(LDFLAGS) $(LIBS)

mdr_tests: ${MDR_TESTS_OBJS}
	${CC} ${CFLAGS} ${MDR_TESTS_OBJS} ${LDFLAGS} ${LIBS} -o $@

xlog_tests: ${XLOG_TESTS_OBJS}
	${CC} ${CFLAGS} ${XLOG_TESTS_OBJS} ${LDFLAGS} ${LIBS} -o $@

mdrc: ${MDRC_OBJS}
	${CC} ${CFLAGS} ${MDRC_OBJS} ${LDFLAGS} ${LIBS} -o $@

mdrfserve: ${MDRFSERVE_OBJS}
	${CC} ${CFLAGS} ${MDRFSERVE_OBJS} ${LDFLAGS} ${LIBS} -o $@

mdrd: ${MDRD_OBJS}
	${CC} ${CFLAGS} ${MDRD_OBJS} ${LDFLAGS} ${LIBS} -o $@

mdrd_backend_echo: ${BE_ECHO_OBJS}
	${CC} ${CFLAGS} ${BE_ECHO_OBJS} ${LDFLAGS} ${LIBS} -o $@

mdrd_backend_fileserve: ${BE_FILESERVE_OBJS}
	${CC} ${CFLAGS} ${BE_FILESERVE_OBJS} ${LDFLAGS} ${LIBS} -o $@

tests: mdr_tests
	test -x /usr/bin/valgrind \
		&& valgrind --keep-stacktraces=alloc-and-free \
		--leak-check=full --track-origins=yes \
		--show-leak-kinds=definite,indirect -s ./mdr_tests \
		|| ./mdr_tests

install: all
	mkdir -p ${DESTDIR}${BINDIR}
	mkdir -p ${DESTDIR}${SBINDIR}
	mkdir -p ${DESTDIR}${LIBDIR}/pkgconfig
	mkdir -p ${DESTDIR}${INCLUDEDIR}/mdr
	mkdir -p ${DESTDIR}${DOCDIR}/examples
	mkdir -p ${DESTDIR}${MANDIR}/man1
	mkdir -p ${DESTDIR}${MANDIR}/man3
	mkdir -p ${DESTDIR}${MANDIR}/man5
	mkdir -p ${DESTDIR}${MANDIR}/man8
	mkdir -p ${DESTDIR}/etc/mdr.spec.d

	install -m 0755 mdrd ${DESTDIR}${SBINDIR}/
	install -m 0755 mdrc ${DESTDIR}${BINDIR}/
	install -m 0755 mdrfserve ${DESTDIR}${BINDIR}/
	install -m 0644 mdr/*.h ${DESTDIR}${INCLUDEDIR}/mdr/
	install -m 0644 mdr.spec ${DESTDIR}/etc/mdr.spec
	install -m 0644 mdr.spec.d/README ${DESTDIR}/etc/mdr.spec.d/README
	install -m 0644 libmdr.a ${DESTDIR}${LIBDIR}/
	install -m 0644 libflatconf.a ${DESTDIR}${LIBDIR}/
	install -m 0644 libmdr.so.${VERSION} ${DESTDIR}${LIBDIR}/
	ln -fs libmdr.so.${VERSION} ${DESTDIR}${LIBDIR}/libmdr.so.${VERSION_MAJOR}
	ln -fs libmdr.so.${VERSION} ${DESTDIR}${LIBDIR}/libmdr.so
	install -m 0644 libflatconf.so.${VERSION} ${DESTDIR}${LIBDIR}/
	ln -fs libflatconf.so.${VERSION} \
		${DESTDIR}${LIBDIR}/libflatconf.so.${VERSION_MAJOR}
	ln -fs libflatconf.so.${VERSION} ${DESTDIR}${LIBDIR}/libflatconf.so
	install -m 0644 mdrd.conf.sample ${DESTDIR}${DOCDIR}/examples/
	install -m 0644 man/*.1 ${DESTDIR}${MANDIR}/man1/
	install -m 0644 man/*.3 ${DESTDIR}${MANDIR}/man3/
	install -m 0644 man/*.5 ${DESTDIR}${MANDIR}/man5/
	install -m 0644 man/*.8 ${DESTDIR}${MANDIR}/man8/
	PC_PREFIX=${PREFIX} VERSION=${VERSION} LIBDIRSUFFIX=${LIBDIRSUFFIX} \
		./mdr.pc.sh > ${DESTDIR}${LIBDIR}/pkgconfig/mdr.pc
	PC_PREFIX=${PREFIX} VERSION=${VERSION} LIBDIRSUFFIX=${LIBDIRSUFFIX} \
		./flatconf.pc.sh > ${DESTDIR}${LIBDIR}/pkgconfig/flatconf.pc

clean: fuzz-clean
	rm -f $(DEPDIR)/* *.o mdr_tests xlog_tests mdrc mdrfserve \
		mdrd mdrd_backend_echo \
		mdrd_backend_fileserve flatconf.c flatconf_tests *.core \
		core .depend *.so *.so.[0-9]* *.a *.tmp


# Fuzzing (opt-in; not built by `all`). Needs clang for -fsanitize=fuzzer;
# gcc has no libFuzzer driver. The mdr sources are recompiled here with the
# sanitizer/coverage instrumentation rather than reusing the hardened release
# objects, so this build is deliberately separate. The harnesses also build
# under afl-clang-fast (FUZZ_CC=afl-clang-fast) since they use the libFuzzer
# entry points AFL++ understands.
#
FUZZ_CC       ?= clang
# -fno-sanitize-recover=all makes UBSan fatal like ASan: without it, UBSan
# errors are only *printed* and execution continues, so a one-line "runtime
# error:" scrolls away in libFuzzer's output and no reproducer is written.
# With it, a UBSan hit aborts -> the run stops and drops a fuzz/crash-* file.
FUZZ_SAN      ?= -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all
FUZZ_CFLAGS   ?= -g -O1 -fno-omit-frame-pointer -Wall -I.
FUZZ_DEPCFLAGS = $(shell pkg-config --cflags libbsd-overlay libssl libcrypto)
FUZZ_DEPLIBS   = $(shell pkg-config --libs libbsd-overlay libssl libcrypto)
# mdr decoder + its helpers, plus the shared spec set. No mdrd/tlsev/idx code:
# the harnesses drive umdr_* directly and don't touch the daemon paths.
FUZZ_LIBSRC    = mdr.c mdr_reg.c util.c xlog.c fuzz/fuzz_specs.c
FUZZERS        = fuzz/fuzz_umdr_print fuzz/fuzz_umdr_unpack

# Runtime knobs for the fuzz-tests / fuzz-tests-long targets. Override on the
# command line, e.g. `make fuzz-tests FUZZ_TIME=300`.
#   -max_len       MDR messages are small; cap input size to keep runs fast.
#   -timeout       flag any single input taking longer than this (hang).
#   -rss_limit_mb  bail if a run balloons memory (leak/OOM).
#   -artifact_prefix  drop crash-*/leak-*/timeout- reproducers under fuzz/.
#   -print_final_stats  coverage/exec summary when a run ends.
FUZZ_CORPUS    ?= fuzz/corpus
FUZZ_RUN_FLAGS ?= -max_len=4096 -timeout=10 -rss_limit_mb=4096 \
		  -artifact_prefix=fuzz/ -print_final_stats=1
FUZZ_TIME      ?= 60
FUZZ_LONG_TIME ?= 600
FUZZ_JOBS      ?= $(shell nproc)

# Source-based coverage (clang): a separate instrumentation from the fuzzer's
# own edge counters. Used by `fuzz-cov` to show which decoder LINES the corpus
# actually exercises — the gap more wall-time can't close.
LLVM_PROFDATA  ?= llvm-profdata-19
LLVM_COV       ?= llvm-cov-19
FUZZ_COV_FLAGS  = -fsanitize=fuzzer -fprofile-instr-generate -fcoverage-mapping
FUZZ_COV_BINS   = fuzz/fuzz_umdr_print.cov fuzz/fuzz_umdr_unpack.cov

fuzz: $(FUZZERS)

fuzz/fuzz_%: fuzz/fuzz_%.c $(FUZZ_LIBSRC)
	$(FUZZ_CC) $(FUZZ_CFLAGS) $(FUZZ_SAN) $(FUZZ_DEPCFLAGS) \
		-o $@ $< $(FUZZ_LIBSRC) $(FUZZ_DEPLIBS)

# Corpus generator: has its own main(), so no fuzzer driver. ASan still helps
# catch a bug in the packer while we build seeds.
fuzz/gen_corpus: fuzz/gen_corpus.c $(FUZZ_LIBSRC)
	$(FUZZ_CC) $(FUZZ_CFLAGS) -fsanitize=address,undefined $(FUZZ_DEPCFLAGS) \
		-o $@ $< $(FUZZ_LIBSRC) $(FUZZ_DEPLIBS)

fuzz-corpus: fuzz/gen_corpus
	mkdir -p fuzz/corpus
	./fuzz/gen_corpus fuzz/corpus

# Short coverage-guided run of each harness over the seed corpus: a good
# starting point and a CI smoke. Each run stops when FUZZ_TIME elapses (exit 0)
# or on the first crash (non-zero -> make stops), leaving a reproducer in
# fuzz/crash-*. The corpus is read-write, so discovered inputs accumulate.
fuzz-tests: fuzz fuzz-corpus
	@for f in $(FUZZERS); do \
		echo "== $$f ($(FUZZ_TIME)s) =="; \
		$$f $(FUZZ_CORPUS) $(FUZZ_RUN_FLAGS) \
			-max_total_time=$(FUZZ_TIME) || exit 1; \
	done

# In-depth run: much longer, parallel across all cores. Same corpus, so it
# resumes from and extends whatever earlier runs found. Worker logs land in
# fuzz-<n>.log. Override the budget with FUZZ_LONG_TIME / FUZZ_JOBS.
fuzz-tests-long: fuzz fuzz-corpus
	@for f in $(FUZZERS); do \
		echo "== $$f ($(FUZZ_LONG_TIME)s, $(FUZZ_JOBS) jobs) =="; \
		$$f $(FUZZ_CORPUS) $(FUZZ_RUN_FLAGS) \
			-max_total_time=$(FUZZ_LONG_TIME) \
			-jobs=$(FUZZ_JOBS) -workers=$(FUZZ_JOBS) || exit 1; \
	done

# Coverage-instrumented harnesses (separate binaries so the sanitizer build is
# untouched). Not driven by the fuzzer's edge counters — clang source coverage.
fuzz/fuzz_%.cov: fuzz/fuzz_%.c $(FUZZ_LIBSRC)
	$(FUZZ_CC) $(FUZZ_CFLAGS) $(FUZZ_COV_FLAGS) $(FUZZ_DEPCFLAGS) \
		-o $@ $< $(FUZZ_LIBSRC) $(FUZZ_DEPLIBS)

# Replays the corpus (-runs=0, no mutation) through the coverage build and
# reports which mdr.c lines the corpus reaches. The annotated dump marks
# unexercised lines (count "0") — that gap is what new inputs/harnesses must
# close; more fuzzing time cannot. Needs llvm-profdata/llvm-cov (pkg llvm-19).
fuzz-cov: $(FUZZ_COV_BINS) fuzz-corpus
	@rm -f fuzz/*.profraw fuzz/coverage.profdata
	@for b in $(FUZZ_COV_BINS); do \
		echo "== replay $$b over corpus =="; \
		LLVM_PROFILE_FILE=fuzz/$$(basename $$b).profraw \
			$$b $(FUZZ_CORPUS) -runs=0 >/dev/null 2>&1 || true; \
	done
	$(LLVM_PROFDATA) merge -sparse fuzz/*.profraw -o fuzz/coverage.profdata
	@echo
	@echo "=== mdr.c line coverage exercised by the corpus ==="
	$(LLVM_COV) report $(firstword $(FUZZ_COV_BINS)) \
		$(patsubst %,-object %,$(wordlist 2,99,$(FUZZ_COV_BINS))) \
		-instr-profile=fuzz/coverage.profdata mdr.c
	@$(LLVM_COV) show $(firstword $(FUZZ_COV_BINS)) \
		$(patsubst %,-object %,$(wordlist 2,99,$(FUZZ_COV_BINS))) \
		-instr-profile=fuzz/coverage.profdata \
		-show-line-counts-or-regions mdr.c > fuzz/coverage_mdr.txt
	@echo "annotated dump: fuzz/coverage_mdr.txt (grep -nE '^ *0\\|' for dead lines)"

# Removes fuzz build outputs and the regenerable corpus. Crash reproducers
# (crash-*/leak-*/timeout-*) are deliberately left in place: they are findings,
# not build artifacts. Delete those by hand once triaged.
fuzz-clean:
	rm -f $(FUZZERS) fuzz/gen_corpus $(FUZZ_COV_BINS)
	rm -f fuzz/*.profraw fuzz/coverage.profdata fuzz/coverage_mdr.txt
	rm -rf fuzz/corpus

-include $(DEPDIR)/*
