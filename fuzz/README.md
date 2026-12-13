# mdr fuzzing

Coverage-guided fuzzing of the MDR wire decoder — the untrusted-input
surface. `umdr_init()` frames a raw byte buffer; everything downstream
(`umdr_print`, `umdr_unpack`, the `umdr_vec_a*` / `umdr_rseq` element
readers) walks attacker-controlled bytes. These harnesses drive that path
with ASan + UBSan doing the actual bug detection.

## Targets

- **`fuzz_umdr_print`** — `umdr_init()` then `umdr_print()`. `mdr_print()`
  looks the input's DCV up in the registry (the same specs the unpack
  harness loads) and renders it through that spec; an unknown DCV only gets
  a hex dump. Covers the lookup and rendering paths, including truncated
  messages that `umdr_init()` accepts.
- **`fuzz_umdr_unpack`** — typed. Applies every spec in `fuzz_all_specs[]`
  to the input (`umdr_unpack` does not check dcv against the spec, so any
  spec goes against any bytes), then walks the result through the public
  accessor API. This is what drives the trusted-length element readers.

Shared message shapes live in `fuzz.spec` so the corpus generator and the
unpack harness stay in sync. `fuzz_specs.{h,c}` loads that file alongside the
shipped `mdr.spec` and resolves each DCV through `mdr_get_spec()`; the
`FUZZ_DCV_*` macros in `fuzz_specs.h` must match the entries in `fuzz.spec`.

Both paths are relative to the source root, so the harnesses and
`gen_corpus` must be run from there — which is what the `fuzz*` targets in
`GNUmakefile` do.

## Build

Needs `clang` (libFuzzer). gcc has no `-fsanitize=fuzzer` driver.

    apt install clang            # afl++ also works, see below
    make fuzz                    # builds both harnesses

## Seed corpus

    make fuzz-corpus             # writes valid MDRs to fuzz/corpus/

Seeds are packed with `pmdr_pack()` over the same specs, so the fuzzer starts
from well-framed messages instead of rediscovering the header layout.

## Run

    ./fuzz/fuzz_umdr_print  fuzz/corpus/
    ./fuzz/fuzz_umdr_unpack fuzz/corpus/

Useful flags: `-max_len=4096 -rss_limit_mb=4096 -timeout=10`. A crashing
input is written to `crash-*` / `leak-*` / `timeout-*`; re-run the harness on
that file to reproduce. Keep reproducers as permanent regression seeds.

CI smoke run (bounded):

    ./fuzz/fuzz_umdr_print fuzz/corpus/ -runs=200000

## AFL++ instead of libFuzzer

The harnesses use the libFuzzer entry points AFL++ understands, so:

    make fuzz FUZZ_CC=afl-clang-fast FUZZ_SAN=
    afl-fuzz -i fuzz/corpus -o fuzz/afl_out -- ./fuzz/fuzz_umdr_print @@

## Notes

- This build recompiles the mdr sources with instrumentation; it does **not**
  reuse the hardened release objects. Kept out of `all` on purpose.
- The daemon/config paths are out of scope. `flatconf` in particular parses
  trusted local admin config, not network input, and is intentionally not
  fuzzed here.
- The decoder is where the 2026-07 review flagged the confirmed AM-unpack and
  rseq out-of-bounds defects — check whether those are already fixed before
  treating a crash as a new find.
