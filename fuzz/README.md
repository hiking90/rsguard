# rsguard fuzz targets

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer) harnesses
for rsguard's untrusted-input parsers. These mirror the parsers libselinux
ships to OSS-Fuzz (`selabel_file_compiled-fuzzer`, `selabel_file_text-fuzzer`)
— the formats rsguard reimplements in pure Rust.

| target    | parser under test                                  | libselinux analogue              |
|-----------|----------------------------------------------------|----------------------------------|
| `bin_ra`  | compiled `file_contexts.bin.ra` archive + DFA blob | `selabel_file_compiled-fuzzer`   |
| `text_fc` | text `file_contexts` parse → regex → DFA compile   | `selabel_file_text-fuzzer`       |
| `bin_v6`  | v6 (TREE_LAYOUT, big-endian) `file_contexts.bin`   | `selabel_file_compiled-fuzzer`   |
| `bin_v5`  | v5 (flat, little-endian) `file_contexts.bin`       | `selabel_file_compiled-fuzzer`   |

The invariant for every target: arbitrary bytes must produce an `Err` or a
clean miss, **never a panic, OOB read, or hang**.

`text_fc`, `bin_v6` and `bin_v5` load their input with
`LabelFile::from_bytes`, so no temp file is written per input, and each
run goes on past the parse into spec insertion and a few lookups.
`bin_v6` and `bin_v5` prepend the format's magic word unless the input
already starts with it, so every input reaches the reader under test.

## Running

Requires a nightly toolchain (libFuzzer needs the sanitizer runtime):

```bash
cargo install cargo-fuzz
cargo +nightly fuzz run bin_ra
cargo +nightly fuzz run text_fc

# Time-boxed (e.g. CI smoke):
cargo +nightly fuzz run bin_ra -- -max_total_time=60
```

The compiled fixtures in `tests/corpus/` are valid seeds as they are:

```bash
mkdir -p fuzz/corpus/bin_v6 fuzz/corpus/bin_v5 fuzz/corpus/text_fc
cp tests/corpus/typed_kinds.fc.bin    fuzz/corpus/bin_v6/
cp tests/corpus/typed_kinds.v5.fc.bin fuzz/corpus/bin_v5/
cp tests/corpus/*.fc                  fuzz/corpus/text_fc/
```

This crate is its own workspace, so the instrumented build never affects the
parent crate's `cargo build` / `cargo test`. Corpora and crash artifacts under
`fuzz/corpus/` and `fuzz/artifacts/` are git-ignored; commit a minimized
reproducer alongside a regression test when a target finds a crash.
