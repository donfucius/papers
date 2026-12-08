# Behavior-Grounded Multi-Feature SimHashing for Windows PE Malware Variant Detection

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24770607.svg)](https://doi.org/10.5281/zenodo.24770607)

Preprint by Rostislav Donskoy (rsdonskoy@proton.me) — deposited on Zenodo, [DOI 10.5281/zenodo.24770607](https://doi.org/10.5281/zenodo.24770607) (always resolves to the latest version).

## Contents

| file | description |
|---|---|
| `main.tex` | LaTeX source of the paper |
| `main.pdf` | Compiled paper (9 pages) |
| `LICENSE` | Apache License 2.0 |
| `extract.cpp` | Reference feature extractor (linear-time, x86/x64, all three features) |

The preprint is also deposited on Zenodo (the deposit carries the same PDF under its full title); the badge above tracks the latest version. The similarity-hashing library used by the production scanner lives separately: [donfucius/libsimhash](https://github.com/donfucius/libsimhash).

## Building the paper

Requires any TeX distribution with `booktabs`, `multirow`, `geometry`, `hyperref` (MiKTeX/TeX Live defaults).

```sh
pdflatex main.tex
pdflatex main.tex   # run twice for cross references
```

## Abstract

Similarity hashing ("fuzzy hashing") is the standard tool for detecting new variants of known malware, but mainstream byte- and section-oriented schemes degrade on recompiled variants, because compilers reorder code, change instruction encodings and re-layout sections. We present a multi-feature similarity scheme for unpacked Windows PE samples that grounds all features in observed behavior: an opcode token stream restricted to functions that resolve at least one API call, a string feature restricted to strings that are actually referenced by code or data, plus structurally decoded text resources, and an API call feature built from intra-function 2-grams of resolved import calls. Each feature folds into an independent 64-bit SimHash; matching uses per-feature distance thresholds under an AND rule. On a corpus of 201,549 labeled Windows PE files, per-feature false-match rates at the high threshold stay between 0.07% and 2.07% over millions of sampled pairs, and the AND rule reduces the joint benign-benign false-match rate to 0.004-0.009%. Using import-hash groups as pseudo-families, within-group distance has a median of 0 bits for all four hashes while across-group distance has a median of 30-32 bits.

## Reference extractor

The evaluation is backed by a linear-time feature extractor (x86/x64) implementing the three features. See [`extract.cpp`](extract.cpp) in this repository:

```sh
g++ -std=c++20 -O2 -mpopcnt -DXXH_INLINE_ALL \
    -I <libsimhash>/include -I <libsimhash>/deps/pefile/include \
    -I <libsimhash>/deps/string_searcher/include \
    -I <lendiza>/include -I <gsl>/include -I <xxhash>/include \
    -include cstring extract.cpp -o extract.exe
extract.exe list.txt   # one Windows path per line; one result line per file
```

Dependencies: xxHash, Microsoft GSL, pefile/string_searcher headers (vendored in the libsimhash repository), and a length disassembler (lendiza).

## License

Apache License 2.0 — see [LICENSE](LICENSE).
