# thor_compat

Tools for running THOR's CKKS bootstrap with the open-source library on
ciphertexts and keys produced by commercial desilofhe 1.16
(`Engine(use_bootstrap_to_14_levels=True)`, preset
`SchemePreset::CKKS_40_54_60_BOOTSTRAP_TO_14_LEVELS`).

| File | What it is |
|---|---|
| `commercial_io.h` | Reads commercial `relinearization_key`, `conjugation_key`, `bootstrap_key` and serialized ciphertexts into open-source objects (no secret key), writes ciphertexts back. The header comment documents the file formats. |
| `thor_open_bs.cpp` | Drop-in replacement for THOR's `THOR_Local_BS.py`: same Unix-socket protocol (`THORLBS1`) and log lines, bootstrap done by this library. |
| `bs_profile.cpp` | Counts the kernels, key-switches and memory traffic of one bootstrap per phase (needs `-DDESILO_FHE_PROFILE=ON`). Results: [PROFILE.md](PROFILE.md). |

Only three key files are needed: `relinearization_key`, `conjugation_key`,
`bootstrap_key` (about 13.4 GB for THOR). The secret key is never read.

## Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j --target desilo_fhe
g++ -std=c++20 -O2 -Isrc tools/thor_compat/thor_open_bs.cpp build/libdesilo_fhe.a -lpthread -o build/thor_open_bs
```

Profiling build (separate build directory):

```bash
cmake -S . -B build-prof -DCMAKE_BUILD_TYPE=Release -DDESILO_FHE_PROFILE=ON
cmake --build build-prof -j --target desilo_fhe
g++ -std=c++20 -O2 -DDESILO_FHE_PROFILE -Isrc tools/thor_compat/bs_profile.cpp build-prof/libdesilo_fhe.a -lpthread -o build-prof/bs_profile
build-prof/bs_profile --keys-dir <dir> --input <ct blob> [--expect <reference output>] [--threads 1]
```

## Run

```bash
build/thor_open_bs --keys-dir <dir with the 3 key files> --sock /tmp/thor_local_bs.sock --threads 8
```

## Verified (2026-12)

- 294 real THOR bootstrap inputs (levels 0-8): all outputs at level 14, read
  back by commercial desilofhe; precision equal to or better than commercial
  (median 18.2 vs 15.0 bits).
- Full THOR inference (MRPC sample) with this service: same class; logit
  difference from commercial (0.024-0.053) smaller than commercial's own
  run-to-run difference (0.077).
- Secret-key-free loading gives byte-identical outputs to the earlier
  secret-key-based loader.
