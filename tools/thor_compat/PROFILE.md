# Work in one THOR bootstrap (for DaisyPlus sizing)

Measured with `bs_profile` on a library built with `-DDESILO_FHE_PROFILE=ON`
(counters in every kernel dispatch of `src/ckks/core_calculate.cpp` /
`core_allocate.cpp`, key-switch events in `core_key_switch.cpp`, phases in
`CKKSEngine::bootstrap`). Input: real THOR bootstrap inputs (MRPC sample 0,
calls 1 and 23), THOR's commercial keys, 14-level preset, N = 2^16,
3-stage CtS/StC with "large" bootstrap key.

- The operation sequence is data-oblivious: input level 0 and level 8 give
  identical counts except the initial level-down (level 8: +132 limbs).
- Counts are the same with 1 and 32 threads; all profiled outputs are
  byte-identical to the unprofiled build.
- 1 limb = one N-coefficient residue polynomial = 64 Ki x 8 B = 512 KiB.

## Per phase

| Phase | CPU 1 thread | NTT/INTT limbs | mod-mult limbs | mod-add limbs | automorphism limbs | key read | plaintext read |
|---|---|---|---|---|---|---|---|
| mod raise (sparse/dense switch) | 0.75 s | 330 | 2,070 | 734 | 0 | 0.26 GB | - |
| CoeffToSlot | 14.5 s | 3,349 | 50,851 | 36,790 | 3,484 | 12.82 GB | 3.27 GB |
| EvalMod (real + imag) | 23.7 s | 10,432 | 56,116 | 57,020 | 0 | 4.42 GB | - |
| SlotToCoeff | 6.4 s | 1,344 | 22,366 | 16,439 | 2,188 | 4.59 GB | 2.08 GB |
| **Total** | **45.3 s** | **15,455** | **131,403** | **110,983** | **5,672** | **22.09 GB** | **5.35 GB** |

CPU (Xeon Gold 5218, 1 thread) time by kernel class: NTT/INTT 18.3 s (40 %),
element-wise mod-mult 16.9 s, mod-add 7.9 s, automorphism 1.5 s.
32 threads: 13.6 s (only 3.3x: the CPU path is memory/synchronisation bound).

## Structural counts

| Event | Count |
|---|---|
| key-switch inner products | 135 = 104 hoisted rotations (52 CtS + 52 StC) + 28 relinearizations + 1 conjugation + 2 sparse/dense switches |
| mod-up digits | 277 |
| mod-down polynomials | 88 |
| rescales | 55 |

## Totals

| Quantity | Value |
|---|---|
| NTT/INTT | 15,455 limbs = 8.1e9 butterflies |
| element-wise modular multiplications | 8.6e9 |
| all modular multiplications (butterflies + element-wise) | 1.67e10 |
| modular additions (element-wise) | 7.3e9 |
| key-switching key streamed | 22.1 GB (rotation + conjugation 17.4, relinearization 4.4, sparse/dense 0.26) |
| CtS/StC plaintext diagonals streamed | 5.35 GB (each diagonal used once) |
| compulsory off-chip reads | **27.4 GB per bootstrap** |
| kernel traffic if nothing were fused | 207 GB read, 140 GB write (upper bound only) |

The CtS/StC plaintext diagonals are not in THOR's key files; the open-source
library builds them when the bootstrap key is created (5.35 GB). On the board
they must either be stored next to the keys (13.4 GB + 5.35 GB = 18.8 GB) or
regenerated per bootstrap (about +10,200 NTT limbs, +66 % NTT work).

A ciphertext at the top level with special primes is 2 x 35 limbs = 35 MiB,
larger than the XCZU17EG on-chip RAM (BRAM 3.5 MB + URAM 3.6 MB), so
intermediate ciphertexts also live in DDR; a design that keeps one limb
slice (all digits of one residue) on chip can reuse the hoisted digits
across the rotations of a stage, leaving key + plaintext as the dominant
traffic.

## Memory footprint

Live polynomial memory, counted in the polynomial constructors/destructors
(same result with 1 and 32 threads):

| Item | Size |
|---|---|
| relinearization + conjugation keys | 0.51 GB |
| bootstrap key: key-switching keys | 12.84 GB |
| bootstrap key: CtS/StC plaintext diagonals | 5.35 GB |
| resident before a bootstrap | **18.71 GB** |
| peak working set of one bootstrap (peak - resident) | **0.88 GB** (in CoeffToSlot) |
| peak working set per phase | mod raise 0.14, CtS 0.88, EvalMod 0.64, StC 0.66 GB |

At the peak the extra memory is 47 polynomials of 33 residues (16.5 MiB
each, stage level with special primes: the 7 hoisted digits plus the
inner-loop rotated ciphertexts of a CtS baby-step/giant-step stage) and a
few smaller ones. This is the open-source implementation's schedule; a
hardware schedule that materializes fewer baby-step rotations at once needs
less.

Placement on DaisyPlus: the resident 18.7 GB needs the PL DDR4 DIMM. The
working set fits the free part of the PS LPDDR4 (the firmware maps only the
low 2 GB, up to 0x7FFFFFFF, of the 4 GB) for one or two bootstraps at a time
(0.9 / 1.8 GB); a batch of four (3.5 GB) must be split between LPDDR4 and
the DDR4 left after the keys (about 13 GB of a 32 GB DIMM).

## DaisyPlus estimate from these counts

Memory floor (27.4 GB per bootstrap, 75-85 % of peak bandwidth):

| PL DDR4 | Peak | Floor | With 10-30 % intermediate spill |
|---|---|---|---|
| 2 DIMM, DDR4-1600 (reference MIG) | 12.8 GB/s | 2.5-2.9 s | 2.8-3.7 s |
| 1 DIMM, DDR4-2400 (if MIG allows) | 19.2 GB/s | 1.7-1.9 s | 1.9-2.5 s |

Compute floor at 250 MHz, one modular multiplication per unit per cycle:
1.67e10 / (M x 250e6) = 2.1 s (M = 32), 1.4 s (M = 48), 1.04 s (M = 64).
A 60-bit Montgomery multiplier costs roughly 20-30 DSP48E2, so M is bounded
near 50-60 by the 1,590 DSPs.

Batching b bootstraps that run in lockstep shares every key and plaintext
read, so the memory floor becomes 27.4 GB / b; at b = 4 the design is
compute bound (about 1.0-2.1 s per bootstrap depending on M).
- raw `bs_profile` outputs: [profile/](profile/) (L0/L8 inputs, 1 and 32 threads).
