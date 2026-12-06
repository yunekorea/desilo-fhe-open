#include <cstdint>

#pragma once

namespace desilo::fhe {

enum class SchemePreset : uint8_t {
  NONE = 0,
  CKKS_40_60_DEFAULT = 1,
  CKKS_54_60_BOOTSTRAP = 2,
  CKKS_40_60_DEFAULT_ENGINE_TEST = 3,
  CKKS_54_60_BOOTSTRAP_ENGINE_TEST = 4,
  // Commercial desilofhe `Engine(use_bootstrap_to_14_levels=True)` (wire id
  // 0x15). User levels 0..14 run on 40-bit primes (scale 2^40); bootstrap
  // levels 15..29 run on 15 extra 54-bit bootstrap primes (scale 2^54).
  CKKS_40_54_60_BOOTSTRAP_TO_14_LEVELS = 21,
};

namespace scheme_preset {

int get_scale_bit_length(const SchemePreset scheme_preset);
int get_small_prime_bit_length(const SchemePreset scheme_preset);
int get_large_prime_bit_length(const SchemePreset scheme_preset);
bool get_use_bootstrap(const SchemePreset scheme_preset);
bool get_use_one_more_level(const SchemePreset scheme_preset);
bool get_use_engine_test(const SchemePreset scheme_preset);
// Number of 54-bit bootstrap primes placed in front of the user chain
// (0 for presets with a single uniform scale).
int get_bootstrap_prime_count(const SchemePreset scheme_preset);
int get_bootstrap_prime_bit_length(const SchemePreset scheme_preset);

}

}
