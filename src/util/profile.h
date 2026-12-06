// Operation profiler for hardware sizing (build with -DDESILO_FHE_PROFILE=ON).
//
// Counts, per named phase, every polynomial kernel the CKKS core dispatches
// to a processor, in limbs (one limb = one N-coefficient residue vector),
// together with the limbs it reads and writes and its wall time. Higher-level
// events (key-switch inner products, mod up / mod down, key-switching-key and
// plaintext limbs streamed) are counted where they happen.
//
// Wall time is only meaningful with the single-threaded CPU processor: the
// parallel processor queues work and runs it later.
//
// With the option off every macro expands to nothing.
#pragma once

#ifdef DESILO_FHE_PROFILE

#include <chrono>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace desilo::fhe::profile {

struct OpStats {
  uint64_t calls = 0;
  uint64_t limbs = 0;        // output limbs processed (elements / N)
  uint64_t read_limbs = 0;   // operand limbs read, unfused
  uint64_t write_limbs = 0;  // limbs written, unfused
  double seconds = 0;
};

struct EventStats {
  uint64_t count = 0;
  uint64_t limbs = 0;
};

struct PhaseStats {
  std::map<std::string, OpStats> ops;
  std::map<std::string, EventStats> events;
  double seconds = 0;     // wall time spent with this phase active
  int64_t peak_live = 0;  // highest live polynomial bytes while active
};

// Live polynomial memory (every Polynomial / DoublePolynomial buffer).
struct MemoryStats {
  int64_t baseline = 0;  // live bytes at reset()
  int64_t live = 0;
  int64_t peak = 0;
  std::string peak_phase;
  // At the peak: live bytes by number of residues (chains) per polynomial.
  std::map<int, int64_t> peak_by_chains;
};

void reset();
void set_phase(const std::string &phase);
const std::string &get_phase();
void record_op(const char *name, uint64_t limbs, uint64_t read_limbs,
               uint64_t write_limbs, double seconds);
void record_event(const char *name, uint64_t limbs = 0);
// Called by polynomial constructors (+) and destructors (-).
void memory_add(int64_t bytes, int chains);
MemoryStats memory();
// Snapshot of everything recorded since reset(), keyed by phase, in the order
// phases were first entered.
std::map<std::string, PhaseStats> snapshot();
std::vector<std::string> phase_order();

class OpScope {
public:
  OpScope(const char *name, uint64_t limbs, uint64_t read_limbs,
          uint64_t write_limbs)
      : name_(name), limbs_(limbs), read_limbs_(read_limbs),
        write_limbs_(write_limbs), start_(std::chrono::steady_clock::now()) {}
  ~OpScope() {
    const double seconds = std::chrono::duration<double>(
                               std::chrono::steady_clock::now() - start_)
                               .count();
    record_op(name_, limbs_, read_limbs_, write_limbs_, seconds);
  }

private:
  const char *name_;
  uint64_t limbs_, read_limbs_, write_limbs_;
  std::chrono::steady_clock::time_point start_;
};

// Sets a phase for the lifetime of the scope and restores the previous one.
class PhaseScope {
public:
  explicit PhaseScope(const std::string &phase) : previous_(get_phase()) {
    set_phase(phase);
  }
  ~PhaseScope() { set_phase(previous_); }

private:
  std::string previous_;
};

}  // namespace desilo::fhe::profile

#define DFHE_PROFILE_CAT2(a, b) a##b
#define DFHE_PROFILE_CAT(a, b) DFHE_PROFILE_CAT2(a, b)
// limbs, reads, writes are in units of N coefficients (may be fractional
// counts expressed as elements: pass elements / coeff_count where needed).
#define DFHE_PROFILE_OP(name, limbs, reads, writes)                            \
  ::desilo::fhe::profile::OpScope DFHE_PROFILE_CAT(dfhe_profile_op_,           \
                                                   __LINE__)(                  \
      name, (limbs), (reads), (writes))
#define DFHE_PROFILE_EVENT(name, limbs)                                        \
  ::desilo::fhe::profile::record_event(name, (limbs))
#define DFHE_PROFILE_PHASE(phase)                                              \
  ::desilo::fhe::profile::PhaseScope DFHE_PROFILE_CAT(dfhe_profile_phase_,     \
                                                      __LINE__)(phase)
#define DFHE_PROFILE_SET_PHASE(phase) ::desilo::fhe::profile::set_phase(phase)

#else

#define DFHE_PROFILE_OP(name, limbs, reads, writes)                            \
  do {                                                                         \
  } while (0)
#define DFHE_PROFILE_EVENT(name, limbs)                                        \
  do {                                                                         \
  } while (0)
#define DFHE_PROFILE_PHASE(phase)                                              \
  do {                                                                         \
  } while (0)
#define DFHE_PROFILE_SET_PHASE(phase)                                          \
  do {                                                                         \
  } while (0)

#endif
