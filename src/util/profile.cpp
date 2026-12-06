#include "util/profile.h"

#ifdef DESILO_FHE_PROFILE

#include <mutex>
#include <vector>

namespace desilo::fhe::profile {

namespace {

std::mutex mutex_;
std::string phase_ = "other";
std::map<std::string, PhaseStats> stats_;
std::vector<std::string> order_;
std::chrono::steady_clock::time_point phase_start_ =
    std::chrono::steady_clock::now();
std::mutex memory_mutex_;
MemoryStats memory_;
std::map<int, int64_t> live_by_chains_;

PhaseStats &current_() {
  auto it = stats_.find(phase_);
  if (it == stats_.end()) {
    order_.push_back(phase_);
    it = stats_.emplace(phase_, PhaseStats{}).first;
  }
  return it->second;
}

void close_phase_() {
  const auto now = std::chrono::steady_clock::now();
  current_().seconds +=
      std::chrono::duration<double>(now - phase_start_).count();
  phase_start_ = now;
}

}  // namespace

void reset() {
  std::lock_guard<std::mutex> lock(mutex_);
  stats_.clear();
  order_.clear();
  phase_ = "other";
  phase_start_ = std::chrono::steady_clock::now();
  std::lock_guard<std::mutex> memory_lock(memory_mutex_);
  memory_.baseline = memory_.live;
  memory_.peak = memory_.live;
  memory_.peak_phase = phase_;
  memory_.peak_by_chains = live_by_chains_;
}

void memory_add(int64_t bytes, int chains) {
  int64_t live;
  {
    std::lock_guard<std::mutex> lock(memory_mutex_);
    memory_.live += bytes;
    live_by_chains_[chains] += bytes;
    live = memory_.live;
    if (bytes > 0 && live > memory_.peak) {
      memory_.peak = live;
      memory_.peak_phase = phase_;
      memory_.peak_by_chains = live_by_chains_;
    }
  }
  // Never hold memory_mutex_ while taking mutex_ (reset() takes them in the
  // other order).
  if (bytes > 0) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto &phase = current_();
    if (live > phase.peak_live) {
      phase.peak_live = live;
    }
  }
}

MemoryStats memory() {
  std::lock_guard<std::mutex> lock(memory_mutex_);
  return memory_;
}

void set_phase(const std::string &phase) {
  std::lock_guard<std::mutex> lock(mutex_);
  close_phase_();
  phase_ = phase;
  current_();
}

const std::string &get_phase() { return phase_; }

void record_op(const char *name, uint64_t limbs, uint64_t read_limbs,
               uint64_t write_limbs, double seconds) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto &op = current_().ops[name];
  op.calls++;
  op.limbs += limbs;
  op.read_limbs += read_limbs;
  op.write_limbs += write_limbs;
  op.seconds += seconds;
}

void record_event(const char *name, uint64_t limbs) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto &event = current_().events[name];
  event.count++;
  event.limbs += limbs;
}

std::map<std::string, PhaseStats> snapshot() {
  std::lock_guard<std::mutex> lock(mutex_);
  close_phase_();
  return stats_;
}

std::vector<std::string> phase_order() {
  std::lock_guard<std::mutex> lock(mutex_);
  return order_;
}

}  // namespace desilo::fhe::profile

#endif
