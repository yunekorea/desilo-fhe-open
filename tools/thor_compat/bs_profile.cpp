// bs_profile -- count the work in ONE THOR bootstrap, per phase, for hardware
// sizing. Needs the library built with -DDESILO_FHE_PROFILE=ON.
//
//   bs_profile --keys-dir <dir> --input <commercial ct blob> [--expect <blob>]
//              [--threads T] [--json out.json]
//
// --threads 1 (default) uses the single-threaded CPU processor so the per-op
// wall times are real; with more threads only the counts are meaningful.
// --expect compares the output bytes with a reference bootstrap output, to
// confirm the profiled build computes the same thing.
//
// Units: one limb = one length-N residue polynomial (N = 65536 coefficients,
// 8 bytes each = 512 KiB).
#include <chrono>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "commercial_io.h"
#include "engine/engine.h"
#include "util/profile.h"

#ifndef DESILO_FHE_PROFILE
#error "build the library and this tool with DESILO_FHE_PROFILE"
#endif

using namespace desilo::fhe;
namespace pf = desilo::fhe::profile;

// Kernel -> hardware unit class.
static std::string category(const std::string &op) {
  static const std::set<std::string> ntt = {"ntt", "intt"};
  static const std::set<std::string> mul = {
      "mont_mult",       "mont_mult_add",        "mont_enter",
      "mont_enter_exit", "mont_enter_tiled",     "mont_enter_tiled_add",
      "mont_sub_enter",  "mont_sub_tiled_enter"};
  static const std::set<std::string> add = {
      "mont_add",      "mont_sub",      "reduce_2q_to_q", "add_tiled",
      "sub_tiled",     "tile_unsigned", "make_unsigned",  "make_signed",
      "negate",        "add_scalar",    "concatenate_tile", "get_rounder"};
  if (ntt.count(op)) return "NTT/INTT";
  if (mul.count(op)) return "mod-mult";
  if (add.count(op)) return "mod-add";
  if (op == "automorphism") return "automorphism";
  if (op == "copy" || op == "zero_fill" || op == "compress") return "copy";
  return "other";
}

int main(int argc, char **argv) {
  std::string keys_dir, input, expect, json_path;
  int threads = 1;
  for (int i = 1; i < argc; i++) {
    std::string a = argv[i];
    auto next = [&]() -> std::string {
      if (i + 1 >= argc) throw std::runtime_error(a + " needs a value");
      return argv[++i];
    };
    if (a == "--keys-dir") keys_dir = next();
    else if (a == "--input") input = next();
    else if (a == "--expect") expect = next();
    else if (a == "--threads") threads = std::stoi(next());
    else if (a == "--json") json_path = next();
    else throw std::runtime_error("unknown argument " + a);
  }
  if (keys_dir.empty() || input.empty()) throw std::runtime_error("--keys-dir and --input are required");

  auto cfg = CKKSConfig::for_bootstrap_to_14_levels();
  cfg.processor_ = threads > 1 ? EngineProcessor::CPU_PARALLEL : EngineProcessor::CPU;
  cfg.thread_count_ = threads;
  auto *e = dynamic_cast<CKKSEngine *>(create_ckks_engine(cfg));
  const double N = e->get_coeff_count();
  const double logN = std::log2(N);

  auto live = [] { return (double)pf::memory().live; };
  const double m0 = live();
  auto *rlk = thor_compat::read_relinearization_key(e, keys_dir + "/relinearization_key");
  auto *conj = thor_compat::read_conjugation_key(e, keys_dir + "/conjugation_key");
  const double m1 = live();
  auto *bk = thor_compat::read_bootstrap_key(e, keys_dir + "/bootstrap_key");
  const double m2 = live();
  auto blob = thor_compat::read_file(input);
  auto *ct = thor_compat::read_ciphertext(e, blob.data(), blob.size());
  const double m3 = live();
  // Split the bootstrap key object into key-switching keys and the CtS/StC
  // plaintext diagonals the library builds for it.
  auto key_bytes = [&](Data *d) { return (double)d->polynomial_count() * d->chain_count_ * d->coeff_count_ * 8; };
  double bk_keys = key_bytes(bk->small_bootstrap_key_->to_sparse_) + key_bytes(bk->small_bootstrap_key_->to_dense_);
  for (auto &[d, ctx] : bk->rotation_contexts_) bk_keys += key_bytes(ctx.first->key_switching_key_);
  const int level_in = ct->level();

  pf::reset();
  auto t0 = std::chrono::steady_clock::now();
  auto *out = e->bootstrap(ct, rlk, conj, bk);
  const double total = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
  auto stats = pf::snapshot();
  auto order = pf::phase_order();
  const auto mem = pf::memory();

  bool identical = false;
  if (!expect.empty())
    identical = thor_compat::write_ciphertext(e, out) == thor_compat::read_file(expect);

  std::printf("THOR bootstrap profile: input level %d -> %d, N=%.0f, %s, %.2f s total\n", level_in,
              (int)out->level(), N, threads > 1 ? "parallel (times not per-op accurate)" : "1 thread",
              total);
  if (!expect.empty()) std::printf("output byte-identical to %s: %s\n", expect.c_str(), identical ? "yes" : "NO");

  // ---- per phase, per hardware class
  const std::vector<std::string> cats = {"NTT/INTT", "mod-mult", "mod-add", "automorphism", "copy", "other"};
  std::map<std::string, std::map<std::string, pf::OpStats>> by_phase_cat;
  std::map<std::string, pf::OpStats> by_op;
  std::map<std::string, pf::EventStats> events_total;
  for (auto &ph : order) {
    for (auto &[op, s] : stats[ph].ops) {
      auto &c = by_phase_cat[ph][category(op)];
      c.calls += s.calls, c.limbs += s.limbs, c.read_limbs += s.read_limbs;
      c.write_limbs += s.write_limbs, c.seconds += s.seconds;
      auto &o = by_op[op];
      o.calls += s.calls, o.limbs += s.limbs, o.read_limbs += s.read_limbs;
      o.write_limbs += s.write_limbs, o.seconds += s.seconds;
    }
    for (auto &[ev, s] : stats[ph].events) {
      events_total[ev].count += s.count;
      events_total[ev].limbs += s.limbs;
    }
  }

  std::printf("\n%-14s %8s |", "phase", "time s");
  for (auto &c : cats) std::printf(" %12s", (c + " limbs").c_str());
  std::printf(" | %9s %9s\n", "rd GiB", "wr GiB");
  const double limb_gib = N * 8 / double(1 << 30);
  pf::OpStats grand;
  for (auto &ph : order) {
    if (ph == "other" || ph == "bootstrap") continue;
    double rd = 0, wr = 0;
    std::printf("%-14s %8.2f |", ph.c_str(), stats[ph].seconds);
    for (auto &c : cats) {
      auto &s = by_phase_cat[ph][c];
      std::printf(" %12llu", (unsigned long long)s.limbs);
      rd += s.read_limbs, wr += s.write_limbs;
      grand.limbs += s.limbs;
    }
    std::printf(" | %9.2f %9.2f\n", rd * limb_gib, wr * limb_gib);
  }

  std::printf("\nper kernel (whole bootstrap)\n%-22s %-13s %8s %10s %10s %10s %9s\n", "kernel", "class", "calls",
              "limbs", "rd limbs", "wr limbs", "time s");
  for (auto &[op, s] : by_op)
    std::printf("%-22s %-13s %8llu %10llu %10llu %10llu %9.2f\n", op.c_str(), category(op).c_str(),
                (unsigned long long)s.calls, (unsigned long long)s.limbs, (unsigned long long)s.read_limbs,
                (unsigned long long)s.write_limbs, s.seconds);

  std::printf("\nevents per phase (count / limbs)\n");
  std::set<std::string> ev_names;
  for (auto &[ev, s] : events_total) ev_names.insert(ev);
  std::printf("%-28s", "event");
  for (auto &ph : order)
    if (ph != "other" && ph != "bootstrap") std::printf(" %14s", ph.c_str());
  std::printf(" %14s\n", "total");
  for (auto &ev : ev_names) {
    std::printf("%-28s", ev.c_str());
    for (auto &ph : order) {
      if (ph == "other" || ph == "bootstrap") continue;
      auto it = stats[ph].events.find(ev);
      if (it == stats[ph].events.end()) std::printf(" %14s", "-");
      else if (it->second.limbs) std::printf(" %14llu", (unsigned long long)it->second.limbs);
      else std::printf(" %14llu", (unsigned long long)it->second.count);
    }
    auto &t = events_total[ev];
    std::printf(" %14llu\n", (unsigned long long)(t.limbs ? t.limbs : t.count));
  }

  // ---- derived totals
  double ntt_limbs = 0, mul_limbs = 0, add_limbs = 0, aut_limbs = 0, rd = 0, wr = 0;
  for (auto &[op, s] : by_op) {
    auto c = category(op);
    if (c == "NTT/INTT") ntt_limbs += s.limbs;
    if (c == "mod-mult") mul_limbs += s.limbs;
    if (c == "mod-add") add_limbs += s.limbs;
    if (c == "automorphism") aut_limbs += s.limbs;
    rd += s.read_limbs, wr += s.write_limbs;
  }
  const double butterflies = ntt_limbs * N / 2 * logN;
  const double modmults = butterflies + mul_limbs * N;
  const double key_limbs = events_total["key limbs read"].limbs;
  const double pt_limbs = events_total["plaintext limbs read"].limbs;
  std::printf("\nderived totals\n");
  std::printf("  NTT/INTT limbs            %12.0f  (%.3g butterflies)\n", ntt_limbs, butterflies);
  std::printf("  element-wise mod-mult     %12.0f limbs (%.3g mults)\n", mul_limbs, mul_limbs * N);
  std::printf("  all modular mults         %12.3g  (butterflies + element-wise)\n", modmults);
  std::printf("  mod-add limbs             %12.0f\n", add_limbs);
  std::printf("  automorphism limbs        %12.0f\n", aut_limbs);
  std::printf("  key-switch key read       %12.2f GiB (%.0f limbs)\n", key_limbs * limb_gib, key_limbs);
  std::printf("  CtS/StC plaintext read    %12.2f GiB (%.0f limbs)\n", pt_limbs * limb_gib, pt_limbs);
  std::printf("  kernel traffic, unfused   %12.2f GiB read, %.2f GiB write\n", rd * limb_gib, wr * limb_gib);

  // ---- memory
  const double GB = 1e9;
  std::printf("\nmemory (live polynomial buffers)\n");
  std::printf("  relinearization + conjugation keys %8.2f GB\n", (m1 - m0) / GB);
  std::printf("  bootstrap key: key-switching keys  %8.2f GB\n", bk_keys / GB);
  std::printf("  bootstrap key: CtS/StC plaintexts  %8.2f GB\n", (m2 - m1 - bk_keys) / GB);
  std::printf("  input ciphertext                   %8.3f GB\n", (m3 - m2) / GB);
  std::printf("  live before bootstrap (baseline)   %8.2f GB\n", mem.baseline / GB);
  std::printf("  peak during bootstrap              %8.2f GB (in %s)\n", mem.peak / GB, mem.peak_phase.c_str());
  std::printf("  working set = peak - baseline      %8.3f GB\n", (mem.peak - mem.baseline) / GB);
  std::printf("  per phase peak working set:");
  for (auto &ph : order)
    if (ph != "other" && ph != "bootstrap")
      std::printf("  %s %.3f", ph.c_str(), (stats[ph].peak_live - mem.baseline) / GB);
  std::printf(" GB\n  working set at the peak by polynomial size (beyond baseline):\n");
  // Subtract the baseline distribution: recompute it from the objects we hold.
  std::map<int, double> base_by_chains;
  auto add_data = [&](Data *d) {
    base_by_chains[d->chain_count_] += (double)d->polynomial_count() * d->chain_count_ * d->coeff_count_ * 8;
  };
  add_data(rlk->key_switching_key_);
  add_data(conj->key_switching_key_);
  add_data(bk->small_bootstrap_key_->to_sparse_);
  add_data(bk->small_bootstrap_key_->to_dense_);
  for (auto &[d, ctx] : bk->rotation_contexts_) add_data(ctx.first->key_switching_key_);
  for (auto *stages : {&bk->coeff_to_slot_stages_, &bk->slot_to_coeff_stages_})
    for (auto *stage : *stages)
      for (auto &[o, inner] : stage->encoded_diagonals_)
        for (auto &[i, pt] : inner) add_data(pt);
  add_data(ct->get(0));
  for (auto &[chains, bytes] : mem.peak_by_chains) {
    const double extra = bytes - base_by_chains[chains];
    if (extra > 1e6)
      std::printf("    %3d residues/poly: %8.3f GB (%.0f polys of %.2f MiB)\n", chains, extra / GB,
                  extra / (chains * N * 8.0), chains * N * 8.0 / (1 << 20));
  }

  if (!json_path.empty()) {
    std::ofstream j(json_path);
    j << "{\"level_in\":" << level_in << ",\"N\":" << N << ",\"threads\":" << threads
      << ",\"seconds\":" << total << ",\"identical\":" << (identical ? "true" : "false") << ",\"phases\":{";
    bool first_ph = true;
    for (auto &ph : order) {
      if (!first_ph) j << ",";
      first_ph = false;
      j << "\"" << ph << "\":{\"seconds\":" << stats[ph].seconds << ",\"ops\":{";
      bool f = true;
      for (auto &[op, s] : stats[ph].ops) {
        if (!f) j << ",";
        f = false;
        j << "\"" << op << "\":{\"calls\":" << s.calls << ",\"limbs\":" << s.limbs << ",\"read\":" << s.read_limbs
          << ",\"write\":" << s.write_limbs << ",\"seconds\":" << s.seconds << "}";
      }
      j << "},\"events\":{";
      f = true;
      for (auto &[ev, s] : stats[ph].events) {
        if (!f) j << ",";
        f = false;
        j << "\"" << ev << "\":{\"count\":" << s.count << ",\"limbs\":" << s.limbs << "}";
      }
      j << "}}";
    }
    j << "}}\n";
  }
  delete out;
  delete ct;
  return 0;
}
