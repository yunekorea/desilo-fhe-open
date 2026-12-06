// commercial_io.h -- read keys and ciphertexts serialized by commercial
// desilofhe (1.16, use_bootstrap_to_14_levels) into open-source objects, and
// write bootstrap outputs back in the commercial format. No secret key is
// read or needed: the open-source containers come from CKKSEngine::allocate_*
// and every polynomial is filled from the files.
//
// Formats (little endian, all limbs Montgomery form, poly-major then chain):
//
//   unit blob (relinearization_key, conjugation_key, ciphertext units)
//     [0..2]  06 00 01          format version
//     [3]     object type       06 rlk, 07 conj, 10 ciphertext
//     [4]     scheme preset     0x15 = 14-level THOR preset
//     [5..7]  log slots, log N, special prime count   (0f 10 04)
//     [8..11] u32 unit count    1
//     [14]    unit type         06 rlk, 07 conj, 0d ciphertext unit
//     [15]    flag              22 keys, 01 ciphertexts
//     [17..18] u16 moduli id    (29 - level for ciphertexts, 0 for keys)
//     [19] level  [20] chains  [21] polys
//     [22..25] u32              0 keys, 1 ciphertexts
//     [26..33] u64 checksum = sum(u64 payload) + bytes 12..25 except 14
//                             (+ u32 trailer for ciphertexts)
//     [34..]  payload, polys * chains * N u64
//     ciphertexts only: u32 trailer (0)
//
//   bootstrap_key
//     [0..7]  06 00 01 0b 15 0f 10 04, [8] sub-key count (54), header to 76
//     sub-key: <BBHBBBI> type 0x22, 0, index, level, chains, polys, has_delta
//              u64 checksum = sum(u64 payload) + sum(11 header bytes) + delta
//              payload, then i32 rotation delta when has_delta == 1.
//              no delta: level 0 -> to_sparse, max level -> to_dense.
#pragma once

#include <cstdint>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "ckks/engine.h"

namespace thor_compat {

using namespace desilo::fhe;

constexpr int kBlobHeader = 34;
constexpr int kCiphertextTrailer = 4;
constexpr uint8_t kPreset14 = 0x15;
constexpr uint8_t kTypeRelinearizationKey = 0x06;
constexpr uint8_t kTypeConjugationKey = 0x07;
constexpr uint8_t kTypeCiphertext = 0x10;
constexpr uint8_t kUnitCiphertext = 0x0d;
constexpr uint8_t kTypeBootstrapKey = 0x0b;
constexpr int kBootstrapKeyHeader = 76;
constexpr uint8_t kBootstrapSubKey = 0x22;

inline std::runtime_error format_error(const std::string &what, const std::string &msg) {
  return std::runtime_error(what + ": " + msg);
}

inline uint64_t sum_words(const uint8_t *p, size_t words) {
  uint64_t sum = 0;
  for (size_t i = 0; i < words; i++) {
    uint64_t w;
    std::memcpy(&w, p + i * 8, 8);
    sum += w;
  }
  return sum;
}

inline uint64_t header_sum(const uint8_t *b) {
  uint64_t sum = 0;
  for (int i = 12; i < 26; i++)
    if (i != 14) sum += b[i];
  return sum;
}

// Bytes 0..11 shared by every blob of this engine's preset.
inline void check_common_header(CKKSEngine *e, const uint8_t *b, uint8_t object_type,
                                const std::string &what) {
  const int log_slots = __builtin_ctz(e->get_slot_count());
  const int log_n = __builtin_ctz(e->get_coeff_count());
  const int specials = e->parameters_.get_special_prime_count();
  uint32_t units;
  std::memcpy(&units, b + 8, 4);
  if (b[0] != 0x06 || b[1] != 0x00 || b[2] != 0x01)
    throw format_error(what, "unknown format version");
  if (b[3] != object_type) throw format_error(what, "wrong object type " + std::to_string(b[3]));
  if (b[4] != kPreset14) throw format_error(what, "not the 14-level bootstrap preset");
  if (b[5] != log_slots || b[6] != log_n || b[7] != specials)
    throw format_error(what, "ring parameters differ from the engine");
  if (object_type != kTypeBootstrapKey && units != 1)
    throw format_error(what, "expected a single unit, found " + std::to_string(units));
}

// Copy polys x chains x N limbs into an open-source Data of the same shape.
inline void copy_payload(Data *dst, const uint8_t *payload) {
  const size_t n = dst->coeff_count_;
  const int chains = dst->chain_count_, polys = dst->polynomial_count();
  for (int p = 0; p < polys; p++)
    for (int c = 0; c < chains; c++)
      std::memcpy(dst->get(p, c), payload + ((size_t)p * chains + c) * n * 8, n * 8);
}

inline void copy_payload_out(Data *src, uint8_t *payload) {
  const size_t n = src->coeff_count_;
  const int chains = src->chain_count_, polys = src->polynomial_count();
  for (int p = 0; p < polys; p++)
    for (int c = 0; c < chains; c++)
      std::memcpy(payload + ((size_t)p * chains + c) * n * 8, src->get(p, c), n * 8);
}

inline std::vector<uint8_t> read_file(const std::string &path) {
  std::ifstream f(path, std::ios::binary | std::ios::ate);
  if (!f) throw std::runtime_error("cannot read " + path);
  std::vector<uint8_t> b(f.tellg());
  f.seekg(0);
  f.read((char *)b.data(), b.size());
  if (!f) throw std::runtime_error("short read on " + path);
  return b;
}

// relinearization_key / conjugation_key file -> the key-switching key inside.
inline void fill_key_blob(CKKSEngine *e, KeySwitchingKey *dst, const std::vector<uint8_t> &b,
                          uint8_t type, const std::string &what) {
  if (b.size() < kBlobHeader) throw format_error(what, "file too short");
  check_common_header(e, b.data(), type, what);
  const int level = b[19], chains = b[20], polys = b[21];
  if (b[14] != type || level != dst->level_ || chains != dst->chain_count_ ||
      polys != (int)dst->polynomial_count())
    throw format_error(what, "key shape (level " + std::to_string(level) + ", chains " +
                                 std::to_string(chains) + ", polys " + std::to_string(polys) +
                                 ") differs from the open-source key");
  const size_t words = (size_t)polys * chains * dst->coeff_count_;
  if (b.size() != kBlobHeader + words * 8) throw format_error(what, "unexpected file size");
  uint64_t stored;
  std::memcpy(&stored, b.data() + 26, 8);
  if (sum_words(b.data() + kBlobHeader, words) + header_sum(b.data()) != stored)
    throw format_error(what, "checksum mismatch");
  copy_payload(dst, b.data() + kBlobHeader);
}

inline RelinearizationKey *read_relinearization_key(CKKSEngine *e, const std::string &path) {
  auto *key = e->allocate_relinearization_key();
  fill_key_blob(e, key->key_switching_key_, read_file(path), kTypeRelinearizationKey,
                "relinearization_key");
  return key;
}

inline ConjugationKey *read_conjugation_key(CKKSEngine *e, const std::string &path) {
  auto *key = e->allocate_conjugation_key();
  fill_key_blob(e, key->key_switching_key_, read_file(path), kTypeConjugationKey,
                "conjugation_key");
  return key;
}

// bootstrap_key file (stage count 3, "large": the layout THOR's keys use).
// Every sub-key must land on exactly one open-source key and every open-source
// key must be filled once.
inline BootstrapKey *read_bootstrap_key(CKKSEngine *e, const std::string &path,
                                        int stage_count = 3, const std::string &size = "large") {
  const std::string what = "bootstrap_key";
  auto *bk = e->allocate_bootstrap_key(stage_count, size);
  std::map<int, KeySwitchingKey *> by_delta;
  for (auto &[d, ctx] : bk->rotation_contexts_)
    by_delta[ctx.first->delta_] = ctx.first->key_switching_key_;
  const int expected = (int)by_delta.size() + 2;

  std::ifstream f(path, std::ios::binary | std::ios::ate);
  if (!f) throw std::runtime_error("cannot read " + path);
  const long long file_size = f.tellg();
  uint8_t top[kBootstrapKeyHeader];
  f.seekg(0);
  f.read((char *)top, sizeof top);
  if (!f) throw format_error(what, "file too short");
  check_common_header(e, top, kTypeBootstrapKey, what);
  if (top[8] != expected)
    throw format_error(what, std::to_string(top[8]) + " sub-keys in file, open-source layout has " +
                                 std::to_string(expected));

  std::set<KeySwitchingKey *> filled;
  std::vector<uint8_t> chain;
  long long pos = kBootstrapKeyHeader;
  int count = 0;
  while (pos < file_size) {
    uint8_t h[19];
    f.seekg(pos);
    f.read((char *)h, sizeof h);
    if (!f) throw format_error(what, "truncated sub-key header");
    const int level = h[4], chains = h[5], polys = h[6];
    uint32_t has_delta;
    uint64_t stored;
    std::memcpy(&has_delta, h + 7, 4);
    std::memcpy(&stored, h + 11, 8);
    if (h[0] != kBootstrapSubKey || h[1] != 0 || has_delta > 1)
      throw format_error(what, "unknown sub-key header at offset " + std::to_string(pos));
    const size_t n = e->get_coeff_count();
    const long long data = pos + 19, end = data + (long long)polys * chains * n * 8;

    KeySwitchingKey *dst;
    int32_t delta = 0;
    if (has_delta) {
      f.seekg(end);
      f.read((char *)&delta, 4);
      if (!by_delta.count(delta))
        throw format_error(what, "rotation delta " + std::to_string(delta) +
                                     " is not used by the open-source bootstrap");
      dst = by_delta[delta];
    } else {
      dst = level == 0 ? bk->small_bootstrap_key_->to_sparse_ : bk->small_bootstrap_key_->to_dense_;
    }
    if (filled.count(dst)) throw format_error(what, "sub-key appears twice (delta " + std::to_string(delta) + ")");
    if (dst->level_ != level || dst->chain_count_ != chains || (int)dst->polynomial_count() != polys)
      throw format_error(what, "sub-key shape differs at offset " + std::to_string(pos) +
                                   " (delta " + std::to_string(delta) + ")");

    uint64_t sum = 0;
    for (int i = 0; i < 11; i++) sum += h[i];
    sum += (uint64_t)(int64_t)delta;
    f.seekg(data);
    for (int p = 0; p < polys; p++)
      for (int c = 0; c < chains; c++) {
        f.read((char *)dst->get(p, c), n * 8);
        sum += sum_words((const uint8_t *)dst->get(p, c), n);
      }
    if (!f) throw format_error(what, "short read");
    if (sum != stored)
      throw format_error(what, "checksum mismatch in sub-key at offset " + std::to_string(pos));
    filled.insert(dst);
    count++;
    pos = end + (has_delta ? 4 : 0);
  }
  if (pos != file_size || count != expected || (int)filled.size() != expected)
    throw format_error(what, "layout mismatch (" + std::to_string(count) + " of " +
                                 std::to_string(expected) + " sub-keys)");
  return bk;
}

// Commercial serialize_ciphertext() bytes -> open-source Ciphertext.
inline Ciphertext *read_ciphertext(CKKSEngine *e, const uint8_t *b, size_t len) {
  const std::string what = "ciphertext";
  if (len < kBlobHeader + kCiphertextTrailer) throw format_error(what, "too short");
  check_common_header(e, b, kTypeCiphertext, what);
  const int level = b[19], chains = b[20], polys = b[21];
  uint32_t tail_field;
  std::memcpy(&tail_field, b + 22, 4);
  if (b[14] != kUnitCiphertext || b[15] != 0x01 || tail_field != 1 || polys != 2)
    throw format_error(what, "not a plain 2-polynomial ciphertext unit");
  if (level > e->get_max_level()) throw format_error(what, "level " + std::to_string(level) + " too high");
  auto *ct = e->allocate_ciphertext(level);
  Data *unit = ct->get(0);
  const int moduli_id = b[17] | (b[18] << 8);
  const size_t words = (size_t)polys * chains * unit->coeff_count_;
  try {
    if (chains != unit->chain_count_ || moduli_id != unit->moduli_id_)
      throw format_error(what, "level " + std::to_string(level) + " with chains " +
                                   std::to_string(chains) + ", moduli id " +
                                   std::to_string(moduli_id) + " differs from the open-source layout");
    if (len != kBlobHeader + words * 8 + kCiphertextTrailer)
      throw format_error(what, "length does not match the header");
    uint32_t trailer;
    std::memcpy(&trailer, b + kBlobHeader + words * 8, 4);
    uint64_t stored;
    std::memcpy(&stored, b + 26, 8);
    if (sum_words(b + kBlobHeader, words) + header_sum(b) + trailer != stored)
      throw format_error(what, "checksum mismatch");
  } catch (...) {
    delete ct;
    throw;
  }
  copy_payload(unit, b + kBlobHeader);
  return ct;
}

// Open-source Ciphertext -> commercial serialize_ciphertext() bytes, with the
// header commercial writes for the same level.
inline std::vector<uint8_t> write_ciphertext(CKKSEngine *e, Ciphertext *ct) {
  if (ct->size() != 1) throw std::runtime_error("write_ciphertext: multi-unit ciphertext");
  Data *unit = ct->get(0);
  const int chains = unit->chain_count_, polys = unit->polynomial_count();
  const size_t words = (size_t)polys * chains * unit->coeff_count_;
  std::vector<uint8_t> out(kBlobHeader + words * 8 + kCiphertextTrailer, 0);
  uint8_t *b = out.data();
  b[0] = 0x06, b[1] = 0x00, b[2] = 0x01, b[3] = kTypeCiphertext, b[4] = kPreset14;
  b[5] = __builtin_ctz(e->get_slot_count());
  b[6] = __builtin_ctz(e->get_coeff_count());
  b[7] = e->parameters_.get_special_prime_count();
  b[8] = 1;
  b[14] = kUnitCiphertext;
  b[15] = 0x01;
  b[17] = unit->moduli_id_ & 0xff, b[18] = unit->moduli_id_ >> 8;
  b[19] = unit->level_, b[20] = chains, b[21] = polys;
  b[22] = 1;
  copy_payload_out(unit, b + kBlobHeader);
  const uint64_t sum = sum_words(b + kBlobHeader, words) + header_sum(b);
  std::memcpy(b + 26, &sum, 8);
  return out;
}

}  // namespace thor_compat
