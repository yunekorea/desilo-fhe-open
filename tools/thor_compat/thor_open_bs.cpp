// thor_open_bs -- drop-in replacement for THOR's THOR_Local_BS.py that runs the
// bootstrap with the OPEN-SOURCE library instead of commercial desilofhe.
//
// Speaks the same Unix-socket protocol as THOR_Local_BS.py / THOR_Local_Main.py:
//   header "<8sQQIIddd" = magic "THORLBS1", req_id, payload length, status
//   (0 ok / 1 error -> payload is the message), pad, queue_s, compute_s,
//   bootstrap_s; payload = commercial serialize_ciphertext() bytes.
// Prints the same "Bootstrap service ready on <sock>" and "Received ..." lines
// that run_local.sh greps for.
//
// Keys: THOR's relinearization_key, conjugation_key and bootstrap_key files
// (written by commercial desilofhe), read with commercial_io.h into
// secret-key-free open-source containers. secret_key is never opened, so the
// keys directory may hold only those three files.
//
// One worker, requests served in arrival order.
//
//   thor_open_bs --keys-dir <dir> [--sock /tmp/thor_local_bs.sock]
//                [--threads 8] [--exit-on-disconnect] [--bootstrap-log CSV]
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <chrono>
#include <cmath>
#include <complex>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <queue>
#include <random>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <vector>
#include "commercial_io.h"
#include "engine/engine.h"

using namespace desilo::fhe;
using Clock = std::chrono::steady_clock;

static double secs(Clock::time_point a, Clock::time_point b) {
  return std::chrono::duration<double>(b - a).count();
}

static bool recv_exact(int fd, void *buf, size_t n, bool *clean_eof) {
  size_t got = 0;
  *clean_eof = false;
  while (got < n) {
    ssize_t k = recv(fd, (char *)buf + got, n - got, 0);
    if (k <= 0) {
      *clean_eof = (k == 0 && got == 0);
      return false;
    }
    got += k;
  }
  return true;
}

static bool send_all(int fd, const void *buf, size_t n) {
  size_t sent = 0;
  while (sent < n) {
    ssize_t k = send(fd, (const char *)buf + sent, n - sent, MSG_NOSIGNAL);
    if (k <= 0) return false;
    sent += k;
  }
  return true;
}

#pragma pack(push, 1)
struct Hdr {  // struct.Struct("<8sQQIIddd")
  char magic[8];
  uint64_t req_id, length;
  uint32_t status, pad;
  double queue_s, compute_s, bootstrap_s;
};
#pragma pack(pop)
static_assert(sizeof(Hdr) == 56, "header must match Python struct");

int main(int argc, char **argv) {
  std::string keys_dir, sock_path = "/tmp/thor_local_bs.sock", log_path;
  int threads = 8;
  bool exit_on_disconnect = false;
  for (int i = 1; i < argc; i++) {
    std::string a = argv[i];
    auto next = [&]() -> std::string {
      if (i + 1 >= argc) throw std::runtime_error(a + " needs a value");
      return argv[++i];
    };
    if (a == "--keys-dir") keys_dir = next();
    else if (a == "--sock") sock_path = next();
    else if (a == "--threads") threads = std::stoi(next());
    else if (a == "--bootstrap-log") log_path = next();
    else if (a == "--exit-on-disconnect") exit_on_disconnect = true;
    else throw std::runtime_error("unknown argument " + a);
  }
  if (keys_dir.empty()) throw std::runtime_error("--keys-dir is required");
  setvbuf(stdout, nullptr, _IOLBF, 0);

  auto t_init = Clock::now();
  auto cfg = CKKSConfig::for_bootstrap_to_14_levels();
  cfg.processor_ = EngineProcessor::CPU_PARALLEL;
  cfg.thread_count_ = threads;
  auto *e = dynamic_cast<CKKSEngine *>(create_ckks_engine(cfg));
  std::printf("open-source engine: THOR 14-level preset, N=%d, CPU_PARALLEL threads=%d\n",
              e->get_coeff_count(), threads);

  // No secret key: containers from allocate_*, contents from THOR's files.
  auto *rlk = thor_compat::read_relinearization_key(e, keys_dir + "/relinearization_key");
  auto *conj = thor_compat::read_conjugation_key(e, keys_dir + "/conjugation_key");
  auto *bk = thor_compat::read_bootstrap_key(e, keys_dir + "/bootstrap_key");
  std::printf("THOR keys loaded from %s without the secret key: relinearization, conjugation, "
              "bootstrap (%zu sub-keys, checksums verified)\n",
              keys_dir.c_str(), bk->rotation_contexts_.size() + 2);
  std::printf("Init took %.0fs\n", secs(t_init, Clock::now()));

  FILE *bslog = nullptr;
  if (!log_path.empty()) {
    bslog = std::fopen(log_path.c_str(), "w");
    std::fprintf(bslog, "seq,req_id,level_in,level_out,compute_s,bootstrap_s\n");
  }

  unlink(sock_path.c_str());
  int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
  sockaddr_un addr{};
  if (sock_path.size() >= sizeof(addr.sun_path))
    throw std::runtime_error("socket path longer than " + std::to_string(sizeof(addr.sun_path) - 1) +
                             " bytes: " + sock_path);
  addr.sun_family = AF_UNIX;
  std::strncpy(addr.sun_path, sock_path.c_str(), sizeof(addr.sun_path) - 1);
  if (bind(lfd, (sockaddr *)&addr, sizeof addr) != 0 || listen(lfd, 4) != 0)
    throw std::runtime_error("cannot listen on " + sock_path);
  std::printf("Bootstrap service ready on %s\n", sock_path.c_str());

  long served = 0, errors = 0;
  double sum_compute = 0, sum_bs = 0;
  Clock::time_point t_first, t_last;
  int cid = 0;
  for (;;) {
    int fd = accept(lfd, nullptr, nullptr);
    if (fd < 0) continue;
    int buf = 8 << 20;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof buf);
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof buf);
    std::printf("client %d connected\n", ++cid);
    long n = 0;
    std::vector<uint8_t> payload;
    for (;;) {
      Hdr h;
      bool eof;
      if (!recv_exact(fd, &h, sizeof h, &eof)) break;
      if (std::memcmp(h.magic, "THORLBS1", 8) != 0 || h.length > (256u << 20)) {
        std::printf("client %d: bad frame header\n", cid);
        break;
      }
      payload.resize(h.length);
      if (h.length && !recv_exact(fd, payload.data(), h.length, &eof)) break;
      auto t0 = Clock::now();
      if (served + errors == 0) t_first = t0;
      std::string err, reply_err;
      std::vector<uint8_t> reply;
      double bs_s = 0;
      int level_in = -1, level_out = -1;
      try {
        if (h.length >= 20) level_in = payload[19];
        auto *ct = thor_compat::read_ciphertext(e, payload.data(), payload.size());

        auto tb = Clock::now();
        auto *out = e->bootstrap(ct, rlk, conj, bk);
        bs_s = secs(tb, Clock::now());

        level_out = (int)out->level();
        if (level_out != 14 || out->size() != 1 || out->get(0)->chain_count_ != 16 ||
            out->polynomial_count() != 2)
          throw std::runtime_error("unexpected bootstrap output shape");
        reply = thor_compat::write_ciphertext(e, out);
        delete out;
        delete ct;
      } catch (const std::exception &ex) {
        err = ex.what();
      }
      double compute_s = secs(t0, Clock::now());
      t_last = Clock::now();

      Hdr r{};
      std::memcpy(r.magic, "THORLBS1", 8);
      r.req_id = h.req_id;
      r.queue_s = 0.0;
      r.compute_s = compute_s;
      r.bootstrap_s = bs_s;
      const void *body;
      if (err.empty()) {
        r.status = 0;
        r.length = reply.size();
        body = reply.data();
        served++;
        sum_compute += compute_s;
        sum_bs += bs_s;
        std::printf("[open] req c%d:%llu level %d -> %d in %.1fs (bootstrap %.2fs, served %ld)\n", cid,
                    (unsigned long long)h.req_id, level_in, level_out, compute_s, bs_s, served);
        if (bslog) {
          std::fprintf(bslog, "%ld,%llu,%d,%d,%.4f,%.4f\n", served, (unsigned long long)h.req_id,
                       level_in, level_out, compute_s, bs_s);
          std::fflush(bslog);
        }
      } else {
        r.status = 1;
        r.length = err.size();
        body = err.data();
        errors++;
        std::printf("  error on c%d:%llu: %s\n", cid, (unsigned long long)h.req_id, err.c_str());
      }
      if (!send_all(fd, &r, sizeof r) || !send_all(fd, body, r.length)) {
        std::printf("client %d: send failed\n", cid);
        break;
      }
      n++;
    }
    close(fd);
    std::printf("client %d disconnected after %ld requests\n", cid, n);
    if (exit_on_disconnect) break;
  }
  std::printf("Received %ld, served %ld, errors %ld, replies dropped 0\n", served + errors, served, errors);
  if (served) {
    std::printf("  mean per bootstrap: queue 0.000s, compute %.2fs (bootstrap alone %.2fs)\n",
                sum_compute / served, sum_bs / served);
    double span = secs(t_first, t_last);
    if (span > 0) std::printf("  aggregate: %.0f bootstraps/hour over %.0fs\n", served / span * 3600, span);
  }
  if (bslog) std::fclose(bslog);
  close(lfd);
  unlink(sock_path.c_str());
  return 0;
}
