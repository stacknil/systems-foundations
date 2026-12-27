#include "cgroup.hpp"
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <fstream>
#include <linux/magic.h>
#include <poll.h>
#include <string>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

namespace boundary {
namespace {
constexpr int directory = O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW;

bool owned(int fd) {
  struct stat info{};
  struct statfs fs{};
  return fstat(fd, &info) == 0 && info.st_uid == geteuid() &&
      fstatfs(fd, &fs) == 0 && fs.f_type == CGROUP2_SUPER_MAGIC;
}

std::string read_field(int dir, const char* name) {
  const int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return {};
  char data[256];
  ssize_t length;
  do { length = read(fd, data, sizeof(data)); } while (length < 0 && errno == EINTR);
  close(fd);
  if (length <= 0 || length == sizeof(data) || data[length - 1] != '\n') return {};
  return std::string(data, length - 1);
}

bool send(int fd, const std::string& text) {
  ssize_t count;
  do { count = write(fd, text.data(), text.size()); } while (count < 0 && errno == EINTR);
  return count == static_cast<ssize_t>(text.size());
}

bool set_field(int dir, const char* name, const std::string& value) {
  const int fd = openat(dir, name, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return false;
  const bool ok = send(fd, value);
  close(fd);
  return ok && read_field(dir, name) == value;
}

bool empty(int dir) {
  return read_field(dir, "cgroup.events").starts_with("populated 0\n") &&
         read_field(dir, "pids.current") == "0";
}
}

Cgroup::~Cgroup() { finish(); }

bool Cgroup::prepare(bool single_task) {
  std::string line;
  std::ifstream self("/proc/self/cgroup");
  const auto uid = std::to_string(geteuid());
  const auto prefix = "0::/user.slice/user-" + uid + ".slice/user@" + uid +
      ".service/app.slice/exec-boundary-";
  const std::string suffix = ".service/control";
  if (!std::getline(self, line) || !line.starts_with(prefix) || !line.ends_with(suffix) ||
      line.size() != prefix.size() + 12 + suffix.size() ||
      line.substr(prefix.size(), 12).find_first_not_of("0123456789abcdef") != std::string::npos)
    return false;
  // The trusted watchdog prepares the sibling domain. No environment or request paths.
  const auto unit = line.substr(3, line.rfind('/') - 3);
  self.close();
  parent_ = open(("/sys/fs/cgroup" + unit + "/payloads").c_str(), directory);
  if (parent_ < 0 || !owned(parent_) || !empty(parent_) ||
      read_field(parent_, "cgroup.type") != "domain" ||
      read_field(parent_, "memory.max") != "100663296" ||
      read_field(parent_, "memory.swap.max") != "0" ||
      read_field(parent_, "pids.max") != "6") return false;

  const auto enabled = " " + read_field(parent_, "cgroup.subtree_control") + " ";
  for (const char* word : {" cpu ", " memory ", " pids "})
    if (enabled.find(word) == std::string::npos) return false;
  // Reserve a descriptor before creating the leaf, including under a tight NOFILE limit.
  const int reserve = fcntl(parent_, F_DUPFD_CLOEXEC, 3);
  if (reserve < 0) return false;
  const bool enough_fds = empty(parent_);
  close(reserve);
  if (!enough_fds) return false;
  if (mkdirat(parent_, "run", 0700) != 0) return false;
  created_ = true;
  leaf_ = openat(parent_, "run", directory);
  if (leaf_ < 0 || !owned(leaf_) || !empty(leaf_) ||
      read_field(leaf_, "cgroup.type") != "domain" ||
      !set_field(leaf_, "cpu.max", "80000 100000") ||
      !set_field(leaf_, "memory.max", "25165824") ||
      !set_field(leaf_, "memory.swap.max", "0") ||
      !set_field(leaf_, "memory.oom.group", "1") ||
      !set_field(leaf_, "pids.max", single_task ? "1" : "2")) return false;
  killer_ = openat(leaf_, "cgroup.kill", O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
  return killer_ >= 0;
}

bool Cgroup::attach(pid_t child) {
  // The pidfd is held and the unreaped child is still blocked on its launch gate.
  return child > 1 && empty(leaf_) && set_field(leaf_, "cgroup.procs", std::to_string(child)) &&
         read_field(leaf_, "pids.current") == "1" &&
         read_field(leaf_, "cgroup.events").starts_with("populated 1\n");
}

bool Cgroup::kill_all() { return killer_ >= 0 && send(killer_, "1"); }

bool Cgroup::finish() {
  bool ok = true;
  if (killer_ >= 0) close(killer_);
  killer_ = -1;
  if (created_) {
    using Clock = std::chrono::steady_clock;
    const auto end = Clock::now() + std::chrono::milliseconds(100);
    while (leaf_ >= 0 && !empty(leaf_) && Clock::now() < end) poll(nullptr, 0, 2);
    struct stat held{}, current{};
    ok = leaf_ >= 0 && empty(leaf_) && fstat(leaf_, &held) == 0 &&
         fstatat(parent_, "run", &current, AT_SYMLINK_NOFOLLOW) == 0 &&
         held.st_dev == current.st_dev && held.st_ino == current.st_ino &&
         unlinkat(parent_, "run", AT_REMOVEDIR) == 0;
    created_ = false;
  }
  for (int* fd : {&leaf_, &parent_}) {
    if (*fd >= 0) close(*fd);
    *fd = -1;
  }
  return ok;
}
}
