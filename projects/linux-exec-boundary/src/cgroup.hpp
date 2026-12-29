#pragma once
#include <sys/types.h>

namespace boundary {
// One exclusive request in the lab's delegated user unit. No caller-supplied
// paths, no modifications to the parent controllers, no reuse of a stale leaf.
class Cgroup {
 public:
  Cgroup() = default;
  Cgroup(const Cgroup&) = delete;
  Cgroup& operator=(const Cgroup&) = delete;
  ~Cgroup();
  bool prepare(bool single_task);
  bool attach(pid_t child);
  bool kill_all();
  bool finish();

 private:
  int parent_ = -1, leaf_ = -1, killer_ = -1;
  bool created_ = false;
};
}
