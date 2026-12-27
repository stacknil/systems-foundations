#include <cerrno>
#include <sys/types.h>

// Only fork_denied_test links this wrapper. No UID-wide process limits.
extern "C" pid_t __wrap_fork() {
  errno = EAGAIN;
  return -1;
}
