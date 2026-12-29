# Review the Linux execution boundary

Start in [the C++20 lab](../projects/linux-exec-boundary/README.md). Build as an ordinary Linux user on a native filesystem and run CTest. The tests launch a fixed, locally built child and collect independent observations alongside the supervisor's manifest.

| Review question | Evidence to inspect |
| --- | --- |
| Who owns the child after fork, and when did exec succeed? | [Execution contract](../projects/linux-exec-boundary/EXECUTION-CONTRACT.md) and the post-exec fixture witness |
| Which kernel controls actually took effect? | [Capability matrix](../projects/linux-exec-boundary/CAPABILITY-MATRIX.json), including Landlock access checks and the request-local seccomp probe |
| What happens at an output, CPU, address-space or time limit? | [Failure matrix](../projects/linux-exec-boundary/FAILURE-MATRIX.json) and the watchdog results for the current kernel |
| Which descriptors and processes survive cleanup? | [Repeated lifecycle test](../projects/linux-exec-boundary/tests/lifecycle.cpp), descriptor delta, direct-child wait status and descendant census |
| Can a failed setup be reported as successful enforcement? | [Independent audit](../projects/linux-exec-boundary/INDEPENDENT-AUDIT.md) and [rejected observations](../projects/linux-exec-boundary/NEGATIVE-CONTROLS.json) |

## Delegated tree cleanup

The [opt-in test](../projects/linux-exec-boundary/REPRODUCTION.md#delegated-cgroup-v2)
compares the supervisor report with a watchdog outside the payload. For E09,
check the separate session, two tasks, adopted SIGKILL, zero surviving children
and leaf removal. Compare the failed-kill and blocked-removal cases. Both must
report `CONTAINMENT_UNCONFIRMED` even when the payload is empty.

## v0.4.0 baseline

Follow the [reproduction commands](../projects/linux-exec-boundary/REPRODUCTION.md) to generate the capability probe, manifest and Markdown report. A clean GCC build of the merged lab passed both CTests. All 155 tests across the four Python labs also passed. The normal CLI example reported a post-exec witness, a reaped direct child and zero owned-descriptor delta. The [PR compiler matrix](https://github.com/stacknil/systems-foundations/actions/runs/40954448399) records the hosted GCC and Clang runs.

Whole-tree admission refuses before fork without verified containment. The native detached-descendant case remains unexecuted. Local sanitizer results, hosted compiler results and conditional kernel coverage have separate scopes.

## Check delegation in the launch context

Run the probe from the lab directory after the README build. If a user
systemd manager is available, compare the shell with a transient user unit.

```sh
build/capability_probe
systemd-run --user --quiet --collect --wait --pipe \
  -p Delegate=yes -p TasksMax=24 -p RuntimeMaxSec=10s -p MemoryMax=192M \
  "$PWD/build/capability_probe"
```

The same WSL2 kernel can report `UNAVAILABLE` in the shell and
`SUPPORTED_NOT_TESTED` inside the delegated unit. The probe checks subgroup
creation and write access to `cgroup.procs`. Membership and group termination
remain `NOT_PROBED`. Even with delegation, `strict-tree` returns
`POLICY_UNAVAILABLE` before fork.

## Fork failure under a task limit

CTest uses a separate test executable that forces `fork()` to return `EAGAIN`.
The regular CLI can also exercise the kernel path on a non-root Linux host
with a user systemd manager and an active cgroup v2 pids controller.

```sh
for tasks in 1 2; do
  status=0
  systemd-run --user --quiet --collect --wait --pipe \
    -p TasksMax="$tasks" -p RuntimeMaxSec=5s -p MemoryMax=192M -p LimitCORE=0 \
    "$PWD/build/exec_boundary" --scenario normal --run-id quota || status=$?
  printf 'TasksMax=%s exit=%s\n' "$tasks" "$status"
done
```

The supervisor occupies one task slot. With one slot, expect `LAUNCH_FAILED`
(exit 5), stage `fork`, errno `EAGAIN`, `spawned=false` and no child wait status.
Cleanup should be complete with zero descriptor delta. With two slots, expect
`COMPLETED` (exit 0) and a reaped child. If the user manager cannot apply the
limit, record the native check as unavailable. The manager supplies the quota
externally. Both runs keep `features.cgroup=false`.
