# v0.5.0 — Delegated cgroup v2 lifecycle tests

The [execution boundary lab](../projects/linux-exec-boundary/README.md) can now
check whether a timeout leaves a descendant running after it starts a separate
session. The supervisor runs fixed synthetic fixtures. The four saved-evidence
labs keep their existing commands and output formats.

## Reproduce the checks

Follow the [native build instructions](../projects/linux-exec-boundary/REPRODUCTION.md)
as a non-root user on Linux. The default suite exercises process supervision
without requiring delegation. It skips the delegated test and records the
detached case (E09) as `NOT_RUN`.

The [opt-in test](../projects/linux-exec-boundary/REPRODUCTION.md#delegated-cgroup-v2)
requires a systemd user manager, delegated CPU, memory and pids controllers,
peak counters and `cgroup.kill`. It deliberately triggers a memory-limit kill
inside a disposable leaf. Use the supplied watchdog. If it cannot establish
the outer limits and cleanup controls, stop and check delegation.

In the lab directory after the GCC build, run

```sh
BOUNDARY_DELEGATED=1 ctest --test-dir build-gcc -R '^delegated$' -V
```

Read the [independent observations](execution-boundary-review.md#delegated-tree-cleanup)
alongside the supervisor manifest. Check for CPU throttling, a denied fork and
a group OOM event in their respective cases. In E09 the leader receives
SIGTERM, the supervisor reaps the detached descendant after SIGKILL, and the
empty cgroup is removed. A failed group kill or blocked removal must produce
`CONTAINMENT_UNCONFIRMED` even if the task count reaches zero.

## Compatibility

- An unsuccessful `fork()` now returns exit code 5 with `LAUNCH_FAILED` and
  the original errno. The manifest records that no child was spawned or reaped.
- The manifest schema remains `exec-boundary.execution.v1`. When
  `features.cgroup` is true, `cleanup` includes `cgroup_kill_succeeded`,
  `cgroup_removed` and `adopted_sigkill`. The default path omits all three.
  Use the v0.5.0 report renderer for delegated runs. The v0.4.0 renderer
  omits these fields from its Markdown output.
- The delegated checks apply only to the verified test environment. They do
  not establish isolation for arbitrary programs. To return to the default
  test path, unset `BOUNDARY_DELEGATED` and rerun CTest.
