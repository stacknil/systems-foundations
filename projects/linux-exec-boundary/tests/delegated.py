"""Opt-in, non-root cgroup v2 tests. Only the transient service owns this subtree."""
import argparse
import copy
import ctypes
import errno
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import time

from oracle import check
from qualify import external_limits, owned_children, save, signal_exact


def read(path):
    return path.read_text().strip()


def fields(path):
    return {k: int(v) for k, v in (row.split() for row in read(path).splitlines())}


def members(group):
    return {int(p) for p in read(group / "cgroup.procs").split()}


def empty(group):
    return fields(group / "cgroup.events")["populated"] == 0 and read(group / "pids.current") == "0"


def wait_for(predicate, timeout=0.5):
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise TimeoutError("missing bounded lifecycle observation")
        time.sleep(0.002)


def configure(group, values):
    for field, value in values.items():
        (group / field).write_text(value)
        assert read(group / field) == value


def prepare(unit):
    assert re.fullmatch(r"exec-boundary-[0-9a-f]{12}\.service", unit)
    uid = os.getuid()
    path = read(Path("/proc/self/cgroup"))
    assert path == f"0::/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{unit}"
    root = Path("/sys/fs/cgroup") / path[4:]
    assert root.stat().st_uid == uid and members(root) == {os.getpid()}
    assert not any(p.is_dir() for p in root.iterdir())
    assert read(root / "pids.max") == "24" and read(root / "memory.max") == str(384 << 20)
    assert read(root / "memory.swap.max") == "0" and read(root / "memory.oom.group") == "0"
    assert read(Path("/proc/sys/vm/panic_on_oom")) == "0"
    assert int(read(Path("/proc/meminfo")).split("MemAvailable:")[1].split()[0]) > 512 * 1024
    ancestor = root
    while (ancestor / "memory.max").is_file():
        cap = read(ancestor / "memory.max")
        assert cap == "max" or int(cap) - int(read(ancestor / "memory.current")) >= 128 << 20
        ancestor = ancestor.parent
    assert ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0 and not owned_children()
    control = root / "control"
    control.mkdir()
    (control / "cgroup.procs").write_text("0")
    (root / "cgroup.subtree_control").write_text("+cpu +memory +pids")
    assert members(control) == {os.getpid()} and not members(root)
    return root


def payloads(root, enable=True):
    group = root / "payloads"
    group.mkdir()
    configure(group, {"memory.max": str(96 << 20), "memory.swap.max": "0", "pids.max": "6"})
    if enable:
        (group / "cgroup.subtree_control").write_text("+cpu +memory +pids")
    assert empty(group)
    return group


def verify_outer_kill(root):
    group = payloads(root)
    sample = group / "canary"
    sample.mkdir()

    def join():
        external_limits()
        (sample / "cgroup.procs").write_text("0")

    with subprocess.Popen(["/usr/bin/sleep", "2"], preexec_fn=join) as child:
        assert owned_children() == [child.pid] and members(sample) == {child.pid}
        assert members(root / "control") == {os.getpid()}
        assert [p for p in group.iterdir() if p.is_dir()] == [sample]
        (group / "cgroup.kill").write_text("1")
        assert child.wait(timeout=1) == -signal.SIGKILL
    wait_for(lambda: empty(group))
    sample.rmdir()
    group.rmdir()


def watch(leaf, supervisor, scenario, hold):
    count = 2 if scenario == "detached" else 1
    wait_for(lambda: leaf.is_dir() and len(members(leaf)) == count, 0.25)
    leader, = map(int, read(Path(f"/proc/{supervisor}/task/{supervisor}/children")).split())
    assert leader in members(leaf) and supervisor not in members(leaf)
    assert os.getsid(leader) == os.getpgid(leader) == leader
    limits = {k: read(leaf / k) for k in ("pids.max", "memory.max", "memory.swap.max", "cpu.max")}
    assert limits == {"pids.max": "2", "memory.max": str(24 << 20),
                      "memory.swap.max": "0", "cpu.max": "80000 100000"}
    if scenario == "detached":
        child, = map(int, read(Path(f"/proc/{leader}/task/{leader}/children")).split())
        wait_for(lambda: os.getsid(child) == os.getpgid(child) == child, 0.1)
        assert members(leaf) == {leader, child}
    if hold:
        (leaf / "hold").mkdir()
    if scenario == "cpu":
        wait_for(lambda: fields(leaf / "cpu.stat")["nr_throttled"] > 0)
    return {"separate_session": scenario == "detached", "limits": limits,
            "throttled": fields(leaf / "cpu.stat")["nr_throttled"]}


def reject_resource_corruptions(doc, obs, caps):
    """Change only saved observer fields, leaving the supervisor report intact."""
    label = obs["run_id"]
    changes = {
        "E09-detached": [("limits", "memory.max", "max"), ("limits", "cpu.max", "max 100000"),
                         ("limits", "memory.swap.max", "1"), ("limits", "pids.max", "8"),
                         (None, "limits", None), (None, "peak_tasks", 2.0)],
        "cpu": [(None, "throttled", 0), (None, "throttled", True), (None, "throttled", None)],
        "pids": [(None, "pids_denied", 0), (None, "pids_denied", True), (None, "pids_denied", None)],
        "resident": [(None, "peak_bytes", 0), ("memory", "max", 0), ("memory", "oom", 0),
                     ("memory", "oom_kill", 0), ("memory", "oom_group_kill", 0)],
        "normal": [("memory", "oom_kill", 1), (None, "pids_denied", 1),
                   (None, "limits", {"pids.max": "8"})],
        "no-controllers": [(None, "empty", False)],
        "stale": [(None, "peak_tasks", -1)],
        "blocked-removal": [("limits", "cpu.max", "max 100000")],
    }
    cases = changes.get(label, [])
    for section, field, value in cases:
        changed = copy.deepcopy(obs)
        group = changed["delegated"]
        target = group[section] if section else group
        if value is None:
            del target[field]
        else:
            target[field] = value
        assert check(doc, changed, caps), (label, section, field, value)
    return len(cases)


def suite(args):
    root = prepare(args.unit)
    verify_outer_kill(root)
    output = Path(tempfile.mkdtemp(prefix="delegated-", dir=args.build))
    caps = json.loads(subprocess.check_output([args.build / "capability_probe"],
                                              preexec_fn=external_limits, timeout=8))
    save(output / "capabilities.json", caps)
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C",
           "ASAN_OPTIONS": "detect_leaks=1:quarantine_size_mb=8:hard_rss_limit_mb=128",
           "UBSAN_OPTIONS": "halt_on_error=1"}
    # Reuse both the supervisor process and the outer domain across exec failures.
    repeated = payloads(root)
    scratch = output / "lifecycle-scratch"
    scratch.mkdir()
    subprocess.run([args.build / "lifecycle_test", "--delegated"], env=dict(env, TMPDIR=str(scratch)),
                   preexec_fn=lambda: external_limits(args.sanitized), check=True, timeout=8)
    assert empty(repeated) and not owned_children() and read(repeated / "pids.peak") == "1"
    assert not (repeated / "run").exists() and not any(scratch.iterdir())
    repeated.rmdir()
    scratch.rmdir()
    results = {}
    rejected = 0

    def run(label, scenario, expected, *, fault="none", timeout=500, cancel=-1,
            expected_out=None, expected_signal=None):
        nonlocal rejected
        group = payloads(root, label != "no-controllers")
        leaf = group / "run"
        stale = label == "stale"
        hold = label == "blocked-removal"
        if stale:
            leaf.mkdir()
            original = leaf.stat().st_ino
        case = output / label
        scratch = case / "scratch"
        scratch.mkdir(parents=True)
        cmd = [args.build / "exec_boundary", "--profile", "strict-tree", "--scenario", scenario,
               "--timeout-ms", str(timeout), "--cancel-after-ms", str(cancel), "--fault", fault,
               "--run-id", label, "--request-id", label]
        evidence = {}
        before = len(os.listdir("/proc/self/fd"))
        with subprocess.Popen(cmd, env=dict(env, TMPDIR=str(scratch)),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              preexec_fn=lambda: external_limits(args.sanitized)) as process:
            pidfd = os.pidfd_open(process.pid)
            try:
                if scenario in ("cpu", "detached") or hold:
                    evidence = watch(leaf, process.pid, scenario, hold)
                raw, errors = process.communicate(timeout=5)
            finally:
                if process.returncode is None:
                    signal_exact(pidfd, signal.SIGKILL)
                os.close(pidfd)
        assert not errors and len(os.listdir("/proc/self/fd")) == before
        assert not owned_children() and members(root / "control") == {os.getpid()}
        wait_for(lambda: empty(group))
        assert leaf.exists() == (stale or hold)
        evidence.update(peak_bytes=int(read(group / "memory.peak")),
                        peak_tasks=int(read(group / "pids.peak")), removed=not leaf.exists(),
                        empty=empty(group), memory=fields(group / "memory.events"),
                        pids_denied=fields(group / "pids.events")["max"])
        obs = {"request_id": label, "run_id": label, "scenario": scenario, "profile": "strict-tree",
               "expected_fault": fault, "allowed_states": [expected], "cli_exit": process.returncode,
               "watchdog_fired": False,
               "unexpected_reaped": 0, "surviving_adopted": 0, "delegated": evidence,
               "scratch_delta": [p.name for p in scratch.iterdir()]}
        if expected_out is not None:
            obs["expected_stdout"] = expected_out
        if expected_signal is not None:
            obs["expected_child_signal"] = int(expected_signal)
        doc = json.loads(raw)
        save(case / "stdout.json", doc)
        save(case / "observer.json", obs)
        problems = check(doc, obs, caps)
        save(case / "oracle.json", {"accepted": not problems, "errors": problems})
        assert not problems, (label, problems, doc["outcome"])
        rejected += reject_resource_corruptions(doc, obs, caps)
        admitted = expected != "POLICY_UNAVAILABLE" and fault not in ("pidfd", "cgroup_attach")
        assert (evidence["peak_tasks"] > 0) == admitted
        assert evidence["pids_denied"] == int(scenario == "pids")
        events = evidence["memory"]
        if scenario == "resident":
            assert evidence["peak_bytes"] >= 24 << 20
            assert events["max"] and events["oom"] and events["oom_kill"] and events["oom_group_kill"]
        else:
            assert not events["oom_kill"] and not events["oom"]
        if stale:
            assert leaf.stat().st_ino == original
        if hold:
            (leaf / "hold").rmdir()
        if stale or hold:
            assert empty(leaf)
            leaf.rmdir()
        group.rmdir()
        results[label] = {"state": doc["outcome"]["state"], "status": "PASS", **evidence}
        print(label, doc["outcome"]["state"], flush=True)
        return doc, obs

    run("no-controllers", "normal", "POLICY_UNAVAILABLE")
    run("stale", "normal", "POLICY_UNAVAILABLE")
    run("normal", "normal", "COMPLETED", expected_out="normal\n")
    run("before-placement", "normal", "LAUNCH_FAILED", fault="pidfd")
    denied, _ = run("attach-failure", "normal", "LAUNCH_FAILED", fault="cgroup_attach")
    assert denied["setup"]["stage"] == "cgroup_placement" and denied["setup"]["errno"] == errno.EIO
    assert not denied["setup"]["confirmed"] and not denied["setup"]["exec_observed"]
    run("after-placement", "normal", "LAUNCH_FAILED", fault="exec")
    orphan, _ = run("orphan", "orphan", "COMPLETED")
    assert orphan["cleanup"]["adopted_reaped"] == 1
    run("pids", "pids", "COMPLETED", expected_out="fork-denied-EAGAIN\n")
    run("cpu", "cpu", "SIGNALED", timeout=2300, expected_signal=signal.SIGXCPU)
    run("resident", "resident", "SIGNALED", timeout=1000, expected_signal=signal.SIGKILL)
    run("cancel", "ignore-term", "CANCELLED", cancel=80, expected_signal=signal.SIGKILL)
    failed, _ = run("kill-failure", "ignore-term", "CONTAINMENT_UNCONFIRMED",
                    fault="cgroup_kill", expected_signal=signal.SIGKILL)
    assert failed["termination"]["kill_errno"] == errno.EIO and failed["cleanup"]["cgroup_removed"]
    run("blocked-removal", "sleep", "CONTAINMENT_UNCONFIRMED")
    doc, obs = run("E09-detached", "detached", "TIMED_OUT", expected_out="separate-session-ready\n",
                   expected_signal=signal.SIGTERM)
    mutations = [("features", "cgroup", False), ("cleanup", "whole_tree_confirmed", False),
                 ("cleanup", "cgroup_kill_succeeded", False), ("cleanup", "cgroup_removed", False),
                 ("cleanup", "adopted_reaped", 2)]
    mutations.extend(("cleanup", "adopted_sigkill", value) for value in (0, True, 1.0))
    for section, field, value in mutations:
        changed = copy.deepcopy(doc)
        changed[section][field] = value
        assert check(changed, obs, caps), field
    print(f"E09 rejected {len(mutations)} corrupted reports", flush=True)
    run("recovery", "normal", "COMPLETED", expected_out="normal\n")
    print(f"Rejected {rejected} corrupted resource observations", flush=True)
    assert not fields(root / "memory.events.local")["oom_kill"]
    save(output / "results.json", results)
    print("Delegated evidence:", output)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", required=True, type=Path)
    parser.add_argument("--sanitized", action="store_true")
    parser.add_argument("--unit")
    args = parser.parse_args()
    args.build = args.build.resolve()
    if not __debug__ or not os.geteuid() or os.getuid() != os.geteuid():
        raise RuntimeError("requires an ordinary user and Python assertions")
    if args.unit:
        suite(args)
        return
    if os.environ.get("BOUNDARY_DELEGATED") != "1":
        print("NOT_RUN: opt in with BOUNDARY_DELEGATED=1 under a user systemd manager")
        sys.exit(77)
    unit = f"exec-boundary-{secrets.token_hex(6)}.service"
    subprocess.run(["systemd-run", "--user", "--quiet", "--wait", "--collect", "--pipe",
                    "--unit", unit, "-p", "Delegate=yes", "-p", "RuntimeMaxSec=45s",
                    "-p", "TasksMax=24", "-p", "MemoryMax=384M", "-p", "MemorySwapMax=0",
                    "-p", "OOMPolicy=continue", "-p", "KillMode=control-group", "-p", "TimeoutStopSec=3s",
                    sys.executable, "-B", str(Path(__file__).resolve()), "--build", str(args.build),
                    "--unit", unit, *(["--sanitized"] if args.sanitized else [])], check=True)
    wait_for(lambda: subprocess.check_output(["systemctl", "--user", "show", unit, "-p", "LoadState",
                                              "--value"], text=True).strip() == "not-found", 2)


if __name__ == "__main__":
    main()
