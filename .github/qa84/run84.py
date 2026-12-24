#!/usr/bin/env python3
"""Controlled before/after run for tailcat-rust issue #84, on private loopback only.

Needs stock git, Python 3.9+, rustup with toolchain 1.100.1 and a C toolchain.
Keep the patches next to this file. The network is used only to fetch the two
pinned commits and the locked crates. Each test talks to its own relay on
127.0.0.1.

Exit codes, repeated in results.json and in the final VERDICT84 line:
  0  reproduced-before-fixed-after: the old relay lost every arranged reset, the
     new relay delivered all of them, and nothing else failed
  1  unexpected-test-result
  3  infrastructure: setup, build, crash, watchdog or incomplete evidence
"""
import argparse
import collections
import csv
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import time
import traceback

TOOLCHAIN = "1.100.1"
PACKAGE = "tailcat-rust"
COMMITS = {
    "old": "274eb457f7ebcbc834aa28596e70db587a0ea54d",
    "new": "441f52d0aab5c29f860a7dfd47ddf057a5cfc2ed",
}
PATCHES = {
    # Adds the duplex test that 441f52d has, and pub(super) on the fixture
    # function it calls. The old relay's behavior stays as it was.
    "duplex": ("old-fixture-regression.patch", "8ecdbd6f3e35484753092252c80ce6484832d2a01abb693bf5c086e5e5efadbf"),
    # Stage marks, and the order that ORDER84=late asks for.
    "timing": ("timing-instrumentation.patch", "1247e9f8acd23efeb9d57d61a7996dda3b87f61f64a15c0c45dfb5aac96bb674"),
    # Same order, but the reply is not finished until the sender's reset arrives.
    "departed": ("departed-sender.patch", "7a23f6a8f076673c502ca5f7b65ee232f28b4a1ff4716096cf020a979a4e3438"),
}
LOCK = "3c8bb65222ccb86ee2129c82c920e0ddbbe41e9ed7f220f28259844635d7752b"
SOURCE = {
    "Cargo.lock": LOCK,
    "src/lib.rs": "67c228d37dc59c68f544d7e685c8ad6829090743bee8852be8d26a29e3bcf3ff",
    "src/runtime.rs": "4ff6b48b31377d16d87593a04e097295ec049ccdb905b89ed37df0cf4c978bdb",
    "src/derp.rs": "7502341a926d7e4a2d8804ae7cac4ac6854d2d435bfb15a0bce45929dd57972a",
    "src/wire.rs": "59bb6dbdf1c101a13b2ca38b627b3fd2ef1bd7fac32e3bfe29044e144dcf520b",
    "tests/support/relay.rs": "155e1f7fb07c63f8ebeb6cab9e817f7f399f2587b595f3f28327cef74ba9fefd",
}
TIMED = {
    **SOURCE,
    "src/lib.rs": "ca004cf5b217e8e4c1f7d0d2b8f73af0a4a8bc2af5762051a2d0920fed76b6e1",
    "src/runtime.rs": "321cc47ecaa5e43ddbc7e2ae54012690c785f3260dfd45cfc1474fd98ea4164c",
    "src/derp.rs": "32153386fec34409a100e5decdb1a82000abae7561aff457dafd5033a3b122d2",
    "src/wire.rs": "db2b9de18e53dcaed608cdd9f55fa8a874dac9471d7227e66348c9b0ade8e019",
}
DEPARTED = {**TIMED, "src/wire.rs": "cd8ce55307c1ce2759f0eb7e11188800d4e2f3c4a0216cb72d630310dedab391"}
OLD_RELAY = {"tests/support/relay.rs": "3fc4db4d6f77aee165be35e3313a31f4a27f8251bda059da0adb74409f4e4e75"}
# tree: (commit, patches in order, expected SHA-256 of every file involved)
TREES = {
    "old-source": ("old", [], {
        **SOURCE,
        "src/derp.rs": "a80db52676f394b911bc9405f763d7d0482df6cfac62748f910c3b91a903e8b9",
        "tests/support/relay.rs": "084dd4dee9ccae3d4a8cd234db2b725b91dd55b3105df8ff6d1d347f58580fae",
    }),
    "old-duplex": ("old", ["duplex"], {**SOURCE, **OLD_RELAY}),
    "old-timed": ("old", ["duplex", "timing"], {**TIMED, **OLD_RELAY}),
    "old-departed": ("old", ["duplex", "timing", "departed"], {**DEPARTED, **OLD_RELAY}),
    "new-source": ("new", [], SOURCE),
    "new-timed": ("new", ["timing"], TIMED),
    "new-departed": ("new", ["timing", "departed"], DEPARTED),
}
PAUSE = "src/wire.rs: Duration::from_millis(100)"  # The only duration a patch may add.
# The limits and assertions under test, as they stand in both commits' runtime.rs.
GUARDS = [
    "tokio::time::timeout(Duration::from_secs(10), close_under_pressure(stalled))",
    "tokio::time::timeout(Duration::from_secs(1), closing)",
    "tokio::time::Instant::now() + Duration::from_millis(250)",
    '.expect("relay pressure prevented shutdown or the peer missed the reset")',
    '.expect("a blocked writer stalled close")',
    "peer.read_u8().await.unwrap_err().kind(),",
    "std::io::ErrorKind::ConnectionReset",
]
SHUTDOWN = (
    "runtime::tests::shutdown_with_a_full_relay_queue_resets_the_peer"
    "_unless_the_writer_stays_blocked"
)
DUPLEX = "derp::tests::relay_forwards_a_received_packet_when_a_reply_to_its_sender_fails"
BOTH = ["resumed", "blocked"]
LATE = {"ORDER84": "late", "CASE84": "resumed"}
# phase, tree of each variant, test, processes started together, traced cases, environment
PHASES = [
    ("duplex", {"old": "old-duplex", "new": "new-source"}, DUPLEX, 1, [], {}),
    ("plain-isolated", {"old": "old-source", "new": "new-source"}, SHUTDOWN, 1, [], {}),
    ("plain-concurrent", {"old": "old-source", "new": "new-source"}, SHUTDOWN, 4, [], {}),
    ("ordinary-isolated", {"old": "old-timed", "new": "new-timed"}, SHUTDOWN, 1, BOTH, {}),
    ("ordinary-concurrent", {"old": "old-timed", "new": "new-timed"}, SHUTDOWN, 4, BOTH, {}),
    ("blocked", {"old": "old-timed", "new": "new-timed"}, SHUTDOWN, 1, ["blocked"], {**LATE, "CASE84": "blocked"}),
    ("ordered-isolated", {"old": "old-timed", "new": "new-timed"}, SHUTDOWN, 1, ["resumed"], LATE),
    ("ordered-concurrent", {"old": "old-timed", "new": "new-timed"}, SHUTDOWN, 4, ["resumed"], LATE),
    ("departed-isolated", {"old": "old-departed", "new": "new-departed"}, SHUTDOWN, 1, ["resumed"], LATE),
    ("departed-concurrent", {"old": "old-departed", "new": "new-departed"}, SHUTDOWN, 4, ["resumed"], LATE),
]
EXPECTED_PROCESSES = 2 * sum(phase[3] for phase in PHASES)
WATCHDOG = 60  # Seconds per process. The test itself allows 10 per case.
DISCARDED = "the relay discarded a packet it had already received"
MISSED = "relay pressure prevented shutdown or the peer missed the reset: Elapsed"
STALLED = "a blocked writer stalled close: Elapsed"
STAGES = [
    "listener", "client", "pong", "connected", "full", "first-pending",
    "release-packet", "writer-transport", "relay-read-final", "last-flush-returned",
    "local-done", "relay-reply-held", "relay-reply-released", "relay-reply-ok",
    "relay-reply-broken", "peer-reset", "end",
]


class Infrastructure(Exception):
    pass


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def reviewed(name):
    """Reads a file next to this one, undoing a Windows checkout's line endings."""
    return (pathlib.Path(__file__).resolve().parent / name).read_bytes().replace(b"\r\n", b"\n")


def run(args, log, **options):
    """Runs a setup command and returns its standard output. The log stays in --work."""
    try:
        done = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **options)
    except OSError as error:
        raise Infrastructure(f"cannot start {args[0]}: {error.strerror}")
    with open(log, "ab") as sink:
        sink.write(done.stdout + done.stderr)
    if done.returncode:
        # Shown on the console only. It can name local paths.
        print("\n".join(done.stderr.decode("utf-8", "replace").splitlines()[-40:]), file=sys.stderr)
        raise Infrastructure(f"{args[0]} exited {done.returncode}, see {log.name}")
    return done.stdout.decode("utf-8", "replace")


def guarded(tree, files):
    """Counts every duration in the files involved, and the guarded lines."""
    found = collections.Counter()
    for name in files:
        text = (tree / name).read_text(encoding="utf-8")
        found.update(f"{name}: {match}" for match in re.findall(r"Duration::from_\w+\([^)]*\)", text))
        if name == "src/runtime.rs":
            found.update({guard: text.count(guard) for guard in GUARDS})
    return found


def prepare(repo, work):
    log = work / "git.log"
    patches = {}
    for key, (name, expected) in PATCHES.items():
        patches[key] = reviewed(name)
        if hashlib.sha256(patches[key]).hexdigest() != expected:
            raise Infrastructure(f"{name} is not the reviewed patch")
    git = ["git", "-C", str(work / "repo")]
    run(["git", "init", "-q", str(work / "repo")], log)
    for key, value in [("core.autocrlf", "false"), ("core.eol", "lf"), ("core.longpaths", "true")]:
        run([*git, "config", key, value], log)
    for commit in COMMITS.values():
        run([*git, "fetch", "-q", "--no-tags", "--depth", "1", repo, commit], log)
    report = {}
    for name, (variant, applied, expected) in TREES.items():
        tree = work / name
        run([*git, "worktree", "add", "-q", "--detach", str(tree), COMMITS[variant]], log)
        git_tree = ["git", "-C", str(tree)]
        if run([*git_tree, "rev-parse", "HEAD"], log).strip() != COMMITS[variant]:
            raise Infrastructure(f"{name} is not at the pinned commit")
        before = guarded(tree, expected)
        for patch in applied:
            run([*git_tree, "apply", "--whitespace=nowarn", "-"], log, input=patches[patch])
        after = guarded(tree, expected)
        added = list((after - before).elements())
        if before - after or added != ([PAUSE] if "departed" in applied else []):
            raise Infrastructure(f"{name}: a patch changed a deadline or an assertion")
        if any(before[guard] < 1 for guard in GUARDS):
            raise Infrastructure(f"{name}: a guarded deadline or assertion is missing")
        actual = {file: digest(tree / file) for file in expected}
        if actual != expected:
            raise Infrastructure(f"{name}: sources differ from the reviewed ones")
        changed = run([*git_tree, "status", "--porcelain", "--untracked-files=all"], log).splitlines()
        changed = sorted(line[3:] for line in changed)
        if bool(changed) != bool(applied) or not set(changed) <= set(expected):
            raise Infrastructure(f"{name}: unexpected changes in the tree")
        report[name] = {
            "commit": COMMITS[variant], "patches": applied, "changed": changed,
            "durations_added": added, "sha256": actual,
        }
    return report


def build(work, env, jobs):
    cargo = ["rustup", "run", TOOLCHAIN, "cargo"]
    version = run(["rustup", "run", TOOLCHAIN, "rustc", "-Vv"], work / "rustc.log", env=env).splitlines()
    if f"release: {TOOLCHAIN}" not in version:
        raise Infrastructure("rustc is not the pinned release")
    host = next(line.split()[1] for line in version if line.startswith("host: "))
    manifest = str(work / "old-source" / "Cargo.toml")
    run([*cargo, "fetch", "--locked", "--target", host, "--manifest-path", manifest], work / "fetch.log", env=env)
    (work / "bin").mkdir()
    binaries, report = {}, {}
    for name in TREES:
        tree, log = work / name, work / f"build-{name}.log"
        manifest = tree / "Cargo.toml"
        # The trees share compiled dependencies. Cargo also takes their packages
        # for one another and reuses the first build, unless it is removed.
        run([*cargo, "clean", "--offline", "--locked", "-p", PACKAGE, "--manifest-path", str(manifest)], log, env=env)
        messages = run(
            [*cargo, "test", "--offline", "--locked", "--lib", "--no-run", "--jobs", str(jobs),
             "--message-format", "json-render-diagnostics", "--manifest-path", str(manifest)],
            log, env=env,
        )
        built = [
            item for item in (json.loads(line) for line in messages.splitlines() if line.startswith("{"))
            if item["reason"] == "compiler-artifact" and item["executable"] and item["profile"]["test"]
        ]
        if len(built) != 1:
            raise Infrastructure(f"{name}: expected one test binary, got {len(built)}")
        artifact = built[0]
        if (
            artifact["fresh"] is not False
            or not os.path.samefile(artifact["manifest_path"], manifest)
            or not os.path.samefile(artifact["target"]["src_path"], tree / "src" / "lib.rs")
        ):
            raise Infrastructure(f"{name}: the test binary was not compiled from this tree")
        source = pathlib.Path(artifact["executable"])
        binaries[name] = work / "bin" / (name + source.suffix)
        shutil.copy2(source, binaries[name])
        report[name] = {"sha256": digest(binaries[name]), "fresh": artifact["fresh"]}
        print(f"built {name} {report[name]['sha256']}", flush=True)
    if len({entry["sha256"] for entry in report.values()}) != len(TREES):
        raise Infrastructure("two trees produced the same test binary")
    return version, report, binaries


def parse_trace(text):
    trace = {}
    for case, at, tag in re.findall(r"^TRACE84 (resumed|blocked) (\d+) ([a-z-]+)\r?$", text, re.M):
        trace.setdefault(case, []).append((tag, int(at)))
    return trace


def facts(events):
    """What one case did: local close, final packet, the relay's reply and stage times."""
    tags = [tag for tag, _ in events]
    at = dict(events)
    if "relay-read-final" not in tags:
        final = "unread"
    elif tags.count("relay-to-server-ok") < tags.count("relay-read-ping") + tags.count("relay-read-final"):
        final = "read"
    else:
        final = "forwarded"
    return {
        "close_us": at["local-done"] - at["first-pending"] if {"local-done", "first-pending"} <= set(at) else None,
        "final": final,
        "reply": "broken" if "relay-reply-broken" in at else "ok" if "relay-reply-ok" in at else "none",
        "reset": "peer-reset" in at,
        "stages": {stage: at[stage] for stage in STAGES if stage in at},
    }


def check_trace(phase, cases, trace):
    """Returns why a passing run does not prove what its phase asks for, or None."""
    if sorted(trace) != sorted(cases):
        return "traced cases differ from the requested ones"
    for case in cases:
        seen = facts(trace[case])
        at = seen["stages"]
        order = ["connected", "full", "first-pending", "local-done"]
        order += ["peer-reset", "end"] if case == "resumed" else ["end"]
        if any(tag not in at for tag in order) or sorted(order, key=at.get) != order:
            return f"{case}: stages missing or out of order"
        if case == "blocked" and (seen["close_us"] >= 1_000_000 or "release-packet" in at or seen["reset"]):
            return "blocked: the writer was released or close took 1 s"
        if phase.startswith(("ordered", "departed")) and case == "resumed":
            # The reply waits for both of these. Either may come first.
            awaited = [at.get("relay-read-final"), at.get("local-done")]
            limits = [at.get("relay-reply-held"), at.get("relay-reply-released")]
            if None in awaited + limits or seen["reply"] == "none":
                return "the requested order did not happen"
            if not limits[0] <= min(awaited) <= max(awaited) <= limits[1]:
                return "the requested order did not happen"
            if phase.startswith("departed") and seen["reply"] != "broken":
                return "the reply did not fail as arranged"
    return None


def classify(phase, test, cases, code, stdout, stderr):
    """Returns (outcome, detail). An infra- outcome says nothing about the relay."""
    if code is None:
        return "infra-watchdog", f"still running after {WATCHDOG} s"
    if code not in (0, 101):
        return "infra-crash", f"exit code {code}"
    totals = re.findall(r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;", stdout, re.M)
    wanted = ("ok", "1", "0", "0") if code == 0 else ("FAILED", "0", "1", "0")
    if "running 1 test" not in stdout.splitlines() or f"test {test} ... " not in stdout or totals != [wanted]:
        return "infra-no-result", "the named test did not report exactly one result"
    trace = parse_trace(stderr)
    if code == 0:
        problem = check_trace(phase, cases, trace)
        return ("infra-trace", problem) if problem else ("passed", "")
    if "panicked at" not in stderr or "failed printing to" in stderr:
        return "infra-no-result", "the failure message is missing"
    if bool(trace) != bool(cases):
        return "infra-trace", "this is not the build that the phase needs"
    if test == DUPLEX:
        return ("discarded", "") if DISCARDED in stderr else ("failed", "a different panic")
    if STALLED in stderr:
        return "stalled-close", "the 1 s limit"
    if MISSED not in stderr:
        return "failed", "a different panic"
    if not cases:
        return "timeout-untraced", "the 10 s limit, in a build without a trace"
    case = "blocked" if "blocked" in trace else "resumed"
    seen = facts(trace[case])
    closed = "pending" if seen["close_us"] is None else "done"
    detail = f"{case}: local close {closed}, final packet {seen['final']}, reply {seen['reply']}"
    if case == "resumed" and closed == "done" and seen["reply"] == "broken" and not seen["reset"]:
        if seen["final"] == "read":
            return "lost-reset", detail
        if seen["final"] == "unread":
            return "lost-unread", detail
    return "timeout-other", detail


def allowed(variant, phase, outcome):
    if variant == "new" or phase == "blocked":
        return outcome == "passed"
    if phase == "duplex":
        return outcome == "discarded"
    if phase.startswith("departed"):
        return outcome == "lost-reset"
    # Scheduling decides these. A timeout without a trace is reported, not attributed.
    return outcome in ("passed", "lost-reset", "timeout-untraced")


def execute(binary, test, count, env, logs, label):
    """Starts the processes together. Files, unlike pipes, never block a writer."""
    running = []
    for number in range(1, count + 1):
        out, err = logs / f"{label}-{number}.out", logs / f"{label}-{number}.err"
        with open(out, "xb") as stdout, open(err, "xb") as stderr:
            child = subprocess.Popen(
                [str(binary), "--exact", test, "--nocapture", "--test-threads=1"],
                cwd=logs, env=env, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
            )
        running.append((number, child, time.monotonic() + WATCHDOG, out, err))
    for number, child, limit, out, err in running:
        try:
            code = child.wait(max(0.1, limit - time.monotonic()))
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
            code = None
        yield number, code, *(path.read_text(encoding="utf-8", errors="replace") for path in (out, err))


def measure(binaries, env, out, records):
    logs = out / "logs"
    logs.mkdir()
    for phase, trees, test, count, cases, extra in PHASES:
        for variant, tree in trees.items():
            label = f"{variant}-{phase}"
            for number, code, stdout, stderr in execute(binaries[tree], test, count, {**env, **extra}, logs, label):
                outcome, detail = classify(phase, test, cases, code, stdout, stderr)
                seconds = re.search(r"finished in ([\d.]+)s", stdout)
                record = {
                    "id": f"{label}-{number}", "variant": variant, "phase": phase, "tree": tree, "exit": code,
                    "outcome": outcome, "detail": detail, "allowed": allowed(variant, phase, outcome),
                    "test_seconds": float(seconds.group(1)) if seconds else None,
                    "cases": {case: facts(events) for case, events in parse_trace(stderr).items()},
                }
                records.append(record)
                line = [record["id"], f"exit={code}", outcome, detail]
                line += [f"{case}:close_us={seen['close_us']},reply={seen['reply']}" for case, seen in record["cases"].items()]
                print(" ".join(part for part in line if part), flush=True)


def summarize(records):
    outcomes = {}
    for record in records:
        row = outcomes.setdefault(record["phase"], {}).setdefault(record["variant"], {})
        row[record["outcome"]] = row.get(record["outcome"], 0) + 1

    def ids(wanted):
        return [record["id"] for record in records if wanted(record)]

    infrastructure = ids(lambda r: r["outcome"].startswith("infra-"))
    unexpected = ids(lambda r: not r["allowed"] and not r["outcome"].startswith("infra-"))
    if infrastructure or len(records) != EXPECTED_PROCESSES:
        verdict, code = "infrastructure", 3
    elif unexpected:
        verdict, code = "unexpected-test-result", 1
    else:
        verdict, code = "reproduced-before-fixed-after", 0
    blocked = {
        variant: [r["cases"]["blocked"]["close_us"] for r in records if r["variant"] == variant and "blocked" in r["cases"]]
        for variant in COMMITS
    }
    return {
        "verdict": verdict, "exit": code, "processes": len(records), "expected_processes": EXPECTED_PROCESSES,
        "infrastructure": infrastructure, "unexpected": unexpected, "outcomes": outcomes,
        "old_lost_resets": ids(lambda r: r["variant"] == "old" and r["outcome"] == "lost-reset"),
        "old_untraced_timeouts": ids(lambda r: r["variant"] == "old" and r["outcome"] == "timeout-untraced"),
        "new_resets_despite_failed_reply": ids(
            lambda r: r["variant"] == "new" and r["outcome"] == "passed"
            and r["cases"].get("resumed", {}).get("reply") == "broken"
        ),
        "timeout_seconds": [r["test_seconds"] for r in records if r["outcome"].startswith(("lost-", "timeout-"))],
        "blocked_close_us": blocked,
    }


def write_stages(path, records):
    with open(path, "w", newline="", encoding="utf-8") as sink:
        rows = csv.writer(sink, lineterminator="\n")
        rows.writerow(["id", "outcome", "case", "close_us", "final", "reply", *STAGES])
        for record in records:
            for case, seen in record["cases"].items():
                rows.writerow([record["id"], record["outcome"], case, seen["close_us"], seen["final"], seen["reply"],
                               *(seen["stages"].get(stage) for stage in STAGES)])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", default="https://github.com/rcanoff/tailcat-rust.git", help="URL or absolute path")
    parser.add_argument("--work", required=True, help="new directory for sources and builds")
    parser.add_argument("--out", required=True, help="new directory for the evidence")
    parser.add_argument("--jobs", type=int, default=2, help="cargo build jobs")
    args = parser.parse_args()
    os.umask(0o077)
    work, out = (pathlib.Path(os.path.abspath(path)) for path in (args.work, args.out))
    # Existing directories are refused, so a second attempt cannot replace the first.
    for path in (work, out, work / "tmp"):
        path.mkdir(parents=True)
    unwanted = {"ORDER84", "CASE84", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER",
                "RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_TARGET", "RUST_TEST_THREADS"}
    env = {key: value for key, value in os.environ.items() if key.upper() not in unwanted}
    env.update({key: str(work / "tmp") for key in ("TMPDIR", "TMP", "TEMP")})
    env.update(CARGO_HOME=str(work / "cargo-home"), CARGO_TARGET_DIR=str(work / "target"),
               CARGO_INCREMENTAL="0", CARGO_TERM_COLOR="never")
    results = {
        "schema": 1, "issue": 84, "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "platform": {
            "system": platform.system(), "version": platform.version(), "machine": platform.machine(),
            "cpus": os.cpu_count(), "python": platform.python_version(),
            "runner_image": os.environ.get("ImageOS"), "runner_image_version": os.environ.get("ImageVersion"),
        },
        "runner_sha256": hashlib.sha256(reviewed(pathlib.Path(__file__).name)).hexdigest(),
        "patch_sha256": dict(PATCHES.values()), "runs": [],
    }
    try:
        results["platform"]["git"] = run(["git", "--version"], work / "git.log").strip()
        results["trees"] = prepare(args.repo, work)
        results["rustc"], results["test_binaries"], binaries = build(work, env, args.jobs)
        measure(binaries, env, out, results["runs"])
        write_stages(out / "stages.csv", results["runs"])
        results["summary"] = summarize(results["runs"])
    except (Infrastructure, OSError) as error:
        reason = error.strerror if isinstance(error, OSError) else str(error)
        results["summary"] = {"verdict": "infrastructure", "exit": 3, "error": reason}
    results["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(out / "results.json", "w", newline="\n", encoding="utf-8") as sink:
        json.dump(results, sink, indent=1)
        sink.write("\n")
    print("VERDICT84 " + json.dumps(results["summary"]), flush=True)
    return results["summary"]["exit"]


if __name__ == "__main__":
    try:
        status = main()
    except Exception:
        # Python's own exit code for a traceback is 1, which means a test result here.
        traceback.print_exc()
        status = 3
    sys.exit(status)
