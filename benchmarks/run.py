"""
Takes every measurement of this project and writes benchmarks/results.json.

    python -m benchmarks.run            everything (needs Docker, asyncssh, pyyaml and one download)
    python -m benchmarks.run --check    the parts without Docker, compared with the stored results
    python -m benchmarks.run --hosts cowrie ubuntu    only these hosts, printed and not stored
    python -m benchmarks.run --shells   only the comparison with the real bash and dash (needs Docker)

The web pages and the documentation take their numbers from results.json (scripts/build_pages.py),
so a number on the site is always one that this file has measured.
"""
import argparse
import datetime
import json
import platform
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

from backend.config import DATA_DIR, PLATFORM_VERSION, RESULTS_FILE
from backend.telemetry_sandbox.attack_botnet_simulator import ATTACK_CAMPAIGNS, campaign_steps
from backend.telemetry_sandbox.benchmark_evaluator import SCENARIOS, BenchmarkEvaluator, EngineTarget, Probe, StaticTarget, accepts, play_scenario, summary

from . import attack_dataset, shell_compare

ROUND_TRIPS = ["pwd", "whoami", "id", "uname -a", "ls -la /", "cat /etc/passwd"]
REPEAT = 40


def general(probe: Probe) -> bool:
    """Probes that any Linux host can answer. The others need the cloud services of the decoy."""
    return probe.needs != "cloud"


def shorten_keys(text: str) -> str:
    """The recordings show decoy keys. They open nothing, but a secret scanner cannot know that."""
    return re.sub(r'((?:SecretAccessKey|Token)" : "[^"]{6})[^"]+', r"\1...", re.sub(r"\b(A[KS]IA[A-Z0-9]{4})[A-Z0-9]{12}\b", r"\1...", text))


def processor() -> str:
    if platform.system() == "Windows":
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
            return winreg.QueryValueEx(key, "ProcessorNameString")[0].strip()
    match = re.search(r"model name\s*:\s*(.+)", Path("/proc/cpuinfo").read_text()) if Path("/proc/cpuinfo").exists() else None
    return match.group(1) if match else platform.machine()


def round_trips(target: Any) -> Dict[str, Any]:
    """Time from the Enter key to the next prompt, seen by the client."""
    spent: List[float] = []
    for _ in range(REPEAT):
        for command in ROUND_TRIPS:
            target.run(command)
            spent.append(target.milliseconds)
    return summary(spent)


def fair_steps(login: Any) -> Dict[str, Any]:
    """The control runs every campaign to its end. Each step it fails has to be one that needs a cloud account."""
    passed = total = 0
    failed = []
    for key in ATTACK_CAMPAIGNS:
        target = login()
        for command, expected in campaign_steps(key):
            total += 1
            try:
                answer = target.run(command).strip("\r\n")
            except TimeoutError as problem:
                answer = str(problem)
            if accepts(expected, answer):
                passed += 1
            else:
                failed.append(f"{key}: {command[:90]}")
        target.close()
    return {"passed": passed, "total": total, "failed": failed}


def measure_hosts(names: List[str]) -> Dict[str, Any]:
    from .hosts import DOCUMENTED, TYPED, Hosts
    results: Dict[str, Any] = {}
    with Hosts(names) as hosts:
        for name in names:
            open_logins: List[Any] = []

            def login() -> Any:
                while open_logins:
                    open_logins.pop().close()
                open_logins.append(hosts.login(name))
                return open_logins[-1]

            print(f"[....] {name}: consistency", flush=True)
            entry: Dict[str, Any] = {"consistency": BenchmarkEvaluator.consistency(login, general)}
            if name == "cowrie":
                entry["version"] = hosts.version(name)
            if name == "chameleonshell":
                entry["cloud"] = BenchmarkEvaluator.consistency(login, lambda probe: not general(probe))
            print(f"[....] {name}: campaigns", flush=True)
            if name == "ubuntu":
                entry["campaign_checks"] = fair_steps(login)
            else:
                entry["replay"] = BenchmarkEvaluator.replay(login)
            entry["round_trip"] = {"unit": "ms", "commands": ROUND_TRIPS, **round_trips(login())}
            entry["scenarios"] = {key: play_scenario(key, login()) for key in SCENARIOS}
            for step in (step for steps in entry["scenarios"].values() for step in steps):
                step["output"] = shorten_keys(step["output"].replace(TYPED, DOCUMENTED))
            results[name] = entry
            print(f"[OK]   {name}: {json.dumps(entry)[:1500]}", flush=True)
            while open_logins:
                open_logins.pop().close()
    return results


def measure_engine(rounds: int = 20) -> Dict[str, Any]:
    return {"static": {"consistency": BenchmarkEvaluator.consistency(StaticTarget, general), "replay": BenchmarkEvaluator.replay(StaticTarget)},
            "in_process": {"consistency": BenchmarkEvaluator.consistency(EngineTarget), "replay": BenchmarkEvaluator.replay(EngineTarget)}, "engine": BenchmarkEvaluator.engine(rounds)}


def measure_classifier() -> Dict[str, Any]:
    rows = attack_dataset.load(DATA_DIR)
    halves = {half: [row for row in rows if row["half"] == half] for half in ("development", "held_out")}
    return {"dataset": "Atomic Red Team, Linux", "commit": attack_dataset.COMMIT, **{half: attack_dataset.score(tests) for half, tests in halves.items()}, "ordinary": attack_dataset.ordinary(), "robustness": attack_dataset.survive(rows)}


def check() -> int:
    """For continuous integration: the engine still answers every probe and campaign, and the stored numbers fit the code."""
    stored = json.loads(RESULTS_FILE.read_text(encoding="utf-8"))
    now = measure_engine(rounds=2)
    problems = []
    inside = now["in_process"]
    if inside["consistency"]["failed"]:
        problems.append(f"probes failed: {inside['consistency']['failed']}")
    if inside["replay"]["completed"] != len(ATTACK_CAMPAIGNS):
        problems.append(f"campaigns stopped: {inside['replay']['campaigns']}")
    for part in ("static", "in_process"):
        if now[part]["consistency"] != stored[part]["consistency"] or now[part]["replay"] != stored[part]["replay"]:
            problems.append(f"{part}: the stored results are older than the code")
    if now["engine"]["rules_written"] != stored["engine"]["rules_written"]:
        problems.append("the number of rules differs from the stored results")
    ordinary = attack_dataset.ordinary()
    if ordinary != stored["classifier"]["ordinary"]:
        problems.append(f"ordinary commands: {ordinary}")
    shells = shell_compare.compare(show=True)
    if shells != stored["shells"]:
        problems.append(f"scripts whose answer differs from the real shells: {shells['different']}")
    for problem in problems:
        print("[FAIL]", problem)
    if not problems:
        print(f"[OK]   {inside['consistency']['passed']} probes, {inside['replay']['steps_passed']} campaign steps, {shells['same']} of {shells['scripts']} shell scripts, engine p50 {now['engine']['shell']['p50']} ms")
    return 1 if problems else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--shells", action="store_true")
    parser.add_argument("--hosts", nargs="+", choices=["chameleonshell", "cowrie", "ubuntu"])
    options = parser.parse_args()
    if options.check:
        return check()
    if options.shells:
        shell_compare.record()
        print(json.dumps(shell_compare.compare(show=True)))
        return 0
    if options.hosts:
        print(json.dumps(measure_hosts(options.hosts), indent=1))
        return 0
    from . import rule_check
    results: Dict[str, Any] = {"made": datetime.date.today().isoformat(), "version": PLATFORM_VERSION, "machine": {"processor": processor(), "python": platform.python_version(), "system": f"{platform.system()} {platform.release()}"}}
    results.update(measure_engine())
    shell_compare.record()
    results["shells"] = shell_compare.compare()
    results["classifier"] = measure_classifier()
    results["rules"] = rule_check.check(DATA_DIR / "rule-check", attack_dataset.load(DATA_DIR))
    print(f"[OK]   rules: {json.dumps(results['rules'])}", flush=True)
    results["hosts"] = measure_hosts(["chameleonshell", "cowrie", "ubuntu"])
    RESULTS_FILE.write_text(json.dumps(results, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"[OK]   {RESULTS_FILE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
