"""
The labelled commands for the classifier: the Linux tests of Atomic Red Team.

Atomic Red Team (Red Canary, MIT licence) is a public collection of small attack tests. Each one is
a shell script with its ATT&CK technique. The file is downloaded at a fixed commit, checked against
its SHA-256 and kept in data/, so no attack script is part of this repository.

The tests are split in two halves by the hash of their id. The signatures were written with the
development half in view. The held-out half was not looked at: only its score says how well the
classifier does on commands it does not know.
"""
import collections
import hashlib
import json
import re
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List

from backend.deception_engine import HoneypotSession
from backend.mitre_classifier.sequence_profiler import classify, severity
from backend.telemetry_sandbox.benchmark_evaluator import percentile

COMMIT = "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6"
URL = f"https://raw.githubusercontent.com/redcanaryco/atomic-red-team/{COMMIT}/atomics/Indexes/linux-index.yaml"
SHA256 = "4848189d53fda69640fc79819fa24b243463affcb0df7ed3db79ab305ec7a6d8"
ORDINARY = Path(__file__).with_name("ordinary_commands.txt")

# The collection already uses ids of a later ATT&CK version. The classifier speaks version 16.
RENAMED = {"T1685": "T1562.001", "T1685.001": "T1562.001", "T1685.002": "T1562.008", "T1685.004": "T1562.012", "T1685.006": "T1070.002", "T1686": "T1562.004", "T1690": "T1562.003", "T1546.018": "T1546", "T1569.003": "T1569"}
TACTICS = {"stealth": "defense-evasion", "defense-impairment": "defense-evasion"}


def load(folder: Path) -> List[Dict[str, Any]]:
    """The tests as {id, technique, tactics, command, half}. Downloads the collection once."""
    source, ready = folder / "atomic-red-team-linux.yaml", folder / "atomic-red-team-linux.json"
    if ready.exists():
        return json.loads(ready.read_text(encoding="utf-8"))
    if not source.exists():
        folder.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(URL, timeout=120) as answer:
            source.write_bytes(answer.read())
    if hashlib.sha256(source.read_bytes()).hexdigest() != SHA256:
        raise RuntimeError(f"{source} is not the expected file. Delete it and try again.")
    import yaml
    tests: Dict[str, Dict[str, Any]] = {}
    for tactic, techniques in yaml.load(source.read_text(encoding="utf-8"), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)).items():
        for technique, entry in techniques.items():
            for test in entry.get("atomic_tests") or []:
                executor = test.get("executor") or {}
                if executor.get("name") not in ("sh", "bash") or "linux" not in test.get("supported_platforms", []):
                    continue
                values = {key: str((value or {}).get("default", "")) for key, value in (test.get("input_arguments") or {}).items()}
                command = executor.get("command") or ""
                for _ in range(3):
                    command = re.sub(r"#\{(\w+)\}", lambda m: values.get(m.group(1), ""), command)
                key = test.get("auto_generated_guid") or hashlib.sha1((technique + test["name"]).encode()).hexdigest()
                row = tests.setdefault(key, {"id": key, "technique": RENAMED.get(technique, technique), "tactics": [], "command": command.replace("PathToAtomicsFolder", "/tmp/atomics").strip(),
                                             "half": "development" if int(hashlib.sha256(key.encode()).hexdigest(), 16) % 2 == 0 else "held_out"})
                name = TACTICS.get(tactic, tactic)
                if name not in row["tactics"]:
                    row["tactics"].append(name)
    rows = sorted(tests.values(), key=lambda row: (row["technique"], row["id"]))
    ready.write_text(json.dumps(rows), encoding="utf-8")
    return rows


def _share(count: int, total: int) -> float:
    return round(100.0 * count / total, 1)


def score(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """How often the label of a script is among the techniques found, and how often it is the first one."""
    hits: Dict[str, int] = collections.Counter()
    found, spent = 0, []
    for row in rows:
        started = time.perf_counter()
        got = classify(row["command"])
        spent.append((time.perf_counter() - started) * 1000)
        ids = [match["technique_id"] for match in got["matches"]]
        names = {match["tactic_name"].lower().replace(" ", "-") for match in got["matches"]}
        first = got["primary"]
        parent = row["technique"].partition(".")[0]
        found += len(ids)
        hits["technique"] += row["technique"] in ids
        hits["parent_technique"] += parent in {i.partition(".")[0] for i in ids}
        hits["tactic"] += bool(set(row["tactics"]) & names)
        hits["first_technique"] += bool(ids) and first["technique_id"] == row["technique"]
        hits["first_tactic"] += first["tactic_name"].lower().replace(" ", "-") in row["tactics"]
    total = len(rows)
    return {"scripts": total, "techniques": len({row["technique"] for row in rows}), **{name: _share(hits[name], total) for name in ("technique", "parent_technique", "tactic", "first_technique", "first_tactic")},
            "found_per_script": round(found / total, 2), "ms_p50": round(percentile(spent, 0.5), 2), "ms_p95": round(percentile(spent, 0.95), 2)}


def ordinary() -> Dict[str, Any]:
    """Ordinary administration work: how much of it is rated HIGH or CRITICAL."""
    lines = [line.rstrip("\n") for line in ORDINARY.read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]
    loud = [line for line in lines if severity(classify(line)["primary"]["weight"]) in ("HIGH", "CRITICAL")]
    return {"commands": len(lines), "rated_high": len(loud), "which": loud}


def survive(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Runs every script in the shell, each on a new host. Counts internal errors: there must be none."""
    faults, unfinished, spent = 0, 0, []
    for row in rows:
        session = HoneypotSession(row["id"], interactive=False)
        started = time.perf_counter()
        result = session.execute(row["command"])
        spent.append((time.perf_counter() - started) * 1000)
        unfinished += result.interrupted or result.incomplete
        faults += len(session.faults)
    return {"scripts": len(rows), "internal_errors": faults, "unfinished": unfinished, "ms_p50": round(percentile(spent, 0.5), 2), "ms_p95": round(percentile(spent, 0.95), 2), "ms_max": round(max(spent), 1)}
