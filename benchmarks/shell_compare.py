"""
Compares the emulated shells with the real ones.

The scripts of shell_cases.txt are run by bash 5.1 and dash 0.5.11 in an Ubuntu 22.04 container and
by the engine. Output, error text and exit code have to be the same; only measured times may differ.
A line "### name" starts a script that runs as a file under bash, "### name [sh]" one for sh, and
"### name [c]" one for bash -c.

This file runs on both sides. In the container, python3 shell_compare.py prints the answers of the
real shells. On the outside, record() stores them in shell_answers.json and compare() uses them.
"""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

FOLDER = Path(__file__).resolve().parent
ANSWERS = FOLDER / "shell_answers.json"
ENVIRONMENT = {"HOME": "/home/ubuntu", "USER": "ubuntu", "LOGNAME": "ubuntu", "SHELL": "/bin/bash", "LANG": "C.UTF-8", "TERM": "xterm-256color",
               "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin"}


def cases():
    """(name, kind, script) of every case."""
    for block in re.split(r"^### ", (FOLDER / "shell_cases.txt").read_text(encoding="utf-8"), flags=re.M)[1:]:
        head, _, script = block.partition("\n")
        name, _, kind = head.strip().partition(" ")
        yield name, kind.strip("[]"), script


def real_shells():
    """The answers of the shells of this machine, for the container."""
    answers, folder = {}, Path("/tmp/w")
    for name, kind, script in cases():
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir()
        (folder / "t.sh").write_text(script, encoding="utf-8", newline="")
        (folder / "t.sh").chmod(0o644)
        program = {"": ["bash", "t.sh"], "c": ["bash", "-c", script.rstrip("\n"), "bash"], "sh": ["sh", "t.sh"]}[kind]
        try:
            done = subprocess.run(program + ["one", "two words", "three"], cwd=folder, env=ENVIRONMENT, stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
            answers[name] = [done.stdout.decode("utf-8", "replace"), done.stderr.decode("utf-8", "replace"), done.returncode]
        except subprocess.TimeoutExpired:
            answers[name] = ["", "no answer within 10 seconds", -1]
    return answers


def record():
    """Asks the real shells again. Needs Docker."""
    from .hosts import CONTROL_IMAGE, docker
    docker("build", "-q", "-t", CONTROL_IMAGE, str(FOLDER / "control"))
    text = docker("run", "--rm", "--init", "--network", "none", "-u", "ubuntu", "-v", f"{FOLDER}:/benchmarks:ro", CONTROL_IMAGE, "python3", "/benchmarks/shell_compare.py")
    ANSWERS.write_text(json.dumps(json.loads(text), indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def engine(kind, script):
    """The answer of the engine, on a new host."""
    from backend.deception_engine.shell_runtime import Shell
    from backend.deception_engine.vst_state_tree import VSTStateTree
    tree = VSTStateTree()
    shell = Shell(tree, interactive=False)
    shell.run("mkdir /tmp/w; cd /tmp/w")
    tree.write_file("/tmp/w/t.sh", script)
    program = {"": "bash t.sh", "sh": "sh t.sh", "c": "bash -c '" + script.rstrip("\n").replace("'", "'\\''") + "' bash"}[kind]
    result = shell.run(program + " one 'two words' three < /dev/null")
    return [result.stdout, result.stderr + ("interrupted" if result.interrupted else ""), result.exit_code]


def compare(show=False, only=()):
    """How many scripts give the same answer. show: print what differs."""
    import backend.deception_engine  # noqa: F401  (loads all commands)
    answers, different, count = json.loads(ANSWERS.read_text(encoding="utf-8")), [], 0
    for name, kind, script in cases():
        if only and name not in only:
            continue
        count += 1
        mine, want = ([re.sub(r"\d+m\d+\.\d{3}s", "0m0.000s", part) if isinstance(part, str) else part for part in answer] for answer in (engine(kind, script), answers[name]))
        if mine == want:
            continue
        different.append(name)
        for label, a, b in zip(("output", "errors", "code"), mine, want) if show else ():
            if a != b:
                print(f"{name}, {label}\n    engine {a!r}\n    real   {b!r}")
    return {"scripts": count, "same": count - len(different), "different": different}


if __name__ == "__main__":
    os.umask(0o022)
    json.dump(real_shells(), sys.stdout)
