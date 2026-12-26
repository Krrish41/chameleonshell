"""
Static baseline: a table of fixed answers without any state.

This is the simplest possible decoy and serves as the lower bound in the comparisons. It is
not a model of Cowrie or of any other product; the comparison with Cowrie is measured against
the real software over SSH (see DOCUMENTATION.md, section "Benchmarks").
"""
import time
from typing import Any, Dict

ANSWERS = {
    "uname -a": "Linux svr04 3.2.0-4-amd64 #1 SMP Debian 3.2.68-1+deb7u1 x86_64 GNU/Linux\n",
    "uname": "Linux\n",
    "whoami": "root\n",
    "id": "uid=0(root) gid=0(root) groups=0(root)\n",
    "pwd": "/root\n",
    "hostname": "svr04\n",
    "uptime": " 14:22:01 up 12 days,  3:14,  1 user,  load average: 0.00, 0.01, 0.05\n",
    "date": "Mon Oct 12 14:22:01 UTC 2020\n",
    "ls": "Desktop  Downloads  test.txt\n",
    "ps": "  PID TTY          TIME CMD\n 1042 pts/0    00:00:00 bash\n 1101 pts/0    00:00:00 ps\n",
    "ps aux": "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\nroot         1  0.0  0.1  24128  1892 ?        Ss   Oct12   0:01 /sbin/init\nroot       412  0.0  0.1  45124  2104 ?        Ss   Oct12   0:00 /usr/sbin/sshd -D\n",
    "cat /proc/cpuinfo": "processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 45\nmodel name\t: Intel(R) Xeon(R) CPU E5-2620 0 @ 2.00GHz\n",
    "cat /proc/meminfo": "MemTotal:        2052444 kB\nMemFree:          124580 kB\nBuffers:           24580 kB\nCached:           845820 kB\n",
    "cat /proc/uptime": "1048441.12 1046210.55\n",
}
SILENT = ("touch", "mkdir", "cd", "chmod", "rm", "echo", "export", "unset", "history", "wget", "curl")


class StaticBaseline:
    """Answers from the table; accepts file commands without remembering them."""

    prompt = "root@svr04:~# "

    def process_command(self, line: str) -> Dict[str, Any]:
        started = time.perf_counter()
        text = line.strip()
        first = text.split()[0] if text else ""
        stdout, stderr, code = ANSWERS.get(text, ""), "", 0
        if text and text not in ANSWERS:
            if first in ("ls",):
                stdout = ANSWERS["ls"]
            elif first == "cat":
                stderr, code = f"cat: {text.split()[-1]}: No such file or directory\n", 1
            elif first not in SILENT and first != "exit":
                stderr, code = f"bash: {first}: command not found\n", 127
        return {"command": line, "stdout": stdout, "stderr": stderr, "terminal": stdout + stderr, "exit_code": code, "latency_ms": round((time.perf_counter() - started) * 1000.0, 3),
                "path_taken": "static_table", "engine": "static", "cwd": "/root", "user": "root", "prompt": self.prompt, "incomplete": False, "interrupted": False, "session_ended": first == "exit", "simulated_seconds": 0.0, "indicators": []}
