"""
The hosts of the comparison, in Docker, and the SSH client that types on them.

All of them stand in one Docker network. The campaigns download from 203.0.113.4, an address that
is reserved for documentation. Cowrie really downloads, but refuses such addresses on purpose. So
the client types 192.88.99.x instead, for every host: a public range that is retired (RFC 7526),
where a web server of this benchmark answers. Every SSH port is bound to 127.0.0.1 and every
container is removed at the end.
"""
import asyncio
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import asyncssh

ROOT = Path(__file__).resolve().parent.parent
NETWORK = "chameleonshell-benchmark"
DOCUMENTED, TYPED = "203.0.113.", "192.88.99."
SUBNET = TYPED + "0/24"
CONTROL_IMAGE = "chameleonshell-benchmark-control"
ENGINE_IMAGE = "chameleonshell"
COWRIE_IMAGE = "cowrie/cowrie@sha256:fc0be12a90824fbda8d0b943a1402f23f75c001371b71b4021d7eef5fdbdddb6"       # 3.1.13
OUTSIDE = [TYPED + "112/24", TYPED + "172/24"]              # more addresses of the attacker, on the container of the web server

# name: image, port in the container, user, password, more arguments for docker run
HOSTS: Dict[str, Any] = {
    "chameleonshell": (ENGINE_IMAGE, 2222, "ubuntu", "benchmark", ["-e", "SSH_MAX_PER_ADDRESS=200", "-e", "SSH_MAX_CONNECTIONS=200"], ["python", "-m", "backend.deception_engine.ssh_honeypot_server"]),
    "cowrie": (COWRIE_IMAGE, 2222, "root", "benchmark", [], []),
    "ubuntu": (CONTROL_IMAGE, 22, "ubuntu", "benchmark", ["--cap-add", "NET_ADMIN"], []),
}

ESCAPES = re.compile(r"\x1b\[\?2004[hl]\r?|\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][A-Z0-9]|\x1b[=>]")
PROMPT = r"(?:root|ubuntu)@%s:[^\n]*[#$] ?$"


def docker(*arguments: str, check: bool = True) -> str:
    done = subprocess.run(["docker", *arguments], capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and done.returncode:
        raise RuntimeError(f"docker {' '.join(arguments[:3])}: {done.stderr.strip()[-400:]}")
    return done.stdout.strip()


class Hosts:
    """with Hosts() as hosts: hosts.login("cowrie")"""

    def __init__(self, names: Optional[List[str]] = None):
        self.names = names or list(HOSTS)
        self.ports: Dict[str, int] = {}

    def __enter__(self) -> "Hosts":
        self.close()
        docker("build", "-q", "-t", CONTROL_IMAGE, str(ROOT / "benchmarks" / "control"))
        if "chameleonshell" in self.names:
            docker("build", "-q", "-t", ENGINE_IMAGE, str(ROOT))
        docker("network", "create", "--subnet", SUBNET, NETWORK)
        serve = "".join(f"ip addr add {address} dev eth0; " for address in OUTSIDE) + "cd /srv && exec python3 -m http.server 80"
        docker("run", "-d", "--rm", "--name", "cs-bench-outside", "--network", NETWORK, "--ip", TYPED + "4", "--cap-add", "NET_ADMIN", CONTROL_IMAGE, "sh", "-c", serve)
        for name in self.names:
            image, port, _, _, options, command = HOSTS[name]
            docker("run", "-d", "--rm", "--name", f"cs-bench-{name}", "--network", NETWORK, "-p", f"127.0.0.1::{port}", *options, image, *command)
            self.ports[name] = int(docker("port", f"cs-bench-{name}", str(port)).splitlines()[0].rpartition(":")[2])
        for name in self.names:
            self._wait(name)
        return self

    def _wait(self, name: str) -> None:
        for _ in range(60):
            try:
                self.login(name).close()
                return
            except (OSError, asyncssh.Error, TimeoutError):
                time.sleep(1)
        raise RuntimeError(f"{name} does not answer: {docker('logs', '--tail', '5', f'cs-bench-{name}', check=False)}")

    @staticmethod
    def version(name: str) -> str:
        """The version that the makers of an image wrote on it."""
        return docker("inspect", HOSTS[name][0], "--format", '{{index .Config.Labels "org.opencontainers.image.version"}}').lstrip("v")

    def login(self, name: str) -> "SSHTarget":
        return SSHTarget(self.ports[name], HOSTS[name][2], HOSTS[name][3])

    def close(self) -> None:
        for name in [*HOSTS, "outside"]:
            docker("rm", "-f", f"cs-bench-{name}", check=False)
        docker("network", "rm", NETWORK, check=False)

    def __exit__(self, *_: Any) -> None:
        self.close()


class SSHTarget:
    """One interactive login. run() types a line and returns what the terminal shows up to the next prompt."""

    _loop: Optional[asyncio.AbstractEventLoop] = None

    def __init__(self, port: int, user: str, password: str, patience: float = 15.0):
        if SSHTarget._loop is None:
            SSHTarget._loop = asyncio.new_event_loop()
            threading.Thread(target=SSHTarget._loop.run_forever, daemon=True).start()
        self.patience, self.partial, self.milliseconds, self.stuck = patience, "", 0.0, False
        self._wait_for(self._open(port, user, password), 30)

    def _wait_for(self, work: Any, seconds: float) -> Any:
        return asyncio.run_coroutine_threadsafe(asyncio.wait_for(work, seconds), SSHTarget._loop).result()

    async def _open(self, port: int, user: str, password: str) -> None:
        self.connection = await asyncssh.connect("127.0.0.1", port, username=user, password=password, known_hosts=None, client_keys=None, agent_path=None, config=None)
        self.shell = await self.connection.create_process(term_type="xterm-256color", term_size=(500, 50), encoding="utf-8", errors="replace")
        self.prompt = re.compile(PROMPT % r"[\w.-]+")
        first = self.prompt.search(await self._until_prompt())
        self.prompt = re.compile(PROMPT % re.escape(first.group(0).partition("@")[2].partition(":")[0]))

    async def _until_prompt(self) -> str:
        raw = ""
        while True:
            piece = await self.shell.stdout.read(65536)
            if not piece:
                raise TimeoutError("the host closed the connection")
            raw += piece
            text = ESCAPES.sub("", raw).replace("\r\n", "\n")
            self.partial = text
            if self.prompt.search(text[-400:]):
                return text

    async def _type(self, command: str) -> str:
        self.shell.stdin.write(command.replace("\n", "\r") + "\r")
        started = time.perf_counter()
        text = await asyncio.wait_for(self._until_prompt(), self.patience)
        self.milliseconds = (time.perf_counter() - started) * 1000
        return text

    async def _interrupt(self) -> None:
        self.shell.stdin.write("\x03")
        await asyncio.wait_for(self._until_prompt(), 4)

    def run(self, command: str) -> str:
        if self.stuck:
            raise TimeoutError("")
        command = command.replace(DOCUMENTED, TYPED)
        started = time.perf_counter()
        try:
            text = self._wait_for(self._type(command), self.patience + 5)
        except (asyncio.TimeoutError, TimeoutError, OSError, asyncssh.Error):
            self.milliseconds, partial = (time.perf_counter() - started) * 1000, self._answer(self.partial, command)
            try:
                self._wait_for(self._interrupt(), 6)
            except (asyncio.TimeoutError, TimeoutError, OSError, asyncssh.Error):
                self.stuck = True
            raise TimeoutError(partial)
        return self._answer(text, command)

    def _answer(self, text: str, command: str) -> str:
        """Without the echo of the terminal and without the next prompt, which may follow in the same line."""
        lines = self.prompt.sub("", text).split("\n")
        for typed in command.split("\n"):
            if len(lines) > 1 and lines[0].rstrip("\r").endswith(typed):
                lines.pop(0)
        return "\n".join(lines)

    def close(self) -> None:
        async def leave() -> None:
            self.connection.close()
            await self.connection.wait_closed()
        try:
            self._wait_for(leave(), 5)
        except (asyncio.TimeoutError, TimeoutError, OSError, asyncssh.Error):
            pass
