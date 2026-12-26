"""
SSH listener: puts the deception engine behind a real SSH server.

    python -m backend.deception_engine.ssh_honeypot_server

Interactive shells, single commands, SFTP and SCP all work on the emulated machine. Every
source address has its own machine, which is still there when the visitor comes back. Port
forwarding is always refused: nothing a visitor does leaves this process. Credentials, commands,
techniques and rules go to data/events-<date>.jsonl, terminals to data/casts/*.cast.
"""
import asyncio
import hashlib
import json
import logging
import os
import secrets
import stat
import time
import zlib
from collections import OrderedDict
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Optional, Set, Tuple

import asyncssh

from .. import config
from ..mitre_classifier import ActiveDefenseRuleSynthesizer, MITRESequenceProfiler, RuleStore
from ..telemetry_sandbox.session_recorder import SessionRecorder
from .fast_path_router import HoneypotSession
from .llm_slow_path import LLMSlowPathEngine
from .shell_runtime import COMMANDS, Result
from .vst_state_tree import HostProfile, SizedText, VFSError, VNode, VSTStateTree, printable, to_bytes, to_text

VERSION = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"
# The offers of that OpenSSH release in its order, as far as the SSH library knows them.
KEY_EXCHANGES = ["curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256"]
CIPHERS = ["chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"]
MACS = ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha1-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"]
MAX_UPLOAD = 8 * 1024 * 1024
MAX_PAUSE = 600.0


class EventLog:
    """One JSON object per line and one file per day."""

    def __init__(self, folder: Path):
        self.folder = folder
        folder.mkdir(parents=True, exist_ok=True)

    def write(self, event: str, session: str, **fields: Any) -> None:
        now = time.time()
        line = json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)), "event": event, "session": session, **fields}, ensure_ascii=False)
        with open(self.folder / time.strftime("events-%Y-%m-%d.jsonl", time.gmtime(now)), "a", encoding="utf-8", newline="\n") as handle:
            handle.write(line + "\n")


class Machines:
    """One emulated machine for each source address."""

    def __init__(self, profile: HostProfile, limit: int = 500, keep: float = 86400.0):
        self.profile, self.limit, self.keep = profile, limit, keep
        self.slow_path = LLMSlowPathEngine(config.LLM_PROVIDER)
        self.known: "OrderedDict[str, Tuple[VSTStateTree, float, asyncio.Lock]]" = OrderedDict()

    def session(self, session_id: str, address: str, user: str, port: int, interactive: bool) -> Tuple[HoneypotSession, asyncio.Lock]:
        now = time.time()
        while self.known and (len(self.known) >= self.limit or now - next(iter(self.known.values()))[1] > self.keep):
            self.known.popitem(last=False)
        machine, _, lock = self.known.pop(address, (None, 0.0, asyncio.Lock()))
        session = HoneypotSession(session_id, address, self.profile, self.slow_path, interactive=interactive, user=user, machine=machine, client_port=port)
        self.known[address] = (machine or session.vst, now, lock)
        return session, lock


class LoginPolicy:
    """Decides which passwords work.

    An address gets in with its first, second or third password, which one depends on the
    address. A pair that has worked keeps working, and no other password then opens that account.
    """

    def __init__(self, seed: str):
        self.seed = seed
        self.accepted: Dict[Tuple[str, str], str] = {}
        self.tries: Dict[str, int] = {}

    def check(self, address: str, user: str, password: str) -> bool:
        if (address, user) in self.accepted:
            return self.accepted[address, user] == password
        if len(self.tries) > 20000:
            self.tries.clear()
        self.tries[address] = self.tries.get(address, 0) + 1
        needed = 1 if address in ("127.0.0.1", "::1") else 1 + zlib.crc32(f"{self.seed}|{address}".encode()) % 3
        if not password or not user or not user.replace("-", "").replace("_", "").replace(".", "").isalnum() or self.tries[address] < needed:
            return False
        if len(self.accepted) > 20000:
            self.accepted.clear()
        self.accepted[address, user] = password
        return True


class Connection(asyncssh.SSHServer):
    """One TCP connection: authentication and the refusal of tunnels."""

    def __init__(self, honeypot: "SSHHoneypot"):
        self.honeypot = honeypot
        self.id = secrets.token_hex(6)
        self.address, self.port, self.user = "", 0, ""
        self.profiler = MITRESequenceProfiler()

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self.conn = conn
        conn.set_extra_info(honeypot=self)
        self.address, self.port = conn.get_extra_info("peername")[:2]
        self.address = self.address.removeprefix("::ffff:")
        open_now = self.honeypot.connections
        if len(open_now) >= config.SSH_MAX_CONNECTIONS or sum(c.address == self.address for c in open_now) >= config.SSH_MAX_PER_ADDRESS:
            conn.abort()
            return
        open_now.add(self)
        self.honeypot.log.write("connect", self.id, address=self.address, port=self.port)

    def connection_lost(self, exc: Optional[Exception]) -> None:
        if self in self.honeypot.connections:
            self.honeypot.connections.discard(self)
            self.honeypot.log.write("disconnect", self.id, address=self.address, risk=self.profiler.peak_risk_score)

    def begin_auth(self, username: str) -> bool:
        self.user = username[:32]
        return True

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        good = self.honeypot.policy.check(self.address, username, password)
        self.honeypot.log.write("login", self.id, address=self.address, user=printable(username), password=printable(password[:200]), accepted=good, client=self.conn.get_extra_info("client_version", ""))
        return good

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        self.honeypot.log.write("key", self.id, address=self.address, user=printable(username), fingerprint=key.get_fingerprint())
        return False

    def connection_requested(self, dest_host: str, dest_port: int, orig_host: str, orig_port: int) -> bool:
        self.honeypot.log.write("tunnel", self.id, address=self.address, target=f"{printable(dest_host)}:{dest_port}", allowed=False)
        return False

    def server_requested(self, listen_host: str, listen_port: int) -> bool:
        self.honeypot.log.write("tunnel", self.id, address=self.address, target=f"listen {printable(listen_host)}:{listen_port}", allowed=False)
        return False


class Terminal:
    """Runs the shell of one visitor on an SSH channel."""

    def __init__(self, honeypot: "SSHHoneypot", process: asyncssh.SSHServerProcess, connection: Connection):
        self.honeypot, self.process, self.connection = honeypot, process, connection
        self.with_terminal = process.term_type is not None
        interactive = self.with_terminal and not process.command
        self.session, self.lock = honeypot.machines.session(connection.id, connection.address, connection.user, connection.port, interactive)
        width, height = (process.term_size[:2] if self.with_terminal else (0, 0))
        self.recorder = SessionRecorder(f"{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}-{connection.id}", f"{connection.user} from {connection.address}", width or 80, height or 24, str(honeypot.casts))
        self.events: "asyncio.Queue[Tuple[str, str]]" = asyncio.Queue(maxsize=2000)
        self.stop = asyncio.Event()                 # Ctrl-C, or the end of the input
        self.running = False                        # a command is waiting, so Ctrl-C belongs to it

    def write(self, text: str, fd: int = 1) -> None:
        self.recorder.record_output(text.replace("\n", "\r\n") if self.with_terminal else text)
        (self.process.stderr if fd == 2 and not self.with_terminal else self.process.stdout).write(text)

    async def read_input(self) -> None:
        """Turns the channel into events, so that typing ahead and Ctrl-C work while a command runs."""
        while True:
            try:
                line = await self.process.stdin.readline()
            except asyncssh.BreakReceived:
                self.stop.set()
                if not self.running:
                    await self.events.put(("break", ""))
                continue
            except (asyncssh.TerminalSizeChanged, asyncssh.SignalReceived):
                continue
            except (asyncssh.Error, OSError):
                line = ""
            if not line:
                self.stop.set()
                await self.events.put(("end", ""))
                return
            await self.events.put(("line", line.rstrip("\r\n")))

    async def pause(self, seconds: float) -> bool:
        """Waits as long as the real command would take. True when the visitor interrupted it."""
        self.running = True
        try:
            await asyncio.wait_for(self.stop.wait(), min(seconds, MAX_PAUSE))
            self.write("^C\n" if self.with_terminal else "")
            self.session.shell.status = 130
            return True
        except asyncio.TimeoutError:
            return False
        finally:
            self.running = False

    async def execute(self, line: str, stdin: Optional[str] = None) -> Result:
        self.stop.clear()
        async with self.lock:
            started = time.perf_counter()
            result = await asyncio.to_thread(self.session.execute, line, stdin)
            spent = (time.perf_counter() - started) * 1000
            self.session.vst.skew = 0.0             # the pauses below are real, so the clocks agree again
        reported, broken = result.incomplete, False
        try:
            for wait, fd, text in result.timeline():
                if wait > 0 and not reported:
                    reported = not self.report(line, result, spent)
                broken = wait > 0 and await self.pause(wait)
                if broken:
                    break
                self.write(text, fd)
        finally:
            if not reported:                        # the visitor does not wait for the analysis
                self.report(line, result, spent)
        if result.interrupted and not broken:       # a miner, tail -f, a listener: it runs until somebody stops it
            await self.pause(MAX_PAUSE)
        return result

    def report(self, line: str, result: Result, spent: float) -> None:
        connection = self.connection
        record = connection.profiler.classify_command(line, connection.address)
        rules = ActiveDefenseRuleSynthesizer.synthesize_rules(record, result.indicators)
        self.honeypot.rules.add(rules)
        self.honeypot.log.write("command", connection.id, address=connection.address, user=self.session.vst.current_user, command=printable(line[:4000]), exit_code=result.exit_code, milliseconds=round(spent, 2), slow_path=result.slow_path,
                                techniques=[m["technique_id"] for m in record["matches"]], severity=record["severity"], risk=record["cumulative_risk_score"], indicators=result.indicators, rules=rules["rule_count"])
        for fault in self.session.faults:
            self.honeypot.log.write("fault", connection.id, **fault)
        self.session.faults.clear()

    async def shell(self) -> None:
        """An interactive login, or a script that arrives on the input without a terminal."""
        reader = asyncio.create_task(self.read_input())
        try:
            if self.with_terminal:
                self.process.channel.register_key("\t", self.complete)
                self.write(self.session.vst.login_banner() + "\n")
            while True:
                if self.with_terminal:
                    self.write(self.session.prompt)
                kind, line = await asyncio.wait_for(self.events.get(), config.SSH_IDLE_SECONDS)
                if kind == "break":
                    self.session.interrupt()
                    self.write("^C\n")
                elif kind == "end":
                    self.write("logout\n" if self.with_terminal else "")
                    break
                else:
                    self.recorder.record("i", line + "\r")
                    result = await self.execute(line)
                    if result.ended:
                        break
        except asyncio.TimeoutError:
            self.write("\ntimed out waiting for input: auto-logout\n" if self.with_terminal else "")
        finally:
            reader.cancel()

    def complete(self, line: str, position: int) -> Tuple[str, int]:
        """Tab: completes a command or a path when only one name fits, or up to the common part."""
        head = line[:position]
        word = head.rpartition(" ")[2]
        folder, slash, start = word.rpartition("/")
        vst = self.session.vst
        try:
            if slash or " " in head.strip():
                nodes = vst.entries(vst.lookup(vst.abspath(folder + "/" if slash else ".")))
                names = [n.name + ("/" if n.is_dir else " ") for n in nodes if n.name.startswith(start) and (start.startswith(".") or not n.name.startswith("."))]
            else:
                names = [name + " " for name in COMMANDS if name.startswith(start)]
        except VFSError:
            return line, position
        common = ""
        if names and (start or len(names) == 1):
            first, last = min(names), max(names)
            same = next((i for i, (a, b) in enumerate(zip(first, last)) if a != b), min(len(first), len(last)))
            common = first[len(start):same]
        return line[:position] + common + line[position:], position + len(common)

    async def single(self, command: str) -> int:
        """ssh host command, with whatever the client sends to its input."""
        text: Optional[str] = None
        try:
            first = await asyncio.wait_for(self.process.stdin.read(65536), 0.4)
            chunks = [first]
            while chunks[-1] and sum(map(len, chunks)) < MAX_UPLOAD:
                chunks.append(await asyncio.wait_for(self.process.stdin.read(65536), 15))
            text = "".join(chunks)
        except (asyncio.TimeoutError, asyncssh.Error):
            pass
        reader = asyncio.create_task(self.read_input()) if text is None else None
        try:
            return (await self.execute(command, text)).exit_code
        finally:
            if reader:
                reader.cancel()

    async def run(self) -> None:
        code = 0
        try:
            if self.process.command:
                code = await self.single(self.process.command)
            else:
                await self.shell()
                code = self.session.shell.status
        except (ConnectionError, asyncssh.Error, BrokenPipeError):
            pass
        finally:
            async with self.lock:
                self.session.vst.close_login()
            self.process.exit(code & 255)


class VirtualFiles(asyncssh.SFTPServer):
    """SFTP and SCP on the emulated disk. Uploads are recorded and never executed."""

    def __init__(self, chan: asyncssh.SSHServerChannel):
        super().__init__(chan)
        self.link: Connection = chan.get_extra_info("honeypot")
        self.session, _ = self.link.honeypot.machines.session(self.link.id, self.link.address, self.link.user, self.link.port, False)
        self.vst = self.session.vst

    def _path(self, path: bytes) -> str:
        return self.vst.abspath(path.decode("utf-8", "replace"))

    def _node(self, path: bytes, follow: bool = True) -> VNode:
        try:
            return self.vst.lookup(self._path(path), follow)
        except VFSError as problem:
            raise self._error(problem)

    @staticmethod
    def _error(problem: VFSError) -> asyncssh.SFTPError:
        text = str(problem)
        kind = asyncssh.SFTPNoSuchFile if "No such" in text else asyncssh.SFTPPermissionDenied if "denied" in text or "permitted" in text else asyncssh.SFTPFailure
        return kind(text)

    def _call(self, action: Any, *args: Any) -> Any:
        try:
            return action(*args)
        except VFSError as problem:
            raise self._error(problem)

    def _attributes(self, node: VNode) -> asyncssh.SFTPAttrs:
        kind = {"dir": stat.S_IFDIR, "link": stat.S_IFLNK, "char": stat.S_IFCHR, "block": stat.S_IFBLK, "sock": stat.S_IFSOCK, "fifo": stat.S_IFIFO}.get(node.kind, stat.S_IFREG)
        return asyncssh.SFTPAttrs(size=node.size, uid=node.uid, gid=node.gid, permissions=kind | node.mode, atime=int(node.mtime), mtime=int(node.mtime), nlink=node.nlink)

    def realpath(self, path: bytes, *compose: bytes) -> bytes:
        for part in compose:
            path = part if part.startswith(b"/") else path.rstrip(b"/") + b"/" + part
        return os.path.normpath(self._path(path)).replace("\\", "/").encode()

    def stat(self, path: bytes) -> asyncssh.SFTPAttrs:
        return self._attributes(self._node(path))

    def lstat(self, path: bytes) -> asyncssh.SFTPAttrs:
        return self._attributes(self._node(path, follow=False))

    def fstat(self, file_obj: Dict[str, Any]) -> asyncssh.SFTPAttrs:
        attributes = self._attributes(file_obj["node"])
        attributes.size = max(attributes.size or 0, len(file_obj["data"]))
        return attributes

    def setstat(self, path: bytes, attrs: asyncssh.SFTPAttrs) -> None:
        node = self._node(path)
        if self.vst.current_uid not in (0, node.uid):
            raise asyncssh.SFTPPermissionDenied("Operation not permitted")
        if attrs.permissions is not None:
            node.mode = attrs.permissions & 0o7777
        if attrs.mtime is not None:
            node.mtime = float(attrs.mtime)

    lsetstat = setstat

    def fsetstat(self, file_obj: Dict[str, Any], attrs: asyncssh.SFTPAttrs) -> None:
        if attrs.permissions is not None:
            file_obj["node"].mode = attrs.permissions & 0o7777
        if attrs.mtime is not None:
            file_obj["mtime"] = float(attrs.mtime)

    async def scandir(self, path: bytes) -> AsyncIterator[asyncssh.SFTPName]:
        node = self._node(path)
        for name, entry in [(".", node), ("..", node)] + [(n.name, n) for n in self._call(self.vst.entries, node)]:
            yield asyncssh.SFTPName(name.encode(), attrs=self._attributes(entry))

    def open(self, path: bytes, pflags: int, attrs: asyncssh.SFTPAttrs) -> Dict[str, Any]:
        target, writing = self._path(path), bool(pflags & asyncssh.FXF_WRITE)
        if not writing:
            text = self._call(self.vst.read_file, target)
            size = getattr(text, "full_size", None) if isinstance(text, SizedText) else None
            data = to_bytes(text)
            return {"node": self._node(path), "data": bytearray(data.ljust(min(size, MAX_UPLOAD), b"\0") if size else data), "path": target, "write": False}
        exists = self.vst.exists(target)
        if not exists and not pflags & asyncssh.FXF_CREAT:
            raise asyncssh.SFTPNoSuchFile("No such file or directory")
        old = b"" if pflags & asyncssh.FXF_TRUNC or not exists else to_bytes(self._call(self.vst.read_file, target))
        node = self._call(self.vst.write_file, target, to_text(old))
        if attrs.permissions is not None and not exists:
            node.mode = attrs.permissions & 0o7777 & ~self.vst.frame.umask
        return {"node": node, "data": bytearray(old), "path": target, "write": True}

    def read(self, file_obj: Dict[str, Any], offset: int, size: int) -> bytes:
        return bytes(file_obj["data"][offset:offset + size])

    def write(self, file_obj: Dict[str, Any], offset: int, data: bytes) -> int:
        if offset + len(data) > MAX_UPLOAD:
            raise asyncssh.SFTPFailure("No space left on device")
        content = file_obj["data"]
        if len(content) < offset:
            content.extend(b"\0" * (offset - len(content)))
        content[offset:offset + len(data)] = data
        return len(data)

    def close(self, file_obj: Dict[str, Any]) -> None:
        if not file_obj["write"]:
            return
        data = bytes(file_obj["data"])
        mode = file_obj["node"].mode
        node = self._call(self.vst.write_file, file_obj["path"], to_text(data))
        node.mode, node.mtime = mode, file_obj.get("mtime", node.mtime)
        self.link.honeypot.log.write("upload", self.link.id, address=self.link.address, path=file_obj["path"], size=len(data), sha256=hashlib.sha256(data).hexdigest())

    def fsync(self, file_obj: Dict[str, Any]) -> None:
        return None

    def remove(self, path: bytes) -> None:
        self._call(self.vst.unlink, self._path(path))

    def mkdir(self, path: bytes, attrs: asyncssh.SFTPAttrs) -> None:
        self._call(self.vst.make_node, self._path(path), "dir")

    def rmdir(self, path: bytes) -> None:
        if self._node(path).children:
            raise asyncssh.SFTPFailure("Directory not empty")
        self._call(self.vst.unlink, self._path(path))

    def rename(self, oldpath: bytes, newpath: bytes, flags: int = 0) -> None:
        self._call(self.vst.move, self._path(oldpath), self._path(newpath))

    def posix_rename(self, oldpath: bytes, newpath: bytes) -> None:
        self.rename(oldpath, newpath)

    def readlink(self, path: bytes) -> bytes:
        return self._node(path, follow=False).target.encode()

    def symlink(self, oldpath: bytes, newpath: bytes) -> None:
        if self.vst.exists(self._path(newpath)) and not self.vst.exists(self._path(oldpath)):
            oldpath, newpath = newpath, oldpath     # OpenSSH sends the two names in the opposite order
        self._call(self.vst.make_node, self._path(newpath), "link", 0o777, oldpath.decode("utf-8", "replace"))

    def exit(self) -> None:
        self.vst.close_login()


class SSHHoneypot:
    """The listener with everything its connections share."""

    def __init__(self, data: Optional[Path] = None, profile: Optional[HostProfile] = None):
        self.data = Path(data or config.DATA_DIR)
        self.data.mkdir(parents=True, exist_ok=True)
        self.casts = self.data / "casts"
        seed = config.decoy_seed(self.data)
        self.machines = Machines(profile or HostProfile(seed))
        self.policy = LoginPolicy(seed)
        self.log = EventLog(self.data)
        self.rules = RuleStore(str(self.data / "rules"))
        self.connections: Set[Connection] = set()

    def host_keys(self) -> List[asyncssh.SSHKey]:
        """Made at the first start and kept, because a server whose key changes looks wrong."""
        keys = []
        for name, options in (("ssh-rsa", {"key_size": 3072}), ("ecdsa-sha2-nistp256", {}), ("ssh-ed25519", {})):
            path = self.data / f"host_{name}"
            if not path.exists():
                asyncssh.generate_private_key(name, comment="", **options).write_private_key(str(path))
            keys.append(asyncssh.read_private_key(str(path)))
        return keys

    async def handle(self, process: asyncssh.SSHServerProcess) -> None:
        await Terminal(self, process, process.get_extra_info("honeypot")).run()

    async def start(self, host: str, port: int) -> asyncssh.SSHAcceptor:
        def known(wanted: List[str], module: Any, getter: str) -> List[str]:
            supported = {name.decode() for name in getattr(module, getter)()}
            return [name for name in wanted if name in supported]
        from asyncssh import encryption, kex, mac
        return await asyncssh.create_server(
            lambda: Connection(self), host, port, server_host_keys=self.host_keys(), server_version=VERSION, process_factory=self.handle, sftp_factory=VirtualFiles, allow_scp=True,
            kex_algs=known(KEY_EXCHANGES, kex, "get_kex_algs"), encryption_algs=known(CIPHERS, encryption, "get_encryption_algs"), mac_algs=known(MACS, mac, "get_mac_algs"), compression_algs=["none", "zlib@openssh.com"],
            encoding="utf-8", errors="replace", login_timeout=120, keepalive_interval=60, agent_forwarding=False, x11_forwarding=False)


async def serve() -> None:
    honeypot = SSHHoneypot()
    server = await honeypot.start(config.SSH_HOST, config.SSH_PORT)
    print(f"[OK] SSH listener on {config.SSH_HOST}:{config.SSH_PORT}, events in {honeypot.data}", flush=True)
    async with server:
        await server.wait_closed()


if __name__ == "__main__":
    logging.getLogger("asyncssh").setLevel(logging.CRITICAL)
    try:
        asyncio.run(serve())
    except KeyboardInterrupt:
        pass
