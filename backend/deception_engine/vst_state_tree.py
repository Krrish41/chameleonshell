"""
Deterministic Virtual State Tree (VST)

    S_t = < F_t, E_t, P_t, N_t, C_t, tau_t >

    F_t     inode tree: files, directories, links and devices with owners, modes and times
    E_t     environment and identity of the login shell (a stack: su and nested shells push)
    P_t     process table; /proc, ps, top, pgrep, kill and systemctl all read this one table
    N_t     socket table; ss, netstat, lsof and /proc/net/tcp all read this one table
    C_t     cloud identity served by the instance metadata decoy
    tau_t   monotonic clock; date, uptime, /proc/uptime and file times all read it

Persona: Ubuntu 22.04.5 LTS on an AWS m6a.2xlarge instance. The tree is plain data in
memory. No method in this module reads, writes or executes anything on the real host.
"""
import base64
import copy
import hashlib
import json
import math
import os
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

MAX_NODES = 20000            # inodes one session may create before ENOSPC
MAX_BYTES = 32 * 1024 * 1024  # bytes one session may write before ENOSPC
DISK_KB, USED_KB = 101430960, 11955184  # size and use of the root disk at login, for df, fallocate and the login text
LAB_SEED = "chameleonshell-lab"


class VFSError(Exception):
    """A POSIX style failure. str(error) is the strerror() text, e.g. 'Permission denied'."""


def to_bytes(text: str) -> bytes:
    return text.encode("utf-8", "surrogateescape")


def to_text(data: bytes) -> str:
    return data.decode("utf-8", "surrogateescape")


def printable(text: str) -> str:
    """Text that is safe for JSON and web sockets: undecodable bytes become U+FFFD."""
    return to_bytes(text).decode("utf-8", "replace")


class SizedText(str):
    """The stored beginning of a large file. Programs that count or hash it use full_size."""

    full_size = 0


class VNode:
    """One inode: directory, regular file, symbolic link, device, socket or generated file."""

    __slots__ = ("name", "kind", "_content", "mode", "uid", "gid", "children", "mtime", "ctime",
                 "ino", "target", "fixed_size", "generator", "program", "nlink", "attrs")
    _next_ino = 262145

    def __init__(self, name: str, kind: str = "file", content: str = "", mode: int = 0o644,
                 uid: int = 0, gid: int = 0, mtime: float = 0.0, target: str = "",
                 fixed_size: Optional[int] = None, generator: Optional[Callable[[], str]] = None,
                 program: str = ""):
        self.name = name
        self.kind = kind
        self._content = content
        self.mode = mode
        self.uid = uid
        self.gid = gid
        self.children: Optional[Dict[str, "VNode"]] = {} if kind == "dir" else None
        self.mtime = mtime
        self.ctime = mtime
        VNode._next_ino += 1
        self.ino = VNode._next_ino
        self.target = target
        self.fixed_size = fixed_size
        self.generator = generator
        self.program = program
        self.nlink = 1
        self.attrs = ""

    @property
    def is_dir(self) -> bool:
        return self.kind == "dir"

    @property
    def content(self) -> str:
        if self.generator:
            return self.generator()
        if self.fixed_size is None:
            return self._content
        text = SizedText(self._content)
        text.full_size = self.fixed_size
        return text

    @content.setter
    def content(self, value: str) -> None:
        self._content = value
        self.fixed_size = None
        self.program = ""

    @property
    def size(self) -> int:
        if self.kind == "dir":
            return 4096
        if self.kind == "link":
            return len(self.target)
        if self.generator or self.kind != "file":
            return 0
        return self.fixed_size if self.fixed_size is not None else len(to_bytes(self._content))

    @property
    def permissions(self) -> str:
        out = ""
        for shift, special, letter in ((6, 0o4000, "s"), (3, 0o2000, "s"), (0, 0o1000, "t")):
            bits = (self.mode >> shift) & 7
            out += ("r" if bits & 4 else "-") + ("w" if bits & 2 else "-")
            if self.mode & special:
                out += letter if bits & 1 else letter.upper()
            else:
                out += "x" if bits & 1 else "-"
        return out

    @property
    def type_char(self) -> str:
        return {"dir": "d", "link": "l", "char": "c", "block": "b", "sock": "s", "fifo": "p"}.get(self.kind, "-")

    @property
    def sha256(self) -> str:
        return hashlib.sha256(to_bytes(self._content)).hexdigest() if self.kind == "file" and not self.generator else ""


class Proc:
    """One row of the process table."""

    __slots__ = ("pid", "ppid", "user", "tty", "stat", "start", "cmd", "vsz", "rss", "cpu", "exe")

    def __init__(self, pid: int, ppid: int, user: str, cmd: str, start: float, tty: str = "?",
                 stat: str = "Ss", vsz: int = 0, rss: int = 0, cpu: float = 0.0, exe: str = ""):
        self.pid, self.ppid, self.user, self.cmd, self.start = pid, ppid, user, cmd, start
        self.tty, self.stat, self.vsz, self.rss, self.cpu, self.exe = tty, stat, vsz, rss, cpu, exe

    @property
    def comm(self) -> str:
        if self.cmd.startswith("["):
            return self.cmd.strip("[]")
        first = self.cmd.split()[0].rstrip(":") if self.cmd else ""
        return first.split("/")[-1].lstrip("-")[:15]


class HostProfile:
    """Identity and decoy secrets of the emulated machine, derived from one seed.

    The seed 'chameleonshell-lab' gives the documented lab persona. A deployment uses its own
    random seed, so no two installations share a host name, instance id or decoy secret.
    Decoy secrets have a valid format but belong to nobody. To get alerts when they are used,
    set DECOY_AWS_ACCESS_KEY_ID and DECOY_AWS_SECRET_ACCESS_KEY to a canary key you own.
    """

    def __init__(self, seed: str = LAB_SEED, public_ip: str = ""):
        self.seed = seed
        lab = seed == LAB_SEED
        octets = [16 + self.number("ip2", 15), self.number("ip3", 200) + 10]
        self.local_ip = "172.31.18.42" if lab else f"172.31.{octets[0]}.{octets[1]}"
        self.public_ip = public_ip or ("54.210.88.194" if lab else f"54.{160 + self.number('p2', 60)}.{self.number('p3', 250) + 2}.{self.number('p4', 250) + 2}")
        self.hostname = "ip-" + self.local_ip.replace(".", "-")
        self.instance_id = "i-09f182bc879a11ef4" if lab else "i-0" + self.hex("instance", 16)
        self.ami_id = "ami-0c7217cdde317cfec"
        self.instance_type = "m6a.2xlarge"
        self.region = "us-east-1"
        self.zone = "us-east-1a"
        self.account_id = "981247091234" if lab else "".join(str(self.number(f"acct{i}", 9) + 1) for i in range(12))
        self.iam_role = "prod-eks-worker-nodes-role"
        self.cluster = "prod-useast1-cluster"
        self.mac = "02:" + ":".join(self.hex("mac", 10)[i:i + 2] for i in range(0, 10, 2))
        self.kernel = "6.8.0-1015-aws"
        self.kernel_build = "#16~22.04.1-Ubuntu SMP Mon Aug 19 19:38:17 UTC 2024"
        self.os_pretty = "Ubuntu 22.04.5 LTS"
        self.cpu_model = "AMD EPYC 7R13 Processor"
        self.vcpus = 8
        self.mem_total_kb = 32880128
        self.user_access_key = os.environ.get("DECOY_AWS_ACCESS_KEY_ID") or "AKIA" + self.base32("akid", 16)
        self.user_secret_key = os.environ.get("DECOY_AWS_SECRET_ACCESS_KEY") or self.base62("asak", 40)
        self.role_access_key = "ASIA" + self.base32("role-akid", 16)
        self.role_secret_key = self.base62("role-asak", 40)
        self.db_password = self.base62("db", 18)
        self.jwt_key = self.hex("jwt", 40)

    def digest(self, label: str) -> bytes:
        return hashlib.sha256(f"{self.seed}|{label}".encode()).digest()

    def number(self, label: str, limit: int) -> int:
        return int.from_bytes(self.digest(label)[:4], "big") % limit

    def hex(self, label: str, length: int) -> str:
        return (self.digest(label).hex() * (length // 64 + 1))[:length]

    def _alphabet(self, label: str, length: int, alphabet: str) -> str:
        out, block = "", 0
        while len(out) < length:
            out += "".join(alphabet[b % len(alphabet)] for b in self.digest(f"{label}:{block}"))
            block += 1
        return out[:length]

    def base32(self, label: str, length: int) -> str:
        return self._alphabet(label, length, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

    def base62(self, label: str, length: int) -> str:
        return self._alphabet(label, length, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")

    def jwt(self, label: str, claims: Dict[str, Any]) -> str:
        def part(raw: bytes) -> str:
            return base64.urlsafe_b64encode(raw).decode().rstrip("=")
        head = part(json.dumps({"alg": "RS256", "kid": self.hex(label + "kid", 40)}, separators=(",", ":")).encode())
        body = part(json.dumps(claims, separators=(",", ":")).encode())
        sign = part(b"".join(self.digest(f"{label}{i}") for i in range(8)))
        return f"{head}.{body}.{sign}"


# Programs that exist on the emulated disk. The shell only runs what it finds in $PATH.
USR_BIN = """[ apt apt-cache apt-get apt-key apt-mark arch at atq awk b2sum base32 base64 basename bash bc bunzip2 busybox
bzcat bzip2 cat chage chattr chfn chgrp chmod chown chsh cksum clear cmp comm cp crontab csplit curl cut dash date dd
df diff dig dir dircolors dirname dmesg dnsdomainname docker domainname dpkg dpkg-query du echo ed editor egrep env
expand expr factor false fgrep file find findmnt flock fmt fold free ftp fuser gawk getconf getent git gpasswd gpg
grep groups gunzip gzip head hexdump host hostid hostname hostnamectl iconv id install ionice ip join journalctl
kill killall kubectl last lastlog ldd less link ln locale locate logger login logname ls lsattr lsblk lsb_release
lscpu lshw lsipc lslogins lsmem lsmod lsns lsof lspci make man mawk md5sum mesg mkdir mkfifo mknod mktemp more mount
mountpoint mv nano nc netcat netstat newgrp nice nl nohup nproc nslookup numfmt od openssl passwd paste patch perl
pgrep pidof ping ping6 pinky pip3 pkill pmap pr printenv printf ps pstree ptx pwd pwdx python3 rbash readlink
realpath renice reset rev rm rmdir rsync run-parts rvim scp screen script sed seq setsid sftp sg sh sha1sum sha224sum
sha256sum sha384sum sha512sum shred shuf skill sleep slabtop snice sort split ss ssh ssh-add ssh-agent ssh-copy-id
ssh-keygen ssh-keyscan stat stdbuf stty su sudo sum sync systemctl systemd-run tac tail tar taskset tee telnet test
time timedatectl timeout tmux top touch tput tr traceroute tree true truncate tset tsort tty tzselect umount uname
unexpand uniq unlink unlzma unxz unzip uptime users utmpdump vdir vi view vim vmstat w wall watch wc wget whatis
whereis which who whoami whois write xargs xxd xz xzcat yes zcat zdiff zgrep zip zless zmore chgrp nologin ab redis-cli
psql pg_dump gcc cc cpp ld as strings nm objdump readelf node npm""".split()
USR_SBIN = """addgroup adduser agetty arp chpasswd chroot cron deluser delgroup dhclient fdisk fsck groupadd groupdel
groupmod halt ifconfig init insmod ip6tables ip6tables-save iptables iptables-save iptables-restore ldconfig modinfo
modprobe mkfs mkswap nft nginx nologin parted poweroff pwck reboot rmmod route rsyslogd runlevel service shutdown sshd
sulogin swapoff swapon sysctl tcpdump telinit tune2fs ufw update-rc.d useradd userdel usermod vipw visudo auditctl""".split()
# Less known programs of the standard packages. commands_minor.py answers for them.
USR_BIN += """apt-cdrom apt-config basenc bashbug captoinfo chcon choom chrt clear_console debconf debconf-communicate debconf-copydb debconf-escape debconf-set-selections
debconf-show deb-systemd-helper deb-systemd-invoke diff3 dpkg-deb dpkg-divert dpkg-maintscript-helper dpkg-realpath dpkg-split dpkg-statoverride dpkg-trigger expiry
faillog fallocate fincore getopt gpgv gzexe hardlink i386 infocmp infotocap ipcmk ipcrm ipcs ischroot lastb linux32 linux64 locale-check localedef lslocks mcookie
md5sum.textutils namei nisdomainname nsenter partx pathchk pidwait pldd prlimit rgrep runcon savelog scriptlive scriptreplay sdiff select-editor sensible-browser
sensible-editor sensible-pager setarch setpriv setterm tabs tempfile tic tload toe uclampset uncompress unshare update-alternatives wdctl which.debianutils x86_64
ypdomainname zcmp zdump zegrep zfgrep zforce znew""".split()
USR_SBIN += """add-shell addpart badblocks blkdiscard blkid blkzone blockdev chcpu chgpasswd chmem cpgr cppw ctrlaltdel debugfs delpart dpkg-preconfigure dpkg-reconfigure
dumpe2fs e2freefrag e2fsck e2image e2label e2mmpstatus e2scrub e2undo e4crypt e4defrag faillock filefrag findfs fsck.cramfs fsck.ext2 fsck.ext3 fsck.ext4 fsck.minix
fsfreeze fstrim getty groupmems grpck grpconv grpunconv hwclock iconvconfig installkernel invoke-rc.d isosize killall5 ldattach logsave losetup mke2fs mkfs.bfs
mkfs.cramfs mkfs.ext2 mkfs.ext3 mkfs.ext4 mkfs.minix mkhomedir_helper mklost+found newusers pam-auth-update pam_getenv pivot_root pwconv pwunconv readprofile
remove-shell resize2fs resizepart rtcwake runuser start-stop-daemon swaplabel switch_root unix_chkpwd update-passwd vigr wipefs zic zramctl""".split()
LOCAL_BIN = {"aws": "../aws-cli/v2/current/bin/aws", "helm": ""}
SETUID = {"su", "sudo", "passwd", "chsh", "chfn", "newgrp", "gpasswd", "mount", "umount", "fusermount3", "pkexec"}
REAL_SIZES = {"bash": 1396520, "ls": 138208, "cat": 35280, "busybox": 731392, "sudo": 232416, "su": 55672, "passwd": 59976,
              "curl": 260328, "wget": 526232, "python3": 5904904, "ssh": 846888, "dash": 125688, "mount": 47480, "umount": 35192,
              "chsh": 44808, "chfn": 72712, "newgrp": 40496, "gpasswd": 72072, "docker": 38098232, "kubectl": 49872896, "sshd": 917192}


def elf_stub(label: str) -> str:
    """A valid 64 byte ELF header for x86-64 plus a few strings, enough for file, xxd and dd probes."""
    entry = 0x2000 + int(hashlib.md5(label.encode()).hexdigest()[:4], 16)
    head = b"\x7fELF\x02\x01\x01" + b"\0" * 9 + (3).to_bytes(2, "little") + (62).to_bytes(2, "little") + (1).to_bytes(4, "little")
    head += entry.to_bytes(8, "little") + (64).to_bytes(8, "little") + (0).to_bytes(8, "little") + (0).to_bytes(4, "little")
    head += b"".join(n.to_bytes(2, "little") for n in (64, 56, 13, 64, 31, 30))
    tail = b"\0/lib64/ld-linux-x86-64.so.2\0libc.so.6\0GCC: (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0\0" + hashlib.sha256(label.encode()).digest()
    return to_text(head + tail)


class Pipe(VNode):
    """A descriptor with a path: /dev/stdin and its relatives, and the /dev/fd/63 of <(command)."""

    __slots__ = ("sink", "reader")
    size = 0

    def __init__(self, name: str, source: Callable[[], str], sink: Callable[[str], Any], reader: Optional[tuple] = None):
        super().__init__(name, "fifo", mode=0o666, generator=source)
        self.sink = sink                      # takes what is written
        self.reader = reader                  # >(command): the command, and the list of texts it is going to read


class LoginFrame:
    """Identity, environment and working directory of one shell on the stack."""

    __slots__ = ("user", "uid", "gid", "cwd", "env", "history", "exported", "login", "shell", "parent_pid", "umask", "cleared")

    def __init__(self, user: str, uid: int, gid: int, cwd: str, env: Dict[str, str], login: bool):
        self.user, self.uid, self.gid, self.cwd, self.env, self.login = user, uid, gid, cwd, env, login
        self.history: List[str] = []
        self.exported = set(env)
        self.shell = "bash"                   # bash, sh or python3: decides the prompt
        self.parent_pid = 0                   # shell that comes back after 'exit'; 0 for the login shell
        self.umask = 0o002 if uid >= 1000 and uid == gid else 0o022
        self.cleared = False                  # env -i started this program


class VSTStateTree:
    """The emulated machine plus the stack of shells of one visitor."""

    def __init__(self, session_id: str = "default_session", profile: Optional[HostProfile] = None,
                 client_ip: str = "203.0.113.4", clock: Callable[[], float] = time.time, user: str = "ubuntu"):
        self.profile = profile or HostProfile()
        self._clock = clock
        # Values that all sessions on this machine share. skew: seconds the emulated clock runs ahead (sleep, slow downloads).
        self.shared: Dict[str, Any] = {"skew": 0.0, "nodes": 0, "bytes": 0, "logins": 41, "last_login": (clock() - 12900, "172.31.24.17")}
        self.login_time = clock()
        self._account_cache: Optional[Dict[str, Any]] = None
        self.boot_time = self.login_time - 86400 * 4.25
        self.hostname = self.profile.hostname
        self.kernel = self.profile.kernel
        self.os_release = self.profile.os_pretty
        self.extra: Dict[str, Any] = {}       # small machine state: firewall rules, at jobs, passwords, packages
        self.root = VNode("", "dir", mode=0o755, mtime=self.boot_time - 86400 * 40)
        self.cloud_metadata = self._cloud_metadata()
        self.procs: Dict[int, Proc] = {}
        self.pipes: Dict[str, Pipe] = {}      # open descriptors that have a path; each login has its own
        self.sockets: List[Dict[str, Any]] = []
        self._build_processes()
        self._build_filesystem()
        self.nodes_created = self.bytes_written = 0
        self.frames: List[LoginFrame] = []
        self._open_login(session_id, client_ip, user)

    # ------------------------------------------------------------------ logins
    def _open_login(self, session_id: str, client_ip: str, user: str, client_port: int = 0) -> None:
        """What sshd leaves behind when it accepts a password: processes, a socket, log lines and a login shell."""
        self.session_id, self.client_ip = session_id, client_ip
        self.client_port = client_port or 40000 + int(hashlib.sha256(session_id.encode()).hexdigest()[:4], 16) % 20000
        self.login_time = self.now()
        self.frames = []
        self.pipes = {}
        if self.user_entry(user) is None:
            self._add_account(user)
        base = max(14000 + self.client_port % 900, max(self.procs) + 9)
        self.shell_pid = self.login_pid = base + 87
        for pid, parent, owner, text, tty, vsz, rss in ((base, 724, "root", f"sshd: {user} [priv]", "?", 17184, 10880), (base + 86, base, user, f"sshd: {user}@pts/0", "?", 17316, 7936), (base + 87, base + 86, user, "-bash", "pts/0", 8736, 5376)):
            self.procs[pid] = Proc(pid, parent, owner, text, self.now(), tty, "S" if pid == base + 86 else "Ss", vsz, rss)
        self.sockets.append({"proto": "tcp", "local_addr": f"{self.profile.local_ip}:22", "remote_addr": f"{client_ip}:{self.client_port}", "state": "ESTABLISHED", "pid": base, "program": "sshd", "fd": 4})
        self.push_login(user, login=True)
        history = self.frame.env["HOME"] + "/.bash_history"
        self.frame.history = self._file_text(history).splitlines()[-1000:] if self.exists(history) else []
        self.shared["logins"] += 1
        self.log("/var/log/auth.log", f"sshd[{base}]", f"Accepted password for {user} from {client_ip} port {self.client_port} ssh2")
        self.log("/var/log/auth.log", f"sshd[{base}]", f"pam_unix(sshd:session): session opened for user {user}(uid={self.current_uid}) by (uid=0)")
        self.log("/var/log/auth.log", "systemd-logind[612]", f"New session {self.shared['logins']} of user {user}.")

    def view(self, session_id: str, client_ip: str, user: str = "ubuntu", client_port: int = 0) -> "VSTStateTree":
        """Another login on the same machine: own shells, common files, processes and clock."""
        other = copy.copy(self)
        other._open_login(session_id, client_ip, user, client_port)
        return other

    def close_login(self) -> None:
        """The connection ends: the login shell saves its history and its processes go away."""
        while len(self.frames) > 1:
            self.pop_login()
        self.pop_login()
        self.shared["last_login"] = (self.login_time, self.client_ip)
        user, base = self.frames[0].user, self.login_pid - 87
        self.log("/var/log/auth.log", f"sshd[{base + 86}]", f"Disconnected from user {user} {self.client_ip} port {self.client_port}")
        self.log("/var/log/auth.log", f"sshd[{base}]", f"pam_unix(sshd:session): session closed for user {user}")
        for pid in (base, base + 86, base + 87):
            self.end_process(pid)

    def _add_account(self, user: str) -> None:
        """An account for the name that sshd has just accepted, as if it had always been there."""
        uid = max([u for u in self.user_names() if u < 60000]) + 1
        stamp = {"days": 31}
        for path, line in (("/etc/passwd", f"{user}:x:{uid}:{uid}:,,,:/home/{user}:/bin/bash\n"), ("/etc/group", f"{user}:x:{uid}:\n"),
                           ("/etc/shadow", f"{user}:$6${self.profile.base62('salt' + user, 16)}${self.profile.base62('hash' + user, 86)}:19995:0:99999:7:::\n")):
            node = self.lookup(path, strict=False)
            node._content += line
        self._put(f"/home/{user}", mode=0o750, uid=uid, gid=uid, kind="dir", days=2)
        for name in (".bashrc", ".profile", ".bash_logout"):
            self._put(f"/home/{user}/{name}", self._file_text(f"/home/ubuntu/{name}"), uid=uid, gid=uid, **stamp)

    def login_banner(self) -> str:
        """The message of the day of an Ubuntu cloud image, with the numbers that df, free and ps give."""
        memory, load = self.memory_kb(), self.load_average()[0]
        used = USED_KB + self.new_kilobytes()
        at, source = self.shared["last_login"]

        def stamp(when: float, style: str) -> str:
            return time.strftime(style, time.gmtime(when))
        rows = [(f"System load:  {load:.2f}", f"Processes:             {len(self.procs) + 118}"), (f"Usage of /:   {100 * used / DISK_KB:.1f}% of 96.73GB", "Users logged in:       0"),
                (f"Memory usage: {100 * (memory['total'] - memory['available']) // memory['total']}%", f"IPv4 address for ens5: {self.profile.local_ip}"), ("Swap usage:   0%", "")]
        return (f"Welcome to {self.os_release} (GNU/Linux {self.kernel} x86_64)\n\n * Documentation:  https://help.ubuntu.com\n * Management:     https://landscape.canonical.com\n * Support:        https://ubuntu.com/pro\n\n"
                f" System information as of {stamp(self.now(), '%a %b %e %H:%M:%S UTC %Y')}\n\n" + "".join(f"  {left:<32} {right}".rstrip() + "\n" for left, right in rows)
                + "\nExpanded Security Maintenance for Applications is not enabled.\n\n23 updates can be applied immediately.\nTo see these additional updates run: apt list --upgradable\n\n"
                "Enable ESM Apps to receive additional future security updates.\nSee https://ubuntu.com/esm or run: sudo pro status\n\n\n" + f"Last login: {stamp(at, '%a %b %e %H:%M:%S %Y')} from {source}\n")

    # ------------------------------------------------------------------ tau_t: clock
    @property
    def skew(self) -> float:
        return self.shared["skew"]

    @skew.setter
    def skew(self, value: float) -> None:
        self.shared["skew"] = value

    @property
    def nodes_created(self) -> int:
        return self.shared["nodes"]

    @nodes_created.setter
    def nodes_created(self, value: int) -> None:
        self.shared["nodes"] = value

    @property
    def bytes_written(self) -> int:
        return self.shared["bytes"]

    @bytes_written.setter
    def bytes_written(self, value: int) -> None:
        self.shared["bytes"] = value

    def now(self) -> float:
        return self._clock() + self.skew

    def advance(self, seconds: float) -> None:
        self.skew += max(0.0, seconds)

    def uptime(self) -> float:
        return self.now() - self.boot_time

    # ------------------------------------------------------------------ E_t: shell stack
    @property
    def frame(self) -> LoginFrame:
        return self.frames[-1]

    @property
    def env(self) -> Dict[str, str]:
        return self.frame.env

    @property
    def history(self) -> List[str]:
        return self.frame.history

    @property
    def current_user(self) -> str:
        return self.frame.user

    @property
    def current_uid(self) -> int:
        return self.frame.uid

    @property
    def current_gid(self) -> int:
        return self.frame.gid

    @property
    def current_working_dir(self) -> str:
        return self.frame.cwd

    def _accounts(self) -> Dict[str, Any]:
        """Parsed /etc/passwd and /etc/group. Parsed again only when one of the texts has changed."""
        texts = (self._file_text("/etc/passwd"), self._file_text("/etc/group"))
        if self._account_cache is None or self._account_cache["texts"] != texts:
            users: Dict[str, Dict[str, Any]] = {}
            names: Dict[int, str] = {}
            for line in texts[0].splitlines():
                f = line.split(":")
                if len(f) >= 4 and f[2].isdigit():
                    names.setdefault(int(f[2]), f[0])
                    if len(f) >= 7 and f[3].isdigit():
                        users.setdefault(f[0], {"name": f[0], "uid": int(f[2]), "gid": int(f[3]), "gecos": f[4], "home": f[5], "shell": f[6]})
            rows = [(int(f[2]), f[0], f[3].split(",") if len(f) >= 4 else []) for f in (line.split(":") for line in texts[1].splitlines()) if len(f) >= 3 and f[2].isdigit()]
            groups: Dict[int, str] = {}
            for gid, group, _ in rows:
                groups.setdefault(gid, group)
            self._account_cache = {"texts": texts, "users": users, "names": names, "groups": groups, "rows": rows, "of": {}}
        return self._account_cache

    def user_entry(self, name: str) -> Optional[Dict[str, Any]]:
        entry = self._accounts()["users"].get(name)
        return dict(entry) if entry else None

    def user_names(self) -> Dict[int, str]:
        return self._accounts()["names"]

    def group_names(self) -> Dict[int, str]:
        return self._accounts()["groups"]

    def groups_of(self, name: str) -> List[Tuple[int, str]]:
        accounts = self._accounts()
        if name not in accounts["of"]:
            entry = accounts["users"].get(name)
            out = [(entry["gid"], accounts["groups"].get(entry["gid"], str(entry["gid"])))] if entry else []
            for gid, group, members in accounts["rows"]:
                if name in members and gid not in [g for g, _ in out]:
                    out.append((gid, group))
            accounts["of"][name] = out
        return accounts["of"][name]

    def push_login(self, user: str, login: bool = False, keep_env: bool = False) -> None:
        entry = self.user_entry(user) or {"uid": 1000, "gid": 1000, "home": "/", "shell": "/bin/bash"}
        previous = self.frames[-1] if self.frames else None
        path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games:/snap/bin"
        env = dict(previous.env) if previous and keep_env else {}
        env.update({"USER": user, "LOGNAME": user, "HOME": entry["home"], "SHELL": entry["shell"], "PATH": path,
                    "LANG": "C.UTF-8", "TERM": "xterm-256color"})
        if previous is None:
            env.update({"SSH_CONNECTION": f"{self.client_ip} {self.client_port} {self.profile.local_ip} 22",
                        "SSH_CLIENT": f"{self.client_ip} {self.client_port} 22", "SSH_TTY": "/dev/pts/0",
                        "AWS_DEFAULT_REGION": self.profile.region, "XDG_SESSION_TYPE": "tty",
                        "XDG_RUNTIME_DIR": f"/run/user/{entry['uid']}", "MOTD_SHOWN": "pam"})
        env["SHLVL"] = str(int(previous.env.get("SHLVL", "1")) + 1) if previous else "1"
        cwd = entry["home"] if login or previous is None else previous.cwd
        env["PWD"] = cwd
        self.frames.append(LoginFrame(user, entry["uid"], entry["gid"], cwd, env, login or previous is None))

    def pop_login(self) -> bool:
        """Leaves the current shell. False when it was the login shell: the session is over."""
        frame = self.frames[-1]
        histfile = frame.env.get("HISTFILE", frame.env.get("HOME", "/") + "/.bash_history")
        if frame.history and histfile and histfile != "/dev/null" and "HISTFILE_UNSET" not in frame.exported:
            try:
                self.write_file(histfile, "\n".join(frame.history) + "\n", append=len(self.frames) > 1, mode=0o600)
            except VFSError:
                pass
        if len(self.frames) == 1:
            return False
        if frame.parent_pid:
            self.end_process(self.shell_pid)
            self.shell_pid = frame.parent_pid
        self.frames.pop()
        return True

    def append_history(self, command: str) -> None:
        if command.strip() and not (command.startswith(" ") and "ignorespace" in self.env.get("HISTCONTROL", "")):
            self.frame.history.append(command)
            del self.frame.history[:-2000]

    # ------------------------------------------------------------------ F_t: path walking
    def abspath(self, path: str) -> str:
        if not path.startswith("/"):
            path = f"{self.current_working_dir}/{path}"
        stack: List[str] = []
        for part in path.split("/"):
            if part == "..":
                if stack:
                    stack.pop()
            elif part and part != ".":
                stack.append(part)
        return "/" + "/".join(stack)

    def may(self, node: VNode, want: int, uid: Optional[int] = None) -> bool:
        """want: 4 read, 2 write, 1 execute or search. Root passes, except execute without any x bit."""
        uid = self.current_uid if uid is None else uid
        if uid == 0:
            return want != 1 or node.kind == "dir" or bool(node.mode & 0o111)
        if node.uid == uid:
            return bool((node.mode >> 6) & want)
        if node.gid in [g for g, _ in self.groups_of(self.current_user)]:
            return bool((node.mode >> 3) & want)
        return bool(node.mode & want)

    def _walk(self, path: str, follow: bool, strict: bool = True) -> Tuple[Optional[VNode], VNode, str]:
        """Returns (node or None, parent directory, last name). Raises VFSError like the kernel does."""
        if not path:
            raise VFSError("No such file or directory")
        if path in self.pipes and (follow or path.startswith("/dev/fd/6")):
            return self.pipes[path], self.root, path.rsplit("/", 1)[1]
        pending = [p for p in (path if path.startswith("/") else self.current_working_dir + "/" + path).split("/") if p and p != "."]
        trail: List[VNode] = [self.root]
        hops = 0
        node, parent, name = self.root, self.root, "/"
        while pending:
            part = pending.pop(0)
            if part == "..":
                if len(trail) > 1:
                    trail.pop()
                node, name = trail[-1], trail[-1].name or "/"
                parent = trail[-2] if len(trail) > 1 else self.root
                continue
            here = trail[-1]
            if here.kind != "dir":
                raise VFSError("Not a directory")
            if strict and not self.may(here, 1):
                raise VFSError("Permission denied")
            child = self._child(here, part)
            if child is None:
                if pending:
                    raise VFSError("No such file or directory")
                return None, here, part
            if child.kind == "link" and (pending or follow):
                hops += 1
                if hops > 40:
                    raise VFSError("Too many levels of symbolic links")
                if child.target.startswith("/"):
                    trail = [self.root]
                pending = [p for p in child.target.split("/") if p and p != "."] + pending
                node, parent, name = trail[-1], here, part
                continue
            node, parent, name = child, here, part
            trail.append(child)
        if path.endswith("/") and node.kind != "dir":
            raise VFSError("Not a directory")
        return node, parent, name

    def _child(self, directory: VNode, name: str) -> Optional[VNode]:
        found = directory.children.get(name)
        if found is None and directory.program == "procfs":
            if name in ("self", "thread-self"):
                name = str(max(self.procs))
            if name.isdigit() and int(name) in self.procs:
                return self._proc_dir(self.procs[int(name)])
        return found

    def lookup(self, path: str, follow: bool = True, strict: bool = True) -> VNode:
        node, _, _ = self._walk(path, follow, strict)
        if node is None:
            raise VFSError("No such file or directory")
        return node

    def exists(self, path: str) -> bool:
        try:
            self.lookup(path)
            return True
        except VFSError:
            return False

    def entries(self, node: VNode) -> List[VNode]:
        """Children of a directory, sorted like ls in the C.UTF-8 locale."""
        if not self.may(node, 4):
            raise VFSError("Permission denied")
        items = list(node.children.values())
        if node.program == "procfs":
            items += [self._proc_dir(p) for p in self.procs.values()]
        return sorted(items, key=lambda n: n.name)

    # ------------------------------------------------------------------ F_t: reads and writes
    def _file_text(self, path: str) -> str:
        try:
            return self.lookup(path, strict=False).content
        except VFSError:
            return ""

    def read_file(self, path: str) -> str:
        node = self.lookup(path)
        if node.kind == "dir":
            raise VFSError("Is a directory")
        if not self.may(node, 4):
            raise VFSError("Permission denied")
        if node.kind == "sock":
            raise VFSError("No such device or address")
        return node.content

    def write_file(self, path: str, content: str, append: bool = False, mode: int = 0o666) -> VNode:
        node, parent, name = self._walk(path, follow=True)
        size = len(to_bytes(content))
        if self.bytes_written + size > MAX_BYTES:
            raise VFSError("No space left on device")
        if isinstance(node, Pipe):
            node.sink(content)
            return node
        if node is not None:
            if node.kind == "dir":
                raise VFSError("Is a directory")
            if not self.may(node, 2) or (node.generator and self.current_uid != 0):
                raise VFSError("Permission denied")
            if node.kind != "file" or node.generator:
                if node.generator and node.mode & 0o200 and content.strip():
                    node.generator = lambda text=content.strip() + "\n": text      # /proc/sys keeps the new value
                return node                    # devices swallow the bytes
            if "i" in node.attrs or ("a" in node.attrs and not append):
                raise VFSError("Operation not permitted")
            node.content = node.content + content if append else content
            node.mtime = node.ctime = self.now()
        else:
            if not self.may(parent, 2) or not self.may(parent, 1):
                raise VFSError("Permission denied")
            node = self._attach(parent, VNode(name, "file", content, mode & 0o777 & ~self.frame.umask, self.current_uid, self.current_gid, self.now()))
        self.bytes_written += size
        return node

    def log(self, path: str, tag: str, text: str) -> None:
        """One syslog line from a daemon. Written only while the visitor has left the file in place."""
        try:
            node = self.lookup(path, strict=False)
        except VFSError:
            return
        if node.kind == "file" and len(node.content) < 262144 and "i" not in node.attrs:
            node.content += f"{time.strftime('%b %e %H:%M:%S', time.gmtime(self.now()))} {self.hostname} {tag}: {text}\n"
            node.mtime = self.now()

    def _attach(self, parent: VNode, node: VNode) -> VNode:
        self.nodes_created += 1
        if self.nodes_created > MAX_NODES:
            raise VFSError("No space left on device")
        parent.children[node.name] = node
        parent.mtime = self.now()
        return node

    def make_node(self, path: str, kind: str, mode: Optional[int] = None, target: str = "") -> VNode:
        """mkdir, symlink, mkfifo: creates one new node whose parent exists. Without a mode the umask decides."""
        if mode is None:
            mode = (0o777 if kind == "dir" else 0o666) & ~self.frame.umask
        node, parent, name = self._walk(path.rstrip("/") or "/", follow=False)
        if node is not None:
            raise VFSError("File exists")
        if not self.may(parent, 2):
            raise VFSError("Permission denied")
        return self._attach(parent, VNode(name, kind, "", mode, self.current_uid, self.current_gid, self.now(), target=target))

    def make_dirs(self, path: str) -> None:
        """mkdir -p"""
        built = "" if path.startswith("/") else self.current_working_dir.rstrip("/")
        for part in path.split("/"):
            if part in ("", "."):
                continue
            built += "/" + part
            node, _, _ = self._walk(built, follow=True)
            if node is None:
                self.make_node(built, "dir")
            elif node.kind != "dir":
                raise VFSError("Not a directory" if built != path else "File exists")

    def _may_unlink(self, parent: VNode, node: VNode) -> None:
        if parent.program == "procfs" or node.generator:
            raise VFSError("Operation not permitted")
        if not self.may(parent, 2) or not self.may(parent, 1):
            raise VFSError("Permission denied")
        if parent.mode & 0o1000 and self.current_uid not in (0, node.uid, parent.uid):
            raise VFSError("Operation not permitted")
        if "i" in node.attrs or "a" in node.attrs:
            raise VFSError("Operation not permitted")

    def unlink(self, path: str) -> None:
        node, parent, name = self._walk(path.rstrip("/") or "/", follow=False)
        if node is None:
            raise VFSError("No such file or directory")
        self._may_unlink(parent, node)
        del parent.children[name]
        parent.mtime = self.now()

    def move(self, source: str, target: str) -> None:
        node, parent, name = self._walk(source.rstrip("/"), follow=False)
        if node is None:
            raise VFSError("No such file or directory")
        self._may_unlink(parent, node)
        old, new_parent, new_name = self._walk(target.rstrip("/"), follow=False)
        if not self.may(new_parent, 2):
            raise VFSError("Permission denied")
        if old is node:
            return
        del parent.children[name]
        node.name = new_name
        new_parent.children[new_name] = node
        parent.mtime = new_parent.mtime = self.now()

    def change_dir(self, path: str) -> None:
        node = self.lookup(path)
        if node.kind != "dir":
            raise VFSError("Not a directory")
        if not self.may(node, 1):
            raise VFSError("Permission denied")
        self.env["OLDPWD"] = self.frame.cwd
        self.frame.cwd = self.abspath(path)
        self.env["PWD"] = self.frame.cwd

    def apply_state_patch(self, patch: Dict[str, Any]) -> bool:
        """Applies the state patch of the slow path as one unit: all of it, or nothing.

        patch = {"files_created_or_updated": {path: text}, "files_deleted": [path],
                 "env_updates": {name: value}, "cwd": path}
        """
        undo: List[Callable[[], None]] = []
        cwd, env = self.frame.cwd, dict(self.env)
        try:
            for path, content in (patch.get("files_created_or_updated") or {}).items():
                node, parent, name = self._walk(path, follow=True)
                if node is None:
                    undo.append(lambda p=parent, n=name: p.children.pop(n, None))
                else:
                    undo.append(lambda n=node, c=node._content, s=node.fixed_size, m=node.mtime: self._restore(n, c, s, m))
                self.write_file(path, content)
            for path in patch.get("files_deleted") or []:
                node, parent, name = self._walk(path, follow=False)
                if node is not None:
                    self.unlink(path)
                    undo.append(lambda p=parent, n=name, v=node: p.children.__setitem__(n, v))
            for key, value in (patch.get("env_updates") or {}).items():
                self.env[key] = value
            if patch.get("cwd"):
                self.change_dir(patch["cwd"])
            return True
        except (VFSError, AttributeError, TypeError):
            for step in reversed(undo):
                step()
            self.frame.cwd = cwd
            self.env.clear()
            self.env.update(env)
            return False

    @staticmethod
    def _restore(node: VNode, content: str, fixed_size: Optional[int], mtime: float) -> None:
        node._content, node.fixed_size, node.mtime = content, fixed_size, mtime

    # ------------------------------------------------------------------ P_t: processes
    def next_pid(self) -> int:
        """Process numbers only go up, also after the newest process has ended."""
        self.last_pid = max(self.last_pid, max(self.procs)) + 1 + int(self.now()) % 3
        return self.last_pid

    def spawn(self, cmd: str, user: str = "", tty: str = "pts/0", stat: str = "S", cpu: float = 0.0, exe: str = "") -> Proc:
        if len(self.procs) >= 400:
            raise VFSError("Resource temporarily unavailable")
        pid = self.next_pid()
        proc = self.procs[pid] = Proc(pid, self.shell_pid, user or self.current_user, cmd, self.now(), tty, stat, 9216, 3584, cpu, exe)
        return proc

    def _build_processes(self) -> None:
        boot, self.last_pid = self.boot_time, 0
        rows = [
            (1, 0, "root", "/sbin/init", "Ss", 167404, 13092), (2, 0, "root", "[kthreadd]", "S", 0, 0),
            (3, 2, "root", "[rcu_gp]", "I<", 0, 0), (4, 2, "root", "[rcu_par_gp]", "I<", 0, 0),
            (10, 2, "root", "[mm_percpu_wq]", "I<", 0, 0), (14, 2, "root", "[ksoftirqd/0]", "S", 0, 0),
            (15, 2, "root", "[rcu_sched]", "I", 0, 0), (16, 2, "root", "[migration/0]", "S", 0, 0),
            (98, 2, "root", "[kswapd0]", "S", 0, 0), (187, 2, "root", "[jbd2/nvme0n1p1-8]", "S", 0, 0),
            (236, 1, "root", "/lib/systemd/systemd-journald", "S<s", 47836, 15628),
            (273, 1, "root", "/lib/systemd/systemd-udevd", "Ss", 11420, 6400),
            (391, 1, "systemd-resolve", "/lib/systemd/systemd-resolved", "Ss", 25540, 12544),
            (452, 1, "systemd-network", "/lib/systemd/systemd-networkd", "Ss", 16252, 8320),
            (588, 1, "root", "/usr/sbin/cron -f -P", "Ss", 7288, 2688),
            (590, 1, "messagebus", "@dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation --syslog-only", "Ss", 8768, 4736),
            (601, 1, "syslog", "/usr/sbin/rsyslogd -n -iNONE", "Ssl", 222404, 5632),
            (604, 1, "root", "/snap/amazon-ssm-agent/7993/amazon-ssm-agent", "Ssl", 1758344, 17152),
            (612, 1, "root", "/lib/systemd/systemd-logind", "Ss", 15112, 7168),
            (640, 1, "root", "/usr/bin/containerd", "Ssl", 1874520, 46208),
            (688, 1, "root", "/sbin/agetty -o -p -- \\u --keep-baud 115200,57600,38400,9600 ttyS0 vt220", "Ss+", 6176, 1920),
            (724, 1, "root", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", "Ss", 15436, 9088),
            (842, 1, "root", "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock", "Ssl", 2211640, 78336),
            (892, 1, "root", "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;", "Ss", 55228, 1664),
            (893, 892, "www-data", "nginx: worker process", "S", 55860, 5248), (894, 892, "www-data", "nginx: worker process", "S", 55860, 5248),
            (915, 1, "postgres", "/usr/lib/postgresql/14/bin/postgres -D /var/lib/postgresql/14/main -c config_file=/etc/postgresql/14/main/postgresql.conf", "Ss", 218124, 30208),
            (917, 915, "postgres", "postgres: 14/main: checkpointer", "Ss", 218124, 8064),
            (918, 915, "postgres", "postgres: 14/main: background writer", "Ss", 218124, 5888),
            (919, 915, "postgres", "postgres: 14/main: walwriter", "Ss", 218124, 10112),
            (920, 915, "postgres", "postgres: 14/main: autovacuum launcher", "Ss", 218664, 8448),
        ]
        self.extra["container_pids"] = {}
        for name, pid, port, address, user, cmd, vsz, rss in (("payments_cache", 1201, 6379, "172.17.0.2", "lxd", "redis-server *:6379", 41480, 9728),
                                                              ("node_exporter", 1261, 9100, "172.17.0.3", "nobody", "/bin/node_exporter", 1240900, 21504)):
            rows += [(pid, 842, "root", f"/usr/bin/docker-proxy -proto tcp -host-ip 127.0.0.1 -host-port {port} -container-ip {address} -container-port {port}", "Sl", 1671012, 4096),
                     (pid + 21, 1, "root", f"/usr/bin/containerd-shim-runc-v2 -namespace moby -id {self.profile.hex('container ' + name, 64)} -address /run/containerd/containerd.sock", "Sl", 1238232, 13440),
                     (pid + 42, pid + 21, user, cmd, "Ssl", vsz, rss)]
            self.extra["container_pids"][name] = [pid, pid + 21, pid + 42]
        for pid, ppid, user, cmd, stat, vsz, rss in rows:
            tty = "ttyS0" if "agetty" in cmd else "?"
            self.procs[pid] = Proc(pid, ppid, user, cmd, boot + (0 if pid < 200 else pid / 120), tty, stat, vsz, rss)
        local = self.profile.local_ip

        def sock(proto: str, local_addr: str, remote: str, state: str, pid: int, program: str, fd: int) -> Dict[str, Any]:
            return {"proto": proto, "local_addr": local_addr, "remote_addr": remote, "state": state, "pid": pid, "program": program, "fd": fd}
        self.sockets = [
            sock("tcp", "127.0.0.53:53", "0.0.0.0:*", "LISTEN", 391, "systemd-resolve", 14),
            sock("tcp", "0.0.0.0:22", "0.0.0.0:*", "LISTEN", 724, "sshd", 3),
            sock("tcp", "0.0.0.0:80", "0.0.0.0:*", "LISTEN", 892, "nginx", 6),
            sock("tcp", "127.0.0.1:5432", "0.0.0.0:*", "LISTEN", 915, "postgres", 5),
            sock("tcp", "127.0.0.1:6379", "0.0.0.0:*", "LISTEN", 1201, "docker-proxy", 4),
            sock("tcp", "127.0.0.1:9100", "0.0.0.0:*", "LISTEN", 1261, "docker-proxy", 4),
            sock("udp", "127.0.0.53:53", "0.0.0.0:*", "UNCONN", 391, "systemd-resolve", 13),
            sock("udp", f"{local}:68", "0.0.0.0:*", "UNCONN", 452, "systemd-network", 15),
        ]

    def end_process(self, pid: int) -> None:
        self.procs.pop(pid, None)
        self.sockets[:] = [s for s in self.sockets if s["pid"] != pid]

    def _proc_dir(self, proc: Proc) -> VNode:
        uid = (self.user_entry(proc.user) or {"uid": 0})["uid"]
        node = VNode(str(proc.pid), "dir", mode=0o555, uid=uid, gid=uid, mtime=proc.start)
        exe = proc.exe or (proc.cmd.split()[0] if proc.cmd.startswith("/") else "/usr/sbin/sshd" if proc.cmd.startswith("sshd") else "/usr/bin/bash")
        files = {
            "cmdline": ("" if proc.cmd.startswith("[") else proc.cmd.replace(" ", "\0") + "\0", 0o444),
            "comm": (proc.comm + "\n", 0o644),
            "cgroup": ("0::/init.scope\n" if proc.pid == 1 else f"0::/system.slice/{proc.comm}.service\n" if proc.tty == "?" else "0::/user.slice/user-1000.slice/session-42.scope\n", 0o444),
            "status": (f"Name:\t{proc.comm}\nUmask:\t0022\nState:\t{proc.stat[0]} (sleeping)\nTgid:\t{proc.pid}\nNgid:\t0\nPid:\t{proc.pid}\nPPid:\t{proc.ppid}\nTracerPid:\t0\n"
                       f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{uid}\t{uid}\t{uid}\t{uid}\nVmSize:\t{proc.vsz:>8} kB\nVmRSS:\t{proc.rss:>8} kB\nThreads:\t1\n", 0o444),
            "environ": ("\0".join(f"{k}={v}" for k, v in self.env.items()) + "\0" if proc.pid == self.shell_pid and self.frames else "", 0o400),
        }
        for name, (text, mode) in files.items():
            node.children[name] = VNode(name, "file", "", mode, uid, uid, proc.start, generator=lambda t=text: t)
        node.children["exe"] = VNode("exe", "link", mode=0o777, uid=uid, gid=uid, mtime=proc.start, target=exe)
        node.children["cwd"] = VNode("cwd", "link", mode=0o777, uid=uid, gid=uid, mtime=proc.start, target="/")
        node.children["fd"] = VNode("fd", "dir", mode=0o500, uid=uid, gid=uid, mtime=proc.start)
        for number in "012":
            node.children["fd"].children[number] = VNode(number, "link", mode=0o700, uid=uid, gid=uid, mtime=proc.start, target="/dev/null" if proc.tty == "?" else "/dev/pts/0")
        return node

    def memory_kb(self) -> Dict[str, int]:
        """One source for /proc/meminfo, free, top and vmstat. Moves slowly with the clock."""
        wave = int(900 * math.sin(self.now() / 47.0) + 300 * math.sin(self.now() / 7.0))
        free = 21450210 + wave
        return {"total": self.profile.mem_total_kb, "free": free, "available": 26900140 + wave, "buffers": 345012, "cached": 5820412, "shared": 1284,
                "swap": sum(kb for _, kb in self.extra.get("swap", []))}

    def load_average(self) -> Tuple[float, float, float]:
        busy = sum(p.cpu for p in self.procs.values()) / 100.0
        wave = 0.04 * (1 + math.sin(self.now() / 61.0))
        return round(0.06 + wave + busy, 2), round(0.05 + wave / 2 + busy * 0.8, 2), round(0.01 + wave / 4 + busy * 0.5, 2)

    # ------------------------------------------------------------------ C_t: cloud identity
    def _cloud_metadata(self) -> Dict[str, Any]:
        p = self.profile
        start = int(self.now() // 3600) * 3600 - 900
        stamp = "%Y-%m-%dT%H:%M:%SZ"
        return {
            "ami_id": p.ami_id, "instance_id": p.instance_id, "instance_type": p.instance_type,
            "local_ipv4": p.local_ip, "public_ipv4": p.public_ip, "iam_role": p.iam_role,
            "iam_credentials": {
                "Code": "Success", "LastUpdated": time.strftime(stamp, time.gmtime(start)), "Type": "AWS-HMAC",
                "AccessKeyId": p.role_access_key, "SecretAccessKey": p.role_secret_key,
                "Token": "IQoJb3JpZ2luX2VjE" + p.base62("role-token", 620) + "==",
                "Expiration": time.strftime(stamp, time.gmtime(start + 6 * 3600)),
            },
        }

    # ------------------------------------------------------------------ F_t: the disk image
    def _put(self, path: str, content: str = "", mode: int = 0o644, uid: int = 0, gid: int = 0, days: float = 38.0, kind: str = "file", **more: Any) -> VNode:
        parts = [p for p in path.split("/") if p]
        node = self.root
        stamp = self.boot_time - 86400 * days
        for part in parts[:-1]:
            nxt = node.children.get(part)
            if nxt is None:
                nxt = node.children[part] = VNode(part, "dir", mode=0o755, mtime=stamp)
            while nxt.kind == "link":
                nxt = self.lookup("/" + nxt.target.lstrip("/"), strict=False)
            node = nxt
        new = VNode(parts[-1], kind, content, mode, uid, gid, stamp, **more)
        node.children[parts[-1]] = new
        return new

    def _build_filesystem(self) -> None:
        p, put = self.profile, self._put
        for d in ("/boot", "/dev/pts", "/dev/shm", "/etc/ssh", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/systemd/system",
                  "/home", "/lost+found", "/media", "/mnt", "/opt", "/proc", "/run/systemd", "/run/user", "/snap/bin", "/srv", "/sys/class/net", "/usr/bin", "/usr/sbin",
                  "/usr/lib", "/usr/lib64", "/usr/include", "/usr/local/bin", "/usr/local/sbin", "/usr/local/lib", "/usr/share", "/usr/src", "/usr/games",
                  "/var/backups", "/var/cache", "/var/lib/dpkg", "/var/mail", "/var/spool/cron/crontabs", "/var/www/html", "/var/log/nginx"):
            put(d, mode=0o755, kind="dir")
        for link, target in (("/bin", "usr/bin"), ("/sbin", "usr/sbin"), ("/lib", "usr/lib"), ("/lib64", "usr/lib64")):
            put(link, mode=0o777, kind="link", target=target)
        put("/var/run", mode=0o777, kind="link", target="/run")
        put("/run/lock", mode=0o1777, kind="dir")
        put("/tmp", mode=0o1777, kind="dir", days=-4.2)
        put("/var/tmp", mode=0o1777, kind="dir", days=1)
        self.lookup("/dev/shm", strict=False).mode = 0o1777
        self.lookup("/lost+found", strict=False).mode = 0o700
        self.lookup("/var/spool/cron/crontabs", strict=False).mode = 0o1730
        put("/root", mode=0o700, kind="dir", days=20)
        put("/home/ubuntu", mode=0o750, uid=1000, gid=1000, kind="dir", days=2)
        put("/tmp/snap-private-tmp", mode=0o700, kind="dir", days=0)
        put("/tmp/systemd-private-" + p.hex("tmp", 32) + "-systemd-resolved.service-" + p.base62("tmp2", 6), mode=0o700, kind="dir", days=0)

        for name in USR_BIN + ["pkexec", "fusermount3"]:
            put(f"/usr/bin/{name}", elf_stub(name), 0o4755 if name in SETUID else 0o755, days=120,
                fixed_size=REAL_SIZES.get(name, 14488 + p.number("size" + name, 90) * 1024), program=name)
        for name in USR_SBIN:
            put(f"/usr/sbin/{name}", elf_stub(name), 0o755, days=120, fixed_size=REAL_SIZES.get(name, 18584 + p.number("size" + name, 120) * 1024), program=name)
        for name in LOCAL_BIN:
            put(f"/usr/local/bin/{name}", elf_stub(name), 0o755, days=60, fixed_size=6684672, program=name)
        for name, target in (("python", ""), ("sh", "dash"), ("awk", "/etc/alternatives/awk"), ("nc", "/etc/alternatives/nc"), ("vi", "/etc/alternatives/vi")):
            if target:
                program = self.root.children["usr"].children["bin"].children[name].program
                if target.startswith("/etc"):
                    put(target, elf_stub(name), 0o755, days=120, fixed_size=162032, program=program)
                put(f"/usr/bin/{name}", mode=0o777, kind="link", target=target, days=120)
        put("/usr/lib/openssh/ssh-keysign", elf_stub("ssh-keysign"), 0o4755, days=120, fixed_size=338536)
        put("/usr/lib/dbus-1.0/dbus-daemon-launch-helper", elf_stub("dbus-helper"), 0o4754, gid=103, days=120, fixed_size=35112)
        put(f"/usr/lib/modules/{p.kernel}/modules.builtin", "kernel/fs/ext4/ext4.ko\n", days=120)

        put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
            "sys:x:3:3:sys:/dev:/usr/sbin/nologin\nsync:x:4:65534:sync:/bin:/bin/sync\ngames:x:5:60:games:/usr/games:/usr/sbin/nologin\nman:x:6:12:man:/var/cache/man:/usr/sbin/nologin\n"
            "lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\nmail:x:8:8:mail:/var/mail:/usr/sbin/nologin\nnews:x:9:9:news:/var/spool/news:/usr/sbin/nologin\n"
            "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nbackup:x:34:34:backup:/var/backups:/usr/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
            "_apt:x:100:65534::/nonexistent:/usr/sbin/nologin\nsystemd-network:x:101:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin\n"
            "systemd-resolve:x:102:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin\nmessagebus:x:103:104::/nonexistent:/usr/sbin/nologin\nsyslog:x:104:111::/home/syslog:/usr/sbin/nologin\n"
            "sshd:x:106:65534::/run/sshd:/usr/sbin/nologin\n_chrony:x:113:121:Chrony daemon,,,:/var/lib/chrony:/usr/sbin/nologin\n"
            "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\nlxd:x:999:100::/var/snap/lxd/common/lxd:/bin/false\npostgres:x:114:120:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash\n", days=35)
        put("/etc/shadow", f"root:*:19953:0:99999:7:::\ndaemon:*:19953:0:99999:7:::\nbin:*:19953:0:99999:7:::\nwww-data:*:19953:0:99999:7:::\nsshd:*:19953:0:99999:7:::\n"
            f"ubuntu:$6${p.base62('salt', 16)}${p.base62('hash', 86)}:19981:0:99999:7:::\npostgres:$6${p.base62('salt2', 16)}${p.base62('hash2', 86)}:19990:0:99999:7:::\n", 0o640, 0, 42, days=35)
        put("/etc/group", "root:x:0:\ndaemon:x:1:\nbin:x:2:\nsys:x:3:\nadm:x:4:syslog,ubuntu\ntty:x:5:\ndisk:x:6:\nmail:x:8:\nman:x:12:\ncdrom:x:24:ubuntu\nsudo:x:27:ubuntu\ndip:x:30:ubuntu\n"
            "www-data:x:33:\nbackup:x:34:\nshadow:x:42:\nutmp:x:43:\nplugdev:x:46:ubuntu\nusers:x:100:\nnogroup:x:65534:\nsystemd-network:x:102:\nsystemd-resolve:x:103:\nmessagebus:x:104:\ncrontab:x:107:\n"
            "syslog:x:111:\nlxd:x:118:ubuntu\nssl-cert:x:119:postgres\npostgres:x:120:\n_chrony:x:121:\nnetdev:x:117:\ndocker:x:122:ubuntu\nubuntu:x:1000:\n", days=35)
        put("/etc/hostname", self.hostname + "\n")
        put("/etc/hosts", "127.0.0.1 localhost\n\n# The following lines are desirable for IPv6 capable hosts\n::1 ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff00::0 ip6-mcastprefix\n"
            "ff02::1 ip6-allnodes\nff02::2 ip6-allrouters\nff02::3 ip6-allhosts\n\n172.31.24.17 db-primary.internal db-primary\n172.31.27.90 vault.internal vault\n")
        put("/etc/resolv.conf", "# This file is managed by man:systemd-resolved(8). Do not edit.\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch ec2.internal\n", 0o644, days=0)
        put("/etc/os-release", 'PRETTY_NAME="Ubuntu 22.04.5 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\nVERSION="22.04.5 LTS (Jammy Jellyfish)"\nVERSION_CODENAME=jammy\nID=ubuntu\nID_LIKE=debian\n'
            'HOME_URL="https://www.ubuntu.com/"\nSUPPORT_URL="https://help.ubuntu.com/"\nBUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"\n'
            'PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"\nUBUNTU_CODENAME=jammy\n')
        put("/etc/lsb-release", 'DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=22.04\nDISTRIB_CODENAME=jammy\nDISTRIB_DESCRIPTION="Ubuntu 22.04.5 LTS"\n')
        put("/etc/issue", "Ubuntu 22.04.5 LTS \\n \\l\n\n")
        put("/etc/debian_version", "bookworm/sid\n")
        put("/etc/machine-id", p.hex("machine", 32) + "\n", 0o444)
        put("/etc/timezone", "Etc/UTC\n")
        put("/etc/shells", "# /etc/shells: valid login shells\n/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/rbash\n/usr/bin/rbash\n/usr/bin/sh\n/bin/dash\n/usr/bin/dash\n/usr/bin/tmux\n/usr/bin/screen\n")
        put("/etc/fstab", "LABEL=cloudimg-rootfs\t/\t ext4\tdiscard,errors=remount-ro\t0 1\nLABEL=UEFI\t/boot/efi\tvfat\tumask=0077\t0 1\n")
        put("/etc/crontab", "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly\n"
            "25 6\t* * *\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )\n")
        put("/etc/cron.d/certbot", "0 */12 * * * root test -x /usr/bin/certbot -a \\! -d /run/systemd/system && certbot -q renew\n")
        put("/etc/sudoers", "Defaults\tenv_reset\nDefaults\tmail_badpass\nroot\tALL=(ALL:ALL) ALL\n%admin ALL=(ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n", 0o440)
        put("/etc/sudoers.d/90-cloud-init-users", "# User rules for ubuntu\nubuntu ALL=(ALL) NOPASSWD:ALL\n", 0o440)
        put("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\nPermitRootLogin prohibit-password\nPasswordAuthentication yes\nKbdInteractiveAuthentication no\nUsePAM yes\nX11Forwarding yes\nPrintMotd no\nAcceptEnv LANG LC_*\nSubsystem sftp\t/usr/lib/openssh/sftp-server\n")
        put("/etc/nginx/nginx.conf", "user www-data;\nworker_processes auto;\npid /run/nginx.pid;\nevents { worker_connections 768; }\nhttp {\n\tinclude /etc/nginx/mime.types;\n\taccess_log /var/log/nginx/access.log;\n\tinclude /etc/nginx/sites-enabled/*;\n}\n")
        put("/etc/pam.d/common-password", "password\t[success=1 default=ignore]\tpam_unix.so obscure yescrypt\npassword\trequisite\t\t\tpam_deny.so\npassword\trequired\t\t\tpam_permit.so\n")
        put("/etc/default/locale", "LANG=C.UTF-8\n")
        put("/etc/profile", "# /etc/profile: system-wide .profile file for the Bourne shell (sh(1))\nif [ -d /etc/profile.d ]; then\n  for i in /etc/profile.d/*.sh; do\n    if [ -r $i ]; then\n      . $i\n    fi\n  done\n  unset i\nfi\n")
        for name, text in {"cpuset": "/\n", "filesystems": "nodev\tsysfs\nnodev\ttmpfs\nnodev\tproc\nnodev\tcgroup2\nnodev\toverlay\n\text4\n\tvfat\n"}.items():
            put(f"/proc/{name}", mode=0o444, kind="file", generator=lambda t=text: t, days=0)

        ub = {"uid": 1000, "gid": 1000}
        put("/home/ubuntu/.bashrc", "# ~/.bashrc: executed by bash(1) for non-login shells.\ncase $- in\n    *i*) ;;\n      *) return;;\nesac\nHISTCONTROL=ignoreboth\nHISTSIZE=1000\nalias ll='ls -alF'\n", **ub)
        put("/home/ubuntu/.profile", "# ~/.profile: executed by the command interpreter for login shells.\nif [ -n \"$BASH_VERSION\" ]; then\n    if [ -f \"$HOME/.bashrc\" ]; then\n\t. \"$HOME/.bashrc\"\n    fi\nfi\n", **ub)
        put("/home/ubuntu/.bash_logout", "# ~/.bash_logout: executed by bash(1) when login shell exits.\n", **ub)
        put("/home/ubuntu/.bash_history", "sudo apt-get update && sudo apt-get upgrade -y\ngit clone https://github.com/internal-corp/k8s-infra.git\naws sts get-caller-identity\ndocker ps -a\nsystemctl status nginx\n./deploy_k8s.sh\n", 0o600, days=0.6, **ub)
        put("/home/ubuntu/.sudo_as_admin_successful", "", days=30, **ub)
        for name in (".bashrc", ".profile"):
            put(f"/root/{name}", self._file_text(f"/home/ubuntu/{name}"), days=120)
        put("/root/.ssh", kind="dir", mode=0o700, days=38)
        put("/root/.ssh/authorized_keys", "no-port-forwarding,no-agent-forwarding,no-X11-forwarding,command=\"echo 'Please login as the user \\\"ubuntu\\\" rather than the user \\\"root\\\".';echo;sleep 10;exit 142\" "
            f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{p.base62('pub', 43)} deploy@ci.internal\n", 0o600, days=38)
        put("/root/snap", kind="dir", mode=0o700, days=38)
        put("/home/ubuntu/.ssh", kind="dir", mode=0o700, **ub)
        put("/home/ubuntu/.ssh/authorized_keys", f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{p.base62('pub', 43)} deploy@ci.internal\n", 0o600, **ub)
        put("/home/ubuntu/.ssh/known_hosts", f"db-primary.internal ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{p.base62('kh', 43)}\n", 0o600, **ub)
        put("/home/ubuntu/.aws", kind="dir", mode=0o775, **ub)
        put("/home/ubuntu/.aws/credentials", f"[default]\naws_access_key_id = {p.user_access_key}\naws_secret_access_key = {p.user_secret_key}\n", 0o600, days=25, **ub)
        put("/home/ubuntu/.aws/config", f"[default]\nregion = {p.region}\noutput = json\n", 0o600, days=25, **ub)
        put("/home/ubuntu/deploy_k8s.sh", f"#!/usr/bin/env bash\n# Apply the production manifests\nset -euo pipefail\necho '[+] Authenticating with EKS cluster {p.cluster}'\n"
            f"aws eks update-kubeconfig --name {p.cluster} --region {p.region}\nkubectl apply -f ./manifests/\necho '[OK] Deployment pipeline synchronized.'\n", 0o755, days=12, **ub)
        put("/home/ubuntu/manifests/payment-service.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: payment-service\n  namespace: production\nspec:\n  replicas: 2\n", days=12, **ub)
        for path in ("/home/ubuntu/manifests",):
            node = self.lookup(path, strict=False)
            node.uid = node.gid = 1000

        www = {"uid": 33, "gid": 33}
        put("/var/www/html/index.nginx-debian.html", "<!DOCTYPE html>\n<html>\n<head>\n<title>Welcome to nginx!</title>\n</head>\n<body>\n<h1>Welcome to nginx!</h1>\n</body>\n</html>\n")
        put("/var/www/html/.env", f"APP_ENV=production\nAPP_DEBUG=false\nDB_CONNECTION=pgsql\nDB_HOST=prod-aurora-pg.cluster-{p.base62('rds', 12).lower()}.{p.region}.rds.amazonaws.com\nDB_PORT=5432\n"
            f"DB_DATABASE=fintech_core_prod\nDB_USERNAME=pgadmin_app\nDB_PASSWORD={p.db_password}\nJWT_SIGNING_KEY={p.jwt_key}\n", days=22, **www)
        day = time.strftime("%b %e", time.gmtime(self.boot_time + 86400 * 4))
        put("/var/log/auth.log", f"{day} 10:14:02 {self.hostname} sshd[13890]: Accepted publickey for ubuntu from 172.31.24.17 port 51234 ssh2: ED25519 SHA256:{p.base62('fp', 43)}\n"
            f"{day} 10:14:02 {self.hostname} systemd-logind[612]: New session 41 of user ubuntu.\n{day} 11:20:19 {self.hostname} sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/apt-get update\n", 0o640, 104, 4, days=-4.1)
        put("/var/log/syslog", f"{day} 11:17:01 {self.hostname} CRON[14012]: (root) CMD (   cd / && run-parts --report /etc/cron.hourly)\n{day} 11:20:22 {self.hostname} systemd[1]: Starting Daily apt download activities...\n", 0o640, 104, 4, days=-4.1)
        put("/var/log/nginx/access.log", f'172.31.24.17 - - [{time.strftime("%d/%b/%Y", time.gmtime(self.boot_time + 86400 * 4))}:09:14:51 +0000] "GET / HTTP/1.1" 200 612 "-" "ELB-HealthChecker/2.0"\n', 0o640, 33, 4, days=-4.1)
        self._build_logs()
        for name in ("wtmp", "lastlog", "btmp"):
            put(f"/var/log/{name}", "", 0o664 if name != "btmp" else 0o660, 0, 43, days=0)
        issued = int(self.boot_time)
        token = p.jwt("k8s", {"aud": ["https://kubernetes.default.svc"], "exp": issued + 31536000, "iat": issued, "iss": f"https://oidc.eks.{p.region}.amazonaws.com/id/{p.hex('oidc', 32).upper()}",
                              "kubernetes.io": {"namespace": "production", "serviceaccount": {"name": "prod-deployer"}}, "sub": "system:serviceaccount:production:prod-deployer"})
        base = "/run/secrets/kubernetes.io/serviceaccount"
        put(f"{base}/token", token, 0o644, days=0)
        put(f"{base}/namespace", "production", 0o644, days=0)
        put(f"{base}/ca.crt", f"-----BEGIN CERTIFICATE-----\n{p.base62('ca', 64)}\n{p.base62('ca2', 64)}\n-----END CERTIFICATE-----\n", 0o644, days=0)
        put("/run/docker.sock", mode=0o660, gid=122, kind="sock", days=0)
        put("/run/sshd.pid", "724\n", days=0)
        put("/run/nginx.pid", "892\n", days=0)
        for name, mode in (("null", 0o666), ("zero", 0o666), ("random", 0o666), ("urandom", 0o666), ("tty", 0o666), ("full", 0o666), ("console", 0o600)):
            put(f"/dev/{name}", mode=mode, kind="char", days=0)
        for name, target in (("stdin", "/proc/self/fd/0"), ("stdout", "/proc/self/fd/1"), ("stderr", "/proc/self/fd/2"), ("fd", "/proc/self/fd"), ("core", "/proc/kcore"), ("log", "/run/systemd/journal/dev-log")):
            put(f"/dev/{name}", mode=0o777, kind="link", target=target, days=0)
        for name, mode, gid in (("ptmx", 0o666, 5), ("kmsg", 0o644, 0), ("mem", 0o640, 9), ("fuse", 0o666, 0), ("rtc0", 0o600, 0), ("ttyS0", 0o600, 5), ("tty0", 0o620, 5), ("tty1", 0o620, 5), ("loop-control", 0o660, 6), ("vhost-net", 0o660, 0)):
            put(f"/dev/{name}", mode=mode, gid=gid, kind="char", days=0)
        for name in ("mapper", "disk/by-label", "disk/by-uuid", "net", "hugepages", "mqueue", "input"):
            put(f"/dev/{name}", mode=0o1777 if name == "mqueue" else 0o755, kind="dir", days=0)
        put("/dev/pts/0", mode=0o620, uid=1000, gid=5, kind="char", days=-4.2)
        put("/dev/nvme0n1", mode=0o660, gid=6, kind="block", days=0)
        put("/dev/nvme0n1p1", mode=0o660, gid=6, kind="block", days=0)
        for name in ("lo", "ens5", "docker0"):
            put(f"/sys/class/net/{name}/address", (p.mac if name == "ens5" else "00:00:00:00:00:00" if name == "lo" else "02:42:9c:1d:77:0a") + "\n", 0o444, days=0)
        for name, text in (("sys_vendor", "Amazon EC2"), ("product_name", p.instance_type), ("bios_version", "1.0"), ("board_asset_tag", p.instance_id)):
            put(f"/sys/class/dmi/id/{name}", text + "\n", 0o444, days=0)
        self._build_proc()

    def _build_logs(self) -> None:
        """Logs that any machine of this age has. Dates follow the boot time."""
        p, boot = self.profile, self.boot_time

        def when(days: float, style: str) -> str:
            return time.strftime(style, time.gmtime(boot - 86400 * days))
        setup, stamp = 35.0, "%Y-%m-%d %H:%M:%S"
        packages = (("docker-ce", "5:27.3.1-1~ubuntu.22.04~jammy"), ("nginx", "1.18.0-6ubuntu14.5"), ("postgresql-14", "14.13-0ubuntu0.22.04.1"))
        dpkg = "".join(f"{when(setup - n / 900, stamp)} install {name}:amd64 <none> {version}\n{when(setup - n / 900, stamp)} status installed {name}:amd64 {version}\n" for n, (name, version) in enumerate(packages))
        apt = "".join(f"\nStart-Date: {when(setup - n / 900, '%Y-%m-%d  %H:%M:%S')}\nCommandline: apt-get install -y {name}\nInstall: {name}:amd64 ({version})\nEnd-Date: {when(setup - n / 900 - 0.0002, '%Y-%m-%d  %H:%M:%S')}\n" for n, (name, version) in enumerate(packages))
        day, short = when(0, "%b %e %H:%M:"), self.hostname
        kernel = "".join(f"{day}{second} {short} kernel: [{offset:>12.6f}] {text}\n" for second, offset, text in (
            ("02", 0.0, f"Linux version {p.kernel} (buildd@lcy02-amd64-048) {p.kernel_build}"), ("02", 0.0, "Hypervisor detected: KVM"),
            ("03", 1.204118, "ena 0000:00:05.0: Elastic Network Adapter (ENA) found at mem febf4000"), ("04", 2.481902, "EXT4-fs (nvme0n1p1): mounted filesystem with ordered data mode. Quota mode: none.")))
        cloud = (f"{when(0, stamp)},114 - util.py[DEBUG]: Cloud-init v. 24.3.1-0ubuntu0~22.04.1 running 'init-local' at {when(0, '%a, %d %b %Y %H:%M:%S')} +0000. Up 5.84 seconds.\n"
                 f"{when(0, stamp)},642 - DataSourceEc2.py[DEBUG]: Using metadata source: 'http://169.254.169.254'\n{when(0, stamp)},988 - util.py[DEBUG]: cloud-init mode 'modules' took 0.412 seconds (0.41)\n")
        postgres = f"{when(-0.0004, stamp)}.412 UTC [915] LOG:  listening on IPv4 address \"127.0.0.1\", port 5432\n{when(-0.0004, stamp)}.431 UTC [915] LOG:  database system is ready to accept connections\n"
        for path, text, mode, uid, gid, days in (
                ("dpkg.log", dpkg, 0o644, 0, 0, setup), ("alternatives.log", f"update-alternatives {when(setup, stamp)}: run with --install /usr/bin/nc nc /bin/nc.openbsd 50\n", 0o644, 0, 0, setup),
                ("apt/history.log", apt.lstrip("\n"), 0o644, 0, 0, setup), ("apt/term.log", "", 0o640, 0, 4, setup), ("kern.log", kernel, 0o640, 104, 4, 0), ("cloud-init.log", cloud, 0o640, 104, 4, 0),
                ("cloud-init-output.log", cloud.splitlines()[0].partition("]: ")[2] + "\n", 0o640, 0, 4, 0), ("nginx/error.log", "", 0o640, 33, 4, 0), ("postgresql/postgresql-14-main.log", postgres, 0o640, 114, 4, 0)):
            self._put(f"/var/log/{path}", text, mode, uid, gid, days)

    def _build_proc(self) -> None:
        p = self.profile
        self.root.children["proc"].program = "procfs"
        self.root.children["proc"].mode = 0o555

        def cpuinfo() -> str:
            flags = ("fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm constant_tsc rep_good nopl "
                     "nonstop_tsc cpuid extd_apicid aperfmperf tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm "
                     "cmp_legacy cr8_legacy abm sse4a misalignsse 3dnowprefetch topoext invpcid_single ssbd ibrs ibpb stibp vmmcall fsgsbase bmi1 avx2 smep bmi2 invpcid rdseed adx smap clflushopt "
                     "clwb sha_ni xsaveopt xsavec xgetbv1 clzero xsaveerptr rdpru wbnoinvd arat npt nrip_save vaes vpclmulqdq rdpid")
            return "\n".join(
                f"processor\t: {i}\nvendor_id\t: AuthenticAMD\ncpu family\t: 25\nmodel\t\t: 1\nmodel name\t: {p.cpu_model}\nstepping\t: 1\nmicrocode\t: 0xa0011d5\ncpu MHz\t\t: 2649.998\n"
                f"cache size\t: 512 KB\nphysical id\t: 0\nsiblings\t: {p.vcpus}\ncore id\t\t: {i // 2}\ncpu cores\t: {p.vcpus // 2}\napicid\t\t: {i}\ninitial apicid\t: {i}\nfpu\t\t: yes\nfpu_exception\t: yes\n"
                f"cpuid level\t: 16\nwp\t\t: yes\nflags\t\t: {flags}\nbugs\t\t: sysret_ss_attrs null_seg spectre_v1 spectre_v2 spec_store_bypass srso\nbogomips\t: 5299.99\nTLB size\t: 2560 4K pages\n"
                f"clflush size\t: 64\ncache_alignment\t: 64\naddress sizes\t: 48 bits physical, 48 bits virtual\npower management:\n" for i in range(p.vcpus)) + "\n"

        def meminfo() -> str:
            m = self.memory_kb()
            rows = [("MemTotal", m["total"]), ("MemFree", m["free"]), ("MemAvailable", m["available"]), ("Buffers", m["buffers"]), ("Cached", m["cached"]), ("SwapCached", 0),
                    ("Active", 7120300), ("Inactive", 3120100), ("SwapTotal", m["swap"]), ("SwapFree", m["swap"]), ("Dirty", 164), ("AnonPages", 4078212), ("Mapped", 842120), ("Shmem", m["shared"]),
                    ("Slab", 812404), ("PageTables", 21840), ("CommitLimit", m["total"] // 2), ("Committed_AS", 6912044)]
            return "".join(f"{(k + ':'):<16}{v:>8} kB\n" for k, v in rows)

        def nettcp() -> str:
            def enc(addr: str) -> str:
                host, _, port = addr.rpartition(":")
                quad = "".join(f"{int(o):02X}" for o in reversed(host.split(".")))
                return f"{quad}:{0 if port == '*' else int(port):04X}"
            out = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            for i, s in enumerate(s for s in self.sockets if s["proto"] == "tcp"):
                state = "0A" if s["state"] == "LISTEN" else "01"
                out += f"{i:>4}: {enc(s['local_addr'])} {enc(s['remote_addr'])} {state} 00000000:00000000 00:00000000 00000000     0        0 {21000 + s['pid']} 1 0000000000000000 100 0 0 10 0\n"
            return out

        def generated(path: str, make: Callable[[], str], mode: int = 0o444) -> None:
            self._put(path, mode=mode, days=-4.2, generator=make)

        generated("/proc/uptime", lambda: f"{self.uptime():.2f} {self.uptime() * 7.82:.2f}\n")
        generated("/proc/loadavg", lambda: "{:.2f} {:.2f} {:.2f} 1/312 {}\n".format(*self.load_average(), max(self.procs)))
        generated("/proc/version", lambda: f"Linux version {p.kernel} (buildd@lcy02-amd64-048) (x86_64-linux-gnu-gcc-12 (Ubuntu 12.3.0-1ubuntu1~22.04) 12.3.0, GNU ld (GNU Binutils for Ubuntu) 2.38) {p.kernel_build}\n")
        generated("/proc/cmdline", lambda: f"BOOT_IMAGE=/boot/vmlinuz-{p.kernel} root=PARTUUID={p.hex('part', 8)}-01 ro console=tty1 console=ttyS0 nvme_core.io_timeout=4294967295 panic=-1\n")
        generated("/proc/cpuinfo", cpuinfo)
        generated("/proc/meminfo", meminfo)
        generated("/proc/swaps", lambda: "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n" + "".join(
            f"{path:<39} file\t\t{kb}\t{'' if kb >= 10000000 else chr(9)}0\t\t{-2 - i}\n" for i, (path, kb) in enumerate(self.extra.get("swap", []))))
        generated("/proc/net/tcp", nettcp)
        generated("/proc/stat", lambda: f"cpu  {int(self.uptime() * 9)} 412 {int(self.uptime() * 3)} {int(self.uptime() * 782)} 1204 0 311 95 0 0\nbtime {int(self.boot_time)}\nprocesses {max(self.procs)}\nprocs_running 1\nprocs_blocked 0\n")
        generated("/proc/mounts", lambda: self.mount_table())
        generated("/proc/partitions", lambda: "major minor  #blocks  name\n\n 259        0  104857600 nvme0n1\n 259        1  104742895 nvme0n1p1\n 259        2       4096 nvme0n1p14\n 259        3     108544 nvme0n1p15\n")
        generated("/proc/modules", lambda: "xt_conntrack 12288 1 - Live 0x0000000000000000\nnft_chain_nat 12288 3 - Live 0x0000000000000000\noverlay 212992 0 - Live 0x0000000000000000\nena 147456 0 - Live 0x0000000000000000\n")
        generated("/proc/sys/kernel/hostname", lambda: self.hostname + "\n")
        generated("/proc/sys/kernel/randomize_va_space", lambda: "2\n", 0o644)
        generated("/proc/sys/net/ipv4/ip_forward", lambda: "1\n", 0o644)
        generated("/proc/sys/vm/nr_hugepages", lambda: "0\n", 0o644)
        generated("/proc/sys/kernel/unprivileged_userns_clone", lambda: "0\n", 0o644)
        self._put("/etc/mtab", mode=0o777, kind="link", target="../proc/mounts")

    @staticmethod
    def mount_table() -> str:
        return ("/dev/nvme0n1p1 / ext4 rw,relatime,discard,errors=remount-ro 0 0\ndevtmpfs /dev devtmpfs rw,relatime,size=16436204k,nr_inodes=4109051,mode=755 0 0\nproc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
                "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\ndevpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000 0 0\n"
                "tmpfs /run tmpfs rw,nosuid,nodev,size=3288016k,nr_inodes=819200,mode=755 0 0\ncgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot 0 0\n"
                "/dev/nvme0n1p15 /boot/efi vfat rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=iso8859-1,shortname=mixed,errors=remount-ro 0 0\n")

    # ------------------------------------------------------------------ views for the dashboard
    def get_full_tree_summary(self, max_children: int = 60) -> Dict[str, Any]:
        """JSON tree for the file explorer. Large directories are cut after max_children entries."""
        users = self.user_names()

        def show(node: VNode, depth: int) -> Dict[str, Any]:
            item: Dict[str, Any] = {"name": node.name or "/", "kind": node.kind, "is_dir": node.is_dir, "permissions": node.permissions, "owner": users.get(node.uid, str(node.uid)),
                                    "size": node.size, "mtime": node.mtime, "sha256": node.sha256[:12] if node.size < 65536 else ""}
            if node.kind == "link":
                item["target"] = node.target
            if node.is_dir:
                kids = sorted(node.children.values(), key=lambda n: n.name)
                item["children"] = [show(c, depth + 1) for c in kids[:max_children]] if depth < 8 else []
                item["hidden_children"] = max(0, len(kids) - max_children)
            return item
        return show(self.root, 0)

    def _all_nodes(self) -> List[VNode]:
        found, stack = [], [self.root]
        while stack:
            node = stack.pop()
            found.append(node)
            if node.children:
                stack.extend(node.children.values())
        return found

    def count_nodes(self) -> int:
        return len(self._all_nodes())

    def new_kilobytes(self) -> int:
        """Disk space that the files of this visitor take, in KB."""
        return min(DISK_KB - USED_KB, sum(-(-node.size // 4096) * 4 for node in self._all_nodes() if node.kind == "file" and node.ctime >= self.login_time))
