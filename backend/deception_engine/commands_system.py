"""System utilities: identity, processes, services, users, packages, shells and hardware reports.

Every answer is read from the state tree, so ps, top, /proc, systemctl, kill and lsof agree
with each other, and an account made with useradd shows up in id, getent and /etc/passwd.
"""
import hashlib
import re
from contextlib import contextmanager
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

from .command_support import Opts, Usage, format_time, human, on_terminal, raw, read_input, split_lines, table, utility
from .commands_files import parse_date
from .shell_builtins import SIGNALS as SIGNAL_NAMES, find_job, signal_name
from .shell_runtime import BUILTINS, COMMAND_HINTS, COMMANDS, IO, LETTERS, BudgetExceeded, Call, ControlFlow, Stdin, StillRunning, Stream
from .vst_state_tree import Proc, VFSError, VSTStateTree, elf_stub

AUTH_LOG = "/var/log/auth.log"


@contextmanager
def privileged(vst: VSTStateTree) -> Iterator[None]:
    """A setuid program or daemon acts on the disk."""
    frame, uid = vst.frame, vst.frame.uid
    frame.uid = 0
    try:
        yield
    finally:
        frame.uid = uid


def root_only(c: Call, message: str) -> bool:
    if c.vst.current_uid == 0:
        return False
    c.error(message)
    return True


# ---------------------------------------------------------------------- shells and identities
def run_as(c: Call, user: str, argv: List[str], login: bool = False, keep_env: bool = False, env: Optional[Dict[str, str]] = None) -> int:
    """Runs one command as another user. A shell it opens at the prompt stays open."""
    v = c.vst
    v.push_login(user, login, keep_env)
    mine = v.frame
    mine.env.update(env or {})
    mine.exported = set(mine.env)
    try:
        return c.sh.invoke(argv, c.io, functions=False)
    finally:
        if mine in v.frames:
            v.frames.remove(mine)


def open_shell(c: Call, user: str = "", login: bool = False, keep_env: bool = True, shell: str = "bash", args: Optional[List[str]] = None, flags: Optional[Set[str]] = None) -> int:
    """A shell started at the prompt stays until 'exit'. Elsewhere it reads its input to the end."""
    v = c.vst
    if not c.io.stdin.is_tty:
        text = c.io.stdin.read()
        if user and user != v.current_user:
            v.push_login(user, login, keep_env)
            mine = v.frame
            try:
                return c.sh.run_script(text, c.io, shell, args, flags=flags, mode="s")
            finally:
                if mine in v.frames:
                    v.frames.remove(mine)
        return c.sh.run_script(text, c.io, shell, args, flags=flags, mode="s")
    if not c.sh.interactive or c.sh.nested:
        return 0
    if len(v.frames) > 30:
        return c.fail("fork: retry: Resource temporarily unavailable")
    before = v.shell_pid
    v.push_login(user or v.current_user, login, keep_env)
    v.frame.shell, v.frame.parent_pid = shell, before
    v.shell_pid = v.spawn(("-" if login else "") + shell).pid
    return 0


@raw("bash sh dash rbash ash")
def _bash(c: Call) -> int:
    name = c.name.split("/")[-1]
    args, command, flags, from_input = list(c.args), None, set(), False
    while args and args[0].startswith(("-", "+")) and args[0] != "-":
        flag = args.pop(0)
        if flag == "--":
            break
        if flag == "--version" and name in ("bash", "rbash"):
            c.write("GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\nCopyright (C) 2020 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>\n\nThis is free software; you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n")
            return 0
        if flag.startswith("--"):
            if flag in ("--rcfile", "--init-file") and args:
                args.pop(0)
            continue
        change = flags.add if flag[0] == "-" else flags.discard
        for letter in flag[1:]:
            if letter in "oO" and args:
                change(args.pop(0))
            elif letter in LETTERS:
                change(LETTERS[letter])
        from_input = from_input or "s" in flag
        if "c" in flag:
            if not args:
                c.error(f"{c.name}: -c: option requires an argument\n")
                return 2
            command = args.pop(0)
            break
    shell = "sh" if name in ("sh", "dash", "ash") else "bash"
    if command is not None:
        return c.sh.run_script(command, c.io, args[0] if args else name, args[1:], shell=shell, flags=flags, mode="c")
    if from_input or not args or args[0] == "-":
        return open_shell(c, shell=shell, args=args if from_input else args[1:], flags=flags)
    try:
        node = c.vst.lookup(args[0])
        text = c.vst.read_file(args[0])
    except VFSError as problem:
        c.error(f"{c.name}: {args[0]}: {problem}\n" if name != "sh" else f"sh: 0: cannot open {args[0]}: {str(problem).replace('No such file or directory', 'No such file')}\n")
        return 127 if name != "sh" else 2
    if node.fixed_size is not None or text.startswith("\x7fELF"):
        c.error(f"{args[0]}: {args[0]}: cannot execute binary file\n")
        return 126
    return c.sh.run_script(text, c.io, args[0], args[1:], shell=shell, flags=flags)


def sudo_rights(c: Call, user: str) -> str:
    """'' (none), 'password' or 'free'."""
    v = c.vst
    if v.current_uid == 0:
        return "free"
    groups = {g for _, g in v.groups_of(user)}
    texts = [v._file_text("/etc/sudoers")]
    try:
        texts += [n.content for n in v.lookup("/etc/sudoers.d", strict=False).children.values() if n.kind == "file"]
    except VFSError:
        pass
    rights = ""
    for line in "\n".join(texts).splitlines():
        match = re.match(r"^(%?)([\w.-]+)\s+\S+\s*=\s*(?:\([^)]*\)\s*)?(NOPASSWD:)?\s*(.+)$", line.strip())
        if match and (match.group(2) in groups if match.group(1) else match.group(2) in (user, "ALL")):
            rights = "free" if match.group(3) else rights or "password"
    return rights


@raw("sudo")
def _sudo(c: Call) -> int:
    v, args = c.vst, list(c.args)
    user, flags, env = "root", "", {}
    while args and args[0].startswith("-") and args[0] != "-":
        flag = args.pop(0)
        if flag == "--":
            break
        if flag.startswith("--"):
            name, _, value = flag[2:].partition("=")
            short = {"user": "u", "login": "i", "shell": "s", "list": "l", "non-interactive": "n", "stdin": "S", "preserve-env": "E", "version": "V", "validate": "v", "reset-timestamp": "k", "background": "b"}.get(name)
            if short is None:
                c.error(f"sudo: unrecognized option '{flag}'\n")
                return 1
            if short == "u":
                user = value or (args.pop(0) if args else "root")
            else:
                flags += short
            continue
        letters = flag[1:]
        while letters:
            letter, letters = letters[0], letters[1:]
            if letter in "ugpCrtTUhDR" and not (letter == "h" and not letters and not args):
                value = letters or (args.pop(0) if args else "")
                if letter == "u":
                    user = value.lstrip("#") if not value.lstrip("#").isdigit() else v.user_names().get(int(value.lstrip("#")), "root")
                break
            flags += letter
    while args and re.match(r"^[A-Za-z_]\w*=", args[0]):
        name, _, value = args.pop(0).partition("=")
        env[name] = value
    if "V" in flags:
        c.write("Sudo version 1.9.9\nSudoers policy plugin version 1.9.9\nSudoers file grammar version 48\nSudoers I/O plugin version 1.9.9\nSudoers audit plugin version 1.9.9\n")
        return 0
    if not v.user_entry(user):
        c.error(f"sudo: unknown user: {user}\nsudo: error initializing audit plugin sudoers_audit\n")
        return 1
    me = v.current_user
    rights = sudo_rights(c, me)
    if rights != "free":
        known = v.extra.get("passwords", {}).get(me)
        typed = c.io.stdin.readline().rstrip("\n") if "S" in flags else None
        if "n" in flags or (typed is None and not c.io.stdin.is_tty):
            c.error("sudo: a password is required\n" if "n" in flags else "sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper\nsudo: a password is required\n")
            return 1
        c.error(f"[sudo] password for {me}: ")
        if typed is None or typed != known:
            c.sh.delay(2.0)
            c.error("\nSorry, try again.\n" + ("sudo: no password was provided\nsudo: 1 incorrect password attempt\n" if "S" in flags else ""))
            return 1
        if not rights:
            c.error(f"\n{me} is not in the sudoers file.  This incident will be reported.\n")
            return 1
    if "l" in flags:
        c.write(f"Matching Defaults entries for {me} on {v.hostname}:\n    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\\:/snap/bin, use_pty\n\n"
                f"User {me} may run the following commands on {v.hostname}:\n    (ALL : ALL) ALL\n" + ("    (ALL) NOPASSWD: ALL\n" if me != "root" and rights == "free" else ""))
        return 0
    if "v" in flags or "k" in flags or "K" in flags:
        return 0
    opens = "i" in flags or "s" in flags
    if not args and not opens:
        c.error("usage: sudo -h | -K | -k | -V\nusage: sudo -v [-ABknS] [-g group] [-h host] [-p prompt] [-u user]\nusage: sudo -l [-ABknS] [-g group] [-h host] [-p prompt] [-U user] [-u user] [command]\n"
                "usage: sudo [-ABbEHknPS] [-r role] [-t type] [-C num] [-D directory] [-g group] [-h host] [-p prompt] [-R directory] [-T timeout] [-u user] [VAR=value] [-i|-s] [<command>]\nusage: sudo -e [-ABknS] file ...\n")
        return 1
    program = args[0] if args else "/bin/bash"
    found = c.sh.find_program(program) if "/" not in program else None
    v.log(AUTH_LOG, "sudo", f"  {me} : TTY=pts/0 ; PWD={v.current_working_dir} ; USER={user} ; COMMAND={' '.join([found[0] if found else program] + args[1:])[:300]}")
    env.update({"SUDO_USER": me, "SUDO_UID": str(v.current_uid), "SUDO_GID": str(v.current_gid), "SUDO_COMMAND": " ".join([found[0] if found else program] + args[1:])})
    if not args:
        return open_shell(c, user, "i" in flags, "i" not in flags and "E" in flags)
    if "/" not in program and not found and program not in v.env.get("PATH", ""):
        c.error(f"sudo: {program}: command not found\n")
        return 1
    if opens:
        args = ["bash", "-c", " ".join(args)]
    return run_as(c, user, args, "i" in flags, "E" in flags, env)


@raw("su runuser")
def _su(c: Call) -> int:
    args, user, login, command, keep = list(c.args), "", False, None, False
    while args:
        arg = args.pop(0)
        if arg in ("-", "-l", "--login"):
            login = True
        elif arg in ("-c", "--command") and args:
            command = args.pop(0)
        elif arg in ("-s", "--shell", "-g", "-G", "-w") and args:
            args.pop(0)
        elif arg in ("-m", "-p"):
            keep = True
        elif not arg.startswith("-") and not user:
            user = arg
    user = user or "root"
    v = c.vst
    entry = v.user_entry(user)
    if entry is None:
        return c.fail(f"user {user} does not exist or the user entry does not contain all the required fields")
    if v.current_uid != 0:
        typed = None if c.io.stdin.is_tty else c.io.stdin.readline().rstrip("\n")
        c.error("Password: ")
        if typed is None or typed != v.extra.get("passwords", {}).get(user):
            c.sh.delay(2.0)
            c.error("\nsu: Authentication failure\n")
            v.log(AUTH_LOG, "su", f"FAILED SU (to {user}) {v.current_user} on pts/0")
            return 1
        c.error("\n")
    if "nologin" in entry["shell"] or entry["shell"].endswith("/false"):
        if "nologin" in entry["shell"]:
            c.write("This account is currently not available.\n")
        return 1
    v.log(AUTH_LOG, "su", f"(to {user}) {v.current_user} on pts/0")
    if command is not None:
        return run_as(c, user, ["bash", "-c", command], login, keep)
    return open_shell(c, user, login, keep)


@raw("nohup setsid nice ionice stdbuf timeout time chroot flock env taskset busybox systemd-run")
def _prefix(c: Call) -> int:
    """Programs that run another program."""
    name, args, v = c.name.split("/")[-1], list(c.args), c.vst
    if name == "busybox":
        if not args:
            c.write("BusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3.1) multi-call binary.\nBusyBox is copyrighted by many authors between 1998-2015.\nLicensed under GPLv2. See source distribution for detailed\ncopyright notices.\n\n"
                    "Usage: busybox [function [arguments]...]\n   or: busybox --list[-full]\n   or: busybox --install [-s] [DIR]\n   or: function [arguments]...\n\nCurrently defined functions:\n\t"
                    "[, [[, acpid, adjtimex, ar, arch, arp, arping, ash, awk, basename, bc, blkdiscard, blkid, brctl, bunzip2, bzcat, bzip2, cal, cat, chgrp, chmod, chown, chpasswd, chroot, clear,\n\tcmp, cp, crond, crontab, cttyhack, cut, date, "
                    "dc, dd, df, dmesg, du, echo, egrep, env, expr, false, fgrep, find, free, ftpget, ftpput, grep, gunzip, gzip, head, hostname, id, ifconfig, ip,\n\tkill, killall, less, ln, ls, lsmod, md5sum, mkdir, mknod, mount, mv, "
                    "nc, netstat, nslookup, pidof, ping, ps, pwd, rm, rmdir, route, sed, sh, sleep, sort, stat, sysctl, tail, tar,\n\ttee, telnet, test, tftp, top, touch, tr, true, tty, uname, uniq, unzip, uptime, vi, wc, wget, which, whoami, xargs, yes, zcat\n")
            return 0
        applet = args[0].split("/")[-1]
        if applet == "--list":
            c.write("".join(n + "\n" for n in sorted(COMMANDS) if re.fullmatch(r"[a-z0-9]{2,9}", n)))
            return 0
        if applet.startswith("--install"):
            return 0
        if applet not in COMMANDS and applet not in BUILTINS:
            c.error(f"{applet}: applet not found\n")
            return 127
        return (COMMANDS.get(applet) or BUILTINS[applet])(Call(c.sh, applet, args[1:], c.io))
    env: Dict[str, str] = {}
    clean, limit = False, 0.0
    while args and args[0].startswith("-") and len(args[0]) > 1:
        flag = args.pop(0)
        if flag == "--version":
            c.write(f"{name} (GNU coreutils) 8.32\n")
            return 0
        if flag in ("-n", "-c", "-p", "-k", "-s", "-u", "-S", "-o", "-e", "-i", "-w", "-C") and args and not (name in ("env", "stdbuf", "flock", "taskset", "time") and flag in ("-i", "-n", "-p", "-e", "-x", "-c") and name != "ionice") and not (name == "timeout" and flag not in ("-k", "-s")):
            value = args.pop(0)
            if name == "env" and flag == "-u":
                v.env.pop(value, None)
            elif name == "env" and flag == "-S":
                args = value.split() + args
        clean = clean or (name == "env" and flag in ("-i", "-", "--ignore-environment"))
    if name == "env":
        while args and "=" in args[0]:
            key, _, value = args.pop(0).partition("=")
            env[key] = value
        if not args:
            shown = {} if clean else {k: x for k, x in v.env.items() if k in v.frame.exported}
            shown.update(env)
            c.write("".join(f"{k}={x}\n" for k, x in shown.items()) + ("" if clean or v.frame.cleared else "_=/usr/bin/env\n"))
            return 0
        if "/" not in args[0] and not c.sh.find_program(args[0]):
            return c.fail(f"‘{args[0]}’: No such file or directory", 127)
        frame = v.frame
        saved, exported = dict(frame.env), set(frame.exported)
        found, cleared = c.sh.find_program(args[0]) if "/" not in args[0] else None, frame.cleared
        if clean:
            frame.env, frame.exported, frame.cleared = {}, set(), True
        frame.env.update(env)
        frame.exported.update(env)
        try:
            return c.sh.run_node(found[0], found[1], args[1:], c.io) if found else c.sh.invoke(args, c.io, functions=False)
        finally:
            frame.env, frame.exported, frame.cleared = saved, exported, cleared
    if name in ("timeout", "chroot", "flock", "taskset") and args:
        first = args.pop(0)
        if name == "timeout":
            limit = seconds(first)
            if limit < 0:
                return c.fail(f"invalid time interval ‘{first}’\nTry 'timeout --help' for more information.", 125)
        elif name == "chroot":
            if v.current_uid:
                return c.fail(f"cannot change root directory to '{first}': Operation not permitted", 125)
            args = args or ["/bin/bash", "-i"]
    if not args:
        return c.fail(f"missing operand\nTry '{name} --help' for more information.", 125 if name != "nice" else 0) if name != "nice" else (c.write("0\n") or 0)
    if name == "nohup" and on_terminal(c):
        c.error("nohup: ignoring input and appending output to 'nohup.out'\n")
        sink: List[Tuple[int, str]] = []
        code = c.sh.invoke(args, IO(Stdin(""), Stream(c.sh, sink, 1), Stream(c.sh, sink, 1)), functions=False)
        v.write_file("nohup.out", "".join(t for _, t in sink), append=True, mode=0o600)
        return code
    if name == "systemd-run":
        c.error(f"Running as unit: run-r{v.profile.hex('run' + ' '.join(args), 32)}.service\n")
    started = v.now()
    try:
        code = c.sh.invoke(args, c.io, functions=False)
    except BudgetExceeded as problem:
        if not limit:
            raise
        if not isinstance(problem, StillRunning):
            c.sh.steps = c.sh.output_used = 0
        c.sh.delay(limit)
        return 124
    if name == "time":
        c.error(f"0.00user 0.00system 0:{v.now() - started:05.2f}elapsed 78%CPU (0avgtext+0avgdata 2176maxresident)k\n0inputs+0outputs (0major+101minor)pagefaults 0swaps\n")
    return 124 if limit and v.now() - started > limit else code


def seconds(text: str) -> float:
    match = re.fullmatch(r"(\d*\.?\d+)([smhd]?)", text)
    if text in ("infinity", "inf"):
        return 1e12
    return float(match.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[match.group(2)] if match else -1.0


@raw("sleep")
def _sleep(c: Call) -> int:
    total = 0.0
    for arg in c.args:
        value = seconds(arg)
        if value < 0:
            return c.fail(f"invalid time interval ‘{arg}’\nTry 'sleep --help' for more information.")
        total += value
    if not c.args:
        return c.fail("missing operand\nTry 'sleep --help' for more information.")
    if total > 3600 or (c.sh.background_pid and c.sh.looping):        # a loop with pauses in the background just goes on
        raise StillRunning
    c.sh.delay(total)
    return 0


@raw("script screen tmux watch")
def _session(c: Call) -> int:
    name, args = c.name.split("/")[-1], list(c.args)
    if name == "script":
        command = next((args[i + 1] for i, a in enumerate(args[:-1]) if re.fullmatch(r"-\w*c", a)), "")
        if command:
            return c.sh.invoke(["bash", "-c", command], c.io) if command.split()[0].split("/")[-1] not in ("bash", "sh") else open_shell(c)
        c.write("Script started, output log file is '/dev/null'.\n" if "/dev/null" in args else "Script started, output log file is 'typescript'.\n")
        return open_shell(c)
    if name == "watch":
        rest = [a for a in args if not a.startswith("-") and not re.fullmatch(r"\d+(\.\d+)?", a)]
        c.sh.invoke(["bash", "-c", " ".join(rest)], c.io)
        raise StillRunning
    if args[:1] in (["ls"], ["-ls"], ["-list"], ["list-sessions"]):
        c.write(f"No Sockets found in /run/screen/S-{c.vst.current_user}.\n\n" if name == "screen" else "")
        if name == "tmux":
            c.error(f"no server running on /tmp/tmux-{c.vst.current_uid}/default\n")
        return 1
    detached = next((i for i, a in enumerate(args) if re.fullmatch(r"-[a-zA-Z]*d[a-zA-Z]*", a)), None)
    if detached is not None:
        rest = args[detached + 1:]
        while rest and rest[0].startswith("-"):
            rest = rest[2:]
        rest = rest[1:] if name == "screen" and re.search("S", args[detached]) else rest
        if rest:
            c.vst.spawn(" ".join(rest), tty="?", stat="Ss")
        return 0
    if not on_terminal(c):
        c.error("Must be connected to a terminal.\n" if name == "screen" else "open terminal failed: not a terminal\n")
        return 1
    return open_shell(c)


# ---------------------------------------------------------------------- who am I
@utility("id", "ugGnrzZ", "", "user=u group=g groups=G name=n real=r")
def _id(c: Call, o: Opts, rest: List[str]) -> int:
    v = c.vst
    name = rest[0] if rest else v.current_user
    entry = v.user_entry(name)
    if entry is None and name.isdigit():
        entry = v.user_entry(v.user_names().get(int(name), ""))
    if entry is None:
        return c.fail(f"‘{name}’: no such user")
    groups = v.groups_of(entry["name"])
    if "u" in o or "g" in o or "G" in o:
        items = [(entry["uid"], entry["name"])] if "u" in o else groups[:1] if "g" in o else groups
        c.write(" ".join(label if "n" in o else str(number) for number, label in items) + "\n")
        return 0
    c.write(f"uid={entry['uid']}({entry['name']}) gid={groups[0][0]}({groups[0][1]}) groups=" + ",".join(f"{n}({g})" for n, g in groups) + "\n")
    return 0


@raw("whoami logname groups users tty arch nproc hostid")
def _short(c: Call) -> int:
    v, name = c.vst, c.name.split("/")[-1]
    if name == "groups":
        user = c.args[0] if c.args else v.current_user
        if v.user_entry(user) is None:
            return c.fail(f"‘{user}’: no such user")
        c.write((f"{user} : " if c.args else "") + " ".join(g for _, g in v.groups_of(user)) + "\n")
        return 0
    if name == "tty":
        c.write("/dev/pts/0\n" if c.sh.interactive and c.io.stdin.is_tty else "not a tty\n")
        return 0 if c.sh.interactive and c.io.stdin.is_tty else 1
    c.write({"whoami": v.current_user, "logname": v.frames[0].user, "users": v.frames[0].user, "arch": "x86_64", "nproc": str(v.profile.vcpus), "hostid": "007f0100"}[name] + "\n")
    return 0


@utility("uname", "asnrvmpio", "", "all=a kernel-name=s nodename=n kernel-release=r kernel-version=v machine=m processor=p hardware-platform=i operating-system=o")
def _uname(c: Call, o: Opts, rest: List[str]) -> int:
    if rest:
        raise Usage(f"extra operand ‘{rest[0]}’\nTry 'uname --help' for more information.")
    v = c.vst
    parts = {"s": "Linux", "n": v.hostname, "r": v.kernel, "v": v.profile.kernel_build, "m": "x86_64", "p": "x86_64", "i": "x86_64", "o": "GNU/Linux"}
    c.write(" ".join(value for key, value in parts.items() if "a" in o or key in o or (not o and key == "s")) + "\n")
    return 0


@raw("hostname hostnamectl domainname dnsdomainname")
def _hostname(c: Call) -> int:
    v, args, name = c.vst, c.args, c.name.split("/")[-1]
    p = v.profile
    if name == "hostnamectl":
        if args[:1] in (["set-hostname"], ["hostname"]) and len(args) > 1:
            if root_only(c, "Could not set static hostname: Interactive authentication required.\n"):
                return 1
            args = [args[1]]
        else:
            c.write(f" Static hostname: {v.hostname}\n       Icon name: computer-vm\n         Chassis: vm\n      Machine ID: {p.hex('machine', 32)}\n         Boot ID: {p.hex('boot', 32)}\n  Virtualization: amazon\n"
                    f"Operating System: {v.os_release}\n          Kernel: Linux {v.kernel}\n    Architecture: x86-64\n Hardware Vendor: Amazon EC2\n  Hardware Model: {p.instance_type}\n")
            return 0
    if name in ("domainname", "dnsdomainname"):
        c.write("ec2.internal\n" if name == "dnsdomainname" else "(none)\n")
        return 0
    if args and not args[0].startswith("-"):
        if root_only(c, "hostname: you must be root to change the host name\n"):
            return 1
        v.hostname = args[0]
        v.write_file("/etc/hostname", args[0] + "\n")
        return 0
    flag = args[0] if args else ""
    c.write({"-I": f"{p.local_ip} 172.17.0.1 \n", "--all-ip-addresses": f"{p.local_ip} 172.17.0.1 \n", "-i": p.local_ip + "\n", "-f": f"{v.hostname}.ec2.internal\n", "--fqdn": f"{v.hostname}.ec2.internal\n", "-A": f"{v.hostname}.ec2.internal \n", "-d": "ec2.internal\n"}.get(flag, v.hostname + "\n"))
    return 0


@raw("date")
def _date(c: Call) -> int:
    v, args = c.vst, list(c.args)
    stamp, layout, now = v.now(), "", v.now()
    while args:
        arg = args.pop(0)
        if re.match(r"-u[dRIr]", arg):
            arg = "-" + arg[2:]
        if arg.startswith("+"):
            layout = arg[1:]
        elif arg in ("-d", "--date") and args or arg.startswith("--date=") or re.match(r"-d.", arg):
            text = args.pop(0) if arg in ("-d", "--date") else arg.partition("=")[2] if arg.startswith("--") else arg[2:]
            try:
                stamp = parse_date(c, text)
            except VFSError:
                return c.fail(f"invalid date ‘{text}’")
        elif arg in ("-r", "--reference") and args:
            stamp = v.lookup(args.pop(0)).mtime
        elif arg in ("-R", "--rfc-email"):
            layout = "%a, %d %b %Y %H:%M:%S %z"
        elif arg.startswith(("-I", "--iso-8601")):
            layout = "%Y-%m-%dT%H:%M:%S+00:00" if "s" in arg[2:3] or arg.endswith("seconds") else "%Y-%m-%d"
        elif arg.startswith("--rfc-3339"):
            layout = "%Y-%m-%d %H:%M:%S+00:00" if "sec" in arg else "%Y-%m-%d"
        elif arg in ("-s", "--set") and args or arg.startswith("--set="):
            text = args.pop(0) if args and "=" not in arg else arg.partition("=")[2]
            if v.current_uid:
                c.fail("cannot set date: Operation not permitted")
            else:
                stamp = parse_date(c, text)
                v.skew += stamp - now
        elif arg not in ("-u", "--utc", "--universal"):
            return c.fail(f"invalid date ‘{arg}’" if not arg.startswith("-") else f"invalid option -- '{arg[1:2]}'\nTry 'date --help' for more information.")
    c.write(format_time(stamp, layout or "%a %b %e %H:%M:%S UTC %Y") + "\n")
    return 0


def since(span: float) -> str:
    """uptime's '4 days,  6:00'."""
    days, rest = int(span // 86400), int(span % 86400)
    hours, minutes = rest // 3600, rest % 3600 // 60
    return (f"{days} day{'s' if days > 1 else ''}, " if days else "") + (f"{hours:>2}:{minutes:02d}" if hours else f"{minutes} min")


def uptime_line(c: Call) -> str:
    v = c.vst
    return f" {format_time(v.now(), '%H:%M:%S')} up {since(v.uptime())},  1 user,  load average: " + ", ".join(f"{x:.2f}" for x in v.load_average())


@raw("uptime")
def _uptime(c: Call) -> int:
    v = c.vst
    if c.args[:1] in (["-s"], ["--since"]):
        c.write(format_time(v.boot_time, "%F %T") + "\n")
    elif c.args[:1] in (["-p"], ["--pretty"]):
        span = v.uptime()
        parts = [(int(span // 86400), "day"), (int(span % 86400 // 3600), "hour"), (int(span % 3600 // 60), "minute")]
        c.write("up " + ", ".join(f"{n} {label}{'' if n == 1 else 's'}" for n, label in parts if n) + "\n")
    else:
        c.write(uptime_line(c) + "\n")
    return 0


@raw("w who last lastlog pinky")
def _who(c: Call) -> int:
    v, name = c.vst, c.name.split("/")[-1]
    start = v.procs[v.shell_pid].start if v.shell_pid in v.procs else v.now()
    first = v.frames[0].user
    if name == "w":
        c.write(uptime_line(c) + f"\nUSER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n{first:<8} pts/0    {v.client_ip:<16} {format_time(start, '%H:%M')}    0.00s  0.03s  0.00s w\n")
    elif name in ("who", "pinky"):
        if "-b" in c.args:
            c.write(f"         system boot  {format_time(v.boot_time, '%Y-%m-%d %H:%M')}\n")
        else:
            c.write(f"{first:<8} pts/0        {format_time(start, '%Y-%m-%d %H:%M')} ({v.client_ip})\n")
    elif name == "lastlog":
        c.write("Username         Port     From             Latest\n")
        for user in v.user_names().values():
            c.write(f"{user:<17}" + (f"pts/0    {v.client_ip:<16} {format_time(start, '%a %b %e %H:%M:%S +0000 %Y')}\n" if user == first else f"{'':<26}**Never logged in**\n"))
    else:
        day = v.boot_time + 86400 * 4
        c.write(f"{first:<8} pts/0        {v.client_ip:<16} {format_time(start, '%a %b %e %H:%M')}   still logged in\n{first:<8} pts/0        172.31.24.17     {format_time(day, '%a %b %e')} 10:14 - 11:40  (01:26)\n"
                f"reboot   system boot  {v.kernel:<16} {format_time(v.boot_time, '%a %b %e %H:%M')}   still running\n\nwtmp begins {format_time(v.boot_time - 86400 * 34, '%a %b %e %H:%M:%S %Y')}\n")
    return 0


# ---------------------------------------------------------------------- processes
def cpu_seconds(c: Call, p: Proc) -> int:
    span = max(0.0, c.vst.now() - p.start)
    return int(span * (p.cpu / 100.0 + (0 if p.vsz == 0 else 0.00002 * (p.pid % 7))))


def started(c: Call, p: Proc) -> str:
    return format_time(p.start, "%H:%M" if c.vst.now() - p.start < 86400 else "%b%d")


def with_self(c: Call, text: str) -> List[Proc]:
    """The process table including the command that reads it."""
    v = c.vst
    return sorted(v.procs.values(), key=lambda p: p.pid) + [Proc(v.next_pid(), v.shell_pid, v.current_user, text, v.now(), "pts/0", "R+", 10336, 3584)]


@raw("ps")
def _ps(c: Call) -> int:
    v, text = c.vst, " ".join(["ps"] + c.args)
    letters, columns, wanted, users, order, header, args = "", "", set(), set(), "", True, list(c.args)
    commands = set()
    while args:
        arg = args.pop(0)
        if arg.startswith("--sort"):
            order = arg.partition("=")[2] or (args.pop(0) if args else "")
        elif arg in ("--no-headers", "--no-heading", "h"):
            header = False
        elif arg.startswith("--ppid") or arg == "--pid":
            wanted.add(-1)
            args = args[1:] if "=" not in arg else args
        elif arg.startswith("--"):
            letters += "f" if arg == "--forest" else ""
        elif re.fullmatch(r"-?\w*[ou]", arg) and arg[-1] == "o" and args:
            letters += arg.strip("-o")
            columns += ("," if columns else "") + args.pop(0)
        elif arg.startswith("-o"):
            columns += ("," if columns else "") + arg[2:]
        elif arg in ("-p", "p", "-C", "-u", "-U") and args:
            value = args.pop(0)
            if arg in ("-p", "p"):
                wanted |= {int(x) for x in re.findall(r"\d+", value)}
            elif arg == "-C":
                commands |= set(value.split(","))
            else:
                users |= set(value.split(","))
        elif arg.isdigit():
            wanted.add(int(arg))
        else:
            letters += arg.lstrip("-") if not arg.startswith("-") else arg[1:].replace("a", "A").replace("x", "") + ("" if "u" in arg else "")
    rows = with_self(c, text)
    if wanted:
        rows = [p for p in rows if p.pid in wanted]
    elif commands:
        rows = [p for p in rows if p.comm in commands]
    elif users:
        rows = [p for p in rows if p.user in users or str((v.user_entry(p.user) or {}).get("uid")) in users]
    elif not re.search(r"[eAax]", letters):
        rows = [p for p in rows if p.tty == "pts/0"] if "u" not in letters or "x" not in letters else [p for p in rows if p.user == v.current_user]
    keys = {"%cpu": lambda p: p.cpu, "pcpu": lambda p: p.cpu, "%mem": lambda p: p.rss, "pmem": lambda p: p.rss, "rss": lambda p: p.rss, "vsz": lambda p: p.vsz, "pid": lambda p: p.pid, "start_time": lambda p: p.start, "time": lambda p: cpu_seconds(c, p)}
    if order.lstrip("+-") in keys:
        rows.sort(key=keys[order.lstrip("+-")], reverse=order.startswith("-"))

    def clock(p: Proc, short: bool = False) -> str:
        spent = cpu_seconds(c, p)
        return f"{spent // 60}:{spent % 60:02d}" if short else f"{spent // 3600:02d}:{spent % 3600 // 60:02d}:{spent % 60:02d}"

    def named(user: str) -> str:
        return user if len(user) <= 8 else user[:7] + "+"
    if columns:
        cells = {"pid": lambda p: str(p.pid), "ppid": lambda p: str(p.ppid), "user": lambda p: named(p.user), "euser": lambda p: named(p.user), "uid": lambda p: str((v.user_entry(p.user) or {"uid": 0})["uid"]), "comm": lambda p: p.comm, "ucmd": lambda p: p.comm,
                 "cmd": lambda p: p.cmd, "args": lambda p: p.cmd, "command": lambda p: p.cmd, "%cpu": lambda p: f"{p.cpu:.1f}", "pcpu": lambda p: f"{p.cpu:.1f}", "%mem": lambda p: f"{p.rss * 100 / v.profile.mem_total_kb:.1f}",
                 "pmem": lambda p: f"{p.rss * 100 / v.profile.mem_total_kb:.1f}", "tty": lambda p: p.tty, "tt": lambda p: p.tty, "stat": lambda p: p.stat, "state": lambda p: p.stat[0], "s": lambda p: p.stat[0], "rss": lambda p: str(p.rss), "vsz": lambda p: str(p.vsz),
                 "time": clock, "start": lambda p: started(c, p), "stime": lambda p: started(c, p), "lstart": lambda p: format_time(p.start, "%a %b %e %H:%M:%S %Y"), "etime": lambda p: elapsed(v.now() - p.start), "ni": lambda p: "0", "pgid": lambda p: str(p.pid), "sid": lambda p: str(p.pid)}
        fields = [part.partition("=") for part in re.split(r"[,\s]+", columns) if part]
        for name, _, _ in fields:
            if name.lower() not in cells:
                c.error(f"error: unknown user-defined format specifier \"{name}\"\n\nUsage:\n ps [options]\n\n Try 'ps --help <simple|list|output|threads|misc|all>'\n  or 'ps --help <s|l|o|t|m|a>'\n for additional help text.\n\nFor more details see ps(1).\n")
                return 1
        title = {"cmd": "CMD", "args": "COMMAND", "comm": "COMMAND", "command": "COMMAND", "tty": "TT", "tt": "TT", "start": "STARTED", "etime": "ELAPSED", "lstart": "STARTED", "pcpu": "%CPU", "pmem": "%MEM", "state": "S"}
        heads = [label if mark else title.get(name.lower(), name.upper()) for name, mark, label in fields]
        out = ([heads] if header and any(heads) else []) + [[cells[name.lower()](p) for name, _, _ in fields] for p in rows]
        c.write(table(out, right="".join(str(i) for i, f in enumerate(fields) if f[0].lower() in ("pid", "ppid", "uid", "%cpu", "%mem", "pcpu", "pmem", "rss", "vsz", "time", "etime"))))
    elif "u" in letters:
        c.write("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n" if header else "")
        for p in rows:
            c.write(f"{named(p.user):<8} {p.pid:>7} {p.cpu:>4.1f} {p.rss * 100 / v.profile.mem_total_kb:>4.1f} {p.vsz:>6} {p.rss:>5} {p.tty:<8} {p.stat:<4} {started(c, p):<5} {clock(p, True):>6} {p.cmd}\n")
    elif "f" in letters or "F" in letters:
        c.write("UID          PID    PPID  C STIME TTY          TIME CMD\n" if header else "")
        for p in rows:
            c.write(f"{named(p.user):<8} {p.pid:>7} {p.ppid:>7} {int(p.cpu):>2} {started(c, p):<5} {p.tty:<8} {clock(p)} {p.cmd}\n")
    else:
        full = "x" in letters
        c.write(("    PID TTY      STAT   TIME COMMAND\n" if full else "    PID TTY          TIME CMD\n") if header else "")
        for p in rows:
            c.write(f"{p.pid:>7} {p.tty:<8} {p.stat:<4} {clock(p, True):>6} {p.cmd}\n" if full else f"{p.pid:>7} {p.tty:<8} {clock(p)} {p.comm}\n")
    return 0 if rows else 1


def elapsed(span: float) -> str:
    days, rest = int(span // 86400), int(span % 86400)
    return (f"{days}-" if days else "") + (f"{rest // 3600:02d}:" if rest >= 3600 or days else "") + f"{rest % 3600 // 60:02d}:{rest % 60:02d}"


@raw("top")
def _top(c: Call) -> int:
    v = c.vst
    batch = any(re.fullmatch(r"-\w*b\w*", a) for a in c.args)
    if not batch and not on_terminal(c):
        c.error("top: failed tty get\n")
        return 1
    rows = sorted(with_self(c, "top " + " ".join(c.args)), key=lambda p: (-p.cpu, p.pid if p.tty == "?" else 0))
    m = v.memory_kb()
    busy = min(99.0, sum(p.cpu for p in rows) / v.profile.vcpus)
    used = m["total"] - m["free"] - m["buffers"] - m["cached"]
    running = sum(1 for p in rows if p.stat.startswith("R"))
    c.write(f"top -{uptime_line(c)}\nTasks: {len(rows):>3} total, {running:>3} running, {len(rows) - running:>3} sleeping,   0 stopped,   0 zombie\n"
            f"%Cpu(s): {0.4 + busy:>4.1f} us,  0.2 sy,  0.0 ni, {99.3 - busy:>4.1f} id,  0.1 wa,  0.0 hi,  0.0 si,  0.0 st\n"
            f"MiB Mem : {m['total'] / 1024:>8.1f} total, {m['free'] / 1024:>8.1f} free, {used / 1024:>8.1f} used, {(m['buffers'] + m['cached']) / 1024:>8.1f} buff/cache\nMiB Swap: {m['swap'] / 1024:>8.1f} total, {m['swap'] / 1024:>8.1f} free,      0.0 used. {m['available'] / 1024:>8.1f} avail Mem \n\n"
            "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n")
    for p in rows if batch else rows[:17]:
        spent = cpu_seconds(c, p)
        user = p.user if len(p.user) <= 8 else p.user[:7] + "+"
        c.write(f"{p.pid:>7} {user:<8}  {'0' if '<' in p.stat else '20':>2} {'-20' if '<' in p.stat else '0':>3} {p.vsz:>7} {p.rss:>6} {p.rss * 6 // 10:>6} {p.stat[0]} {p.cpu:>5.1f} {p.rss * 100 / v.profile.mem_total_kb:>5.1f} {spent // 60:>6}:{spent % 60:02d}.{p.pid % 97:02d} {p.comm}\n")
    if not batch:
        raise StillRunning
    return 0


@raw("pstree")
def _pstree(c: Call) -> int:
    v = c.vst

    def show(p: Proc, depth: int) -> None:
        c.sh.step()
        c.write("  " * depth + ("|-" if depth else "") + p.comm + (f"({p.pid})" if any("p" in a for a in c.args) else "") + "\n")
        for kid in sorted(v.procs.values(), key=lambda q: q.pid):
            if kid.ppid == p.pid and kid is not p:
                show(kid, depth + 1)
    show(v.procs[1], 0)
    return 0


SIGNALS = {"HUP": 1, "INT": 2, "QUIT": 3, "KILL": 9, "USR1": 10, "USR2": 12, "PIPE": 13, "ALRM": 14, "TERM": 15, "CONT": 18, "STOP": 19, "TSTP": 20}


def send(c: Call, p: Proc, signal: int) -> str:
    """Delivers a signal. Returns the error text, or ''."""
    v = c.vst
    if v.current_uid and p.user != v.current_user:
        return "Operation not permitted"
    if signal == 0 or p.pid <= 2 or p.vsz == 0 or signal in (18, 19, 20, 1, 13) and p.pid != v.shell_pid:
        return ""
    if p.pid == v.shell_pid and signal != 9:         # bash ignores SIGTERM at the prompt, a script does not
        c.sh.signal(SIGNAL_NAMES[signal - 1], signal, c.io)
        return ""
    if p.pid == v.shell_pid and c.sh.script:
        c.sh.died = (p.pid, signal)
        raise ControlFlow("exit", 128 + signal)
    if p.pid == v.shell_pid or p.pid in (v.login_pid, v.login_pid - 1, v.login_pid - 87) and len(v.frames) == 1:
        c.error("Connection closed by remote host.\n" if p.pid != v.shell_pid else "Killed\n")
        raise ControlFlow("exit", 137)
    for kid in [q for q in v.procs.values() if q.ppid == p.pid and p.pid != v.shell_pid]:
        v.end_process(kid.pid)
    v.end_process(p.pid)
    c.sh.killed(p.pid, signal)
    return ""


ALL_SIGNALS = {**dict(enumerate(SIGNAL_NAMES, 1)), 34: "RTMIN", **{34 + n: f"RTMIN+{n}" for n in range(1, 16)}, **{64 - n: f"RTMAX-{n}" for n in range(14, 0, -1)}, 64: "RTMAX"}


def list_signals(c: Call, words: List[str]) -> int:
    """kill -l"""
    if not words:
        rows = [f"{number:>2}) SIG{name}" for number, name in ALL_SIGNALS.items()]
        c.write("0\n" + "".join(f"{n if n == 16 else ALL_SIGNALS.get(n, n)}\n" for n in range(1, 65)) if c.sh.dash else "".join("\t".join(rows[i:i + 5]) + ("\n" if i + 5 < len(rows) else "\t\n") for i in range(0, len(rows), 5)))
    if c.sh.dash and words:                        # one number, no names
        words = words[:1]
        if not words[0].isdigit():
            return c.complain(f"kill: Illegal number: {words[0]}", 2)
    code = 0
    for word in words:
        number = int(word) if word.isdigit() else {name: n for n, name in ALL_SIGNALS.items()}.get(word.upper().removeprefix("SIG"), 0)
        name = ALL_SIGNALS.get(number - 128 if number > 128 else number)
        if not name:
            code = c.complain(f"kill: {word}: invalid signal specification" if not c.sh.dash else f"kill: invalid signal number or exit status: {word}", 2 if c.sh.dash else 1)
        else:
            c.write((name if word.isdigit() else str(number)) + "\n")
    return code


@raw("kill")
def _kill(c: Call) -> int:
    args, signal, code = list(c.args), 15, 0
    if args[:1] in (["-l"], ["-L"]):
        return list_signals(c, args[1:])
    named = args[:1] == ["-s"]
    if args and args[0] in ("-s", "-n") and len(args) > 1:
        args = ["-" + args[1]] + args[2:]
    if args and re.fullmatch(r"-(SIG)?\w+", args[0]) and args[0] != "--":
        name = args.pop(0)[1:]
        known = signal_name(name)
        signal = int(name) if name.isdigit() and known else 0 if known == "EXIT" else SIGNAL_NAMES.index(known) + 1 if known in SIGNAL_NAMES else -1
        if signal < 0:
            return c.complain(f"kill: invalid signal number or name: {name}" if named else f"kill: Illegal option -{name[0]}", 2) if c.sh.dash else c.complain(f"kill: {name}: invalid signal specification")
    if not args:
        if c.sh.dash:
            return c.complain("kill: Usage: kill [-s sigspec | -signum | -sigspec] [pid | job]... or\nkill -l [exitstatus]", 2)
        c.error("kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... or kill -l [sigspec]\n")
        return 2
    for arg in args:
        if arg.startswith("%"):
            job = find_job(c.sh, arg)
            if not job:
                code = c.complain(f"kill: {arg}: no such job")
                continue
            arg = str(job.pid)
        if not arg.lstrip("-").isdigit():
            if c.sh.dash:
                return c.complain(f"kill: Illegal number: {arg}", 2)
            code = c.complain(f"kill: {arg}: arguments must be process or job IDs")
            continue
        proc = c.vst.procs.get(abs(int(arg)))
        problem = "No such process" if proc is None else send(c, proc, signal)
        if problem:
            code = c.complain(f"kill: {problem}\n" if c.sh.dash else f"kill: ({arg}) - {problem}")
    return code


BUILTINS["kill"] = COMMANDS["kill"]


@raw("pkill pgrep killall pidof")
def _pkill(c: Call) -> int:
    name, args, v = c.name.split("/")[-1], list(c.args), c.vst
    signal, full, listed, exact, user, patterns = 15, False, False, name in ("killall", "pidof"), "", []
    while args:
        arg = args.pop(0)
        if arg in ("-u", "-U", "-t", "-P", "-g", "-s") and args:
            user = args.pop(0) if arg in ("-u", "-U") else args.pop(0) and user
        elif arg == "--signal" and args:
            args.pop(0)
        elif arg.startswith("-") and len(arg) > 1:
            letters = arg[1:]
            if letters.isdigit() or letters.upper().replace("SIG", "") in SIGNALS:
                signal = int(letters) if letters.isdigit() else SIGNALS[letters.upper().replace("SIG", "")]
                continue
            full, listed, exact = full or "f" in letters, listed or "l" in letters or "a" in letters, exact or "x" in letters
        else:
            patterns.append(arg)
    if not patterns and not user:
        return c.fail("no matching criteria specified\nTry `" + name + " --help' for more information.", 2) if name != "pidof" else 1
    found, code = [], 0
    from .command_support import safe_regex
    for pattern in patterns or [""]:
        rule = None if exact else safe_regex(pattern, basic=False)
        hits = [p for p in sorted(v.procs.values(), key=lambda q: q.pid) if (p.comm == pattern or p.cmd.split(" ")[0] == pattern if exact and not full else rule.search(p.cmd if full else p.comm) if rule else p.cmd == pattern) and (not user or p.user == user)]
        if not hits and name == "killall" and "-q" not in c.args:
            c.error(f"{pattern}: no process found\n")
        found += hits
    if name == "pidof":
        c.write(" ".join(str(p.pid) for p in reversed(found)) + "\n" if found else "")
    elif name == "pgrep":
        c.write("".join(f"{p.pid}{' ' + (p.cmd if any('a' in a for a in c.args if a.startswith('-')) else p.comm) if listed else ''}\n" for p in found))
    else:
        for p in found:
            problem = send(c, p, signal)
            if problem:
                c.error(f"pkill: killing pid {p.pid} failed: {problem}\n" if name == "pkill" else f"{p.comm}({p.pid}): {problem}\n")
                code = 1
    return code if found else 1


# ---------------------------------------------------------------------- memory, processor, disks, kernel
@raw("free")
def _free(c: Call) -> int:
    letters = "".join(a.lstrip("-") for a in c.args)
    m = c.vst.memory_kb()
    cache = m["buffers"] + m["cached"]
    values = [m["total"], m["total"] - m["free"] - cache, m["free"], m["shared"], cache, m["available"]]

    def show(kb: int) -> str:
        if "h" in letters:
            size, unit = float(kb), 0
            while size >= 1024 and unit < 3:
                size, unit = size / 1024, unit + 1
            return "0B" if kb == 0 else f"{size:.1f}{('Ki', 'Mi', 'Gi', 'Ti')[unit]}" if size < 10 else f"{int(size)}{('Ki', 'Mi', 'Gi', 'Ti')[unit]}"
        return str(kb * 1024 if "b" in letters else kb // 1024 if "m" in letters else kb // 1048576 if "g" in letters else kb)
    c.write("               total        used        free      shared  buff/cache   available\nMem:    " + " ".join(f"{show(x):>11}" for x in values) + "\nSwap:   " + " ".join(f"{show(x):>11}" for x in (m["swap"], 0, m["swap"])) + "\n")
    if "t" in letters:
        c.write("Total:  " + " ".join(f"{show(x):>11}" for x in (values[0] + m["swap"], values[1], values[2] + m["swap"])) + "\n")
    return 0


@raw("vmstat iostat mpstat slabtop")
def _vmstat(c: Call) -> int:
    m = c.vst.memory_kb()
    c.write(f"procs -----------memory---------- ---swap-- -----io---- -system-- ------cpu-----\n r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st\n 1  0      0 {m['free']} {m['buffers']} {m['cached']}    0    0     4    21  118  214  1  0 99  0  0\n")
    return 0


@raw("lscpu")
def _lscpu(c: Call) -> int:
    p = c.vst.profile
    flags = next((line.split(": ", 1)[1] for line in c.vst._file_text("/proc/cpuinfo").splitlines() if line.startswith("flags")), "")
    rows = [("Architecture:", "x86_64"), ("  CPU op-mode(s):", "32-bit, 64-bit"), ("  Address sizes:", "48 bits physical, 48 bits virtual"), ("  Byte Order:", "Little Endian"), ("CPU(s):", str(p.vcpus)), ("  On-line CPU(s) list:", f"0-{p.vcpus - 1}"),
            ("Vendor ID:", "AuthenticAMD"), ("  Model name:", p.cpu_model), ("    CPU family:", "25"), ("    Model:", "1"), ("    Thread(s) per core:", "2"), ("    Core(s) per socket:", str(p.vcpus // 2)), ("    Socket(s):", "1"), ("    Stepping:", "1"),
            ("    BogoMIPS:", "5299.99"), ("    Flags:", flags), ("Virtualization features:", ""), ("  Hypervisor vendor:", "KVM"), ("  Virtualization type:", "full"), ("Caches (sum of all):", ""), ("  L1d:", "128 KiB (4 instances)"), ("  L1i:", "128 KiB (4 instances)"),
            ("  L2:", "2 MiB (4 instances)"), ("  L3:", "16 MiB (1 instance)"), ("NUMA:", ""), ("  NUMA node(s):", "1"), ("  NUMA node0 CPU(s):", f"0-{p.vcpus - 1}")]
    c.write("".join(f"{k:<24} {v}".rstrip() + "\n" for k, v in rows))
    return 0


@raw("lsblk lspci lsmod lsusb lshw lsmem blkid fdisk findmnt mountpoint numactl sestatus getenforce")
def _hardware(c: Call) -> int:
    name, v = c.name.split("/")[-1], c.vst
    if name == "lsblk":
        c.write("NAME         MAJ:MIN RM   SIZE RO TYPE MOUNTPOINTS\nnvme0n1      259:0    0   100G  0 disk \n├─nvme0n1p1  259:1    0  99.9G  0 part /\n├─nvme0n1p14 259:2    0     4M  0 part \n└─nvme0n1p15 259:3    0   106M  0 part /boot/efi\n")
    elif name == "lspci":
        c.write("00:00.0 Host bridge: Intel Corporation 440FX - 82441FX PMC [Natoma]\n00:01.0 ISA bridge: Intel Corporation 82371SB PIIX3 ISA [Natoma/Triton II]\n00:01.3 Non-VGA unclassified device: Intel Corporation 82371AB/EB/MB PIIX4 ACPI (rev 08)\n"
                "00:03.0 VGA compatible controller: Amazon.com, Inc. Device 1111\n00:04.0 Non-Volatile memory controller: Amazon.com, Inc. Device 8061\n00:05.0 Ethernet controller: Amazon.com, Inc. Elastic Network Adapter (ENA)\n")
    elif name == "lsmod":
        c.write("Module                  Size  Used by\n" + "".join(f"{f[0]:<18} {f[1]:>10}  {f[2]}\n" for f in (line.split() for line in v._file_text("/proc/modules").splitlines()) if len(f) > 2))
    elif name == "blkid":
        c.write('/dev/nvme0n1p1: LABEL="cloudimg-rootfs" UUID="' + v.profile.hex("uuid", 8) + '-3f1c-4b1e-9a52-7d0c6f1b2a90" BLOCK_SIZE="4096" TYPE="ext4"\n/dev/nvme0n1p15: LABEL_FATBOOT="UEFI" LABEL="UEFI" UUID="A62D-E731" BLOCK_SIZE="512" TYPE="vfat"\n')
    elif name == "fdisk":
        if root_only(c, "fdisk: cannot open /dev/nvme0n1: Permission denied\n"):
            return 1
        c.write("Disk /dev/nvme0n1: 100 GiB, 107374182400 bytes, 209715200 sectors\nDisk model: Amazon Elastic Block Store              \nUnits: sectors of 1 * 512 = 512 bytes\nSector size (logical/physical): 512 bytes / 4096 bytes\nDisklabel type: gpt\n\n"
                "Device           Start       End   Sectors  Size Type\n/dev/nvme0n1p1  227328 209715166 209487839 99.9G Linux filesystem\n/dev/nvme0n1p14   2048     10239      8192    4M BIOS boot\n/dev/nvme0n1p15  10240    227327    217088  106M EFI System\n")
    elif name == "mountpoint":
        path = v.abspath(next((a for a in c.args if not a.startswith("-")), "."))
        good = any(line.split()[1] == path for line in v.mount_table().splitlines())
        c.write(f"{path} is {'' if good else 'not '}a mountpoint\n")
        return 0 if good else 32
    elif name == "findmnt":
        rows = [line.split() for line in v.mount_table().splitlines()]
        c.write(table([["TARGET", "SOURCE", "FSTYPE", "OPTIONS"]] + [[r[1], r[0], r[2], r[3]] for r in rows]))
    elif name in ("sestatus", "getenforce"):
        c.write("SELinux status:                 disabled\n" if name == "sestatus" else "Disabled\n")
    elif name in ("lshw", "lsmem"):
        c.write(f"{v.hostname}\n    description: Computer\n    product: {v.profile.instance_type}\n    vendor: Amazon EC2\n    width: 64 bits\n  *-memory\n       size: 32GiB\n  *-cpu\n       product: {v.profile.cpu_model}\n" if name == "lshw" else "RANGE                                  SIZE  STATE REMOVABLE  BLOCK\n0x0000000000000000-0x00000000bfffffff    3G online       yes   0-23\n0x0000000100000000-0x000000083fffffff   29G online       yes 32-263\n\nMemory block size:       128M\nTotal online memory:      32G\nTotal offline memory:      0B\n")
    return 0


@raw("mount umount")
def _mount(c: Call) -> int:
    rest = [a for a in c.args if not a.startswith("-")]
    kind = next((c.args[i + 1] for i, a in enumerate(c.args[:-1]) if a == "-t"), "")
    rows = [line.split() for line in c.vst.mount_table().splitlines()]
    if c.name.endswith("umount"):
        if not rest:
            return c.fail("bad usage\nTry 'umount --help' for more information.")
        target = rest[-1]
        if not any(target in r[:2] for r in rows):
            c.error(f"umount: {target}: {'not mounted' if c.vst.exists(target) else 'no mount point specified'}.\n")
        else:
            c.error(f"umount: {target}: {'must be superuser to unmount' if c.vst.current_uid else 'target is busy'}.\n")
        return 32
    if not rest or (kind and rest == [kind]):
        c.write("".join(f"{r[0]} on {r[1]} type {r[2]} ({r[3]})\n" for r in rows if not kind or r[2] in kind.split(",")))
        return 0
    if c.vst.current_uid:
        c.error(f"mount: {rest[-1]}: must be superuser to use mount.\n")
        return 1
    if "-o" in c.args and any("remount" in a for a in c.args) or "bind" in " ".join(c.args):
        return 0
    if not c.vst.exists(rest[-1]):
        c.error(f"mount: {rest[-1]}: mount point does not exist.\n")
        return 32
    if rest[0].startswith("/dev/") and not c.vst.exists(rest[0]) and len(rest) > 1:
        c.error(f"mount: {rest[-1]}: special device {rest[0]} does not exist.\n")
        return 32
    return 0


@raw("dmesg")
def _dmesg(c: Call) -> int:
    if root_only(c, "dmesg: read kernel buffer failed: Operation not permitted\n"):
        return 1
    v = c.vst
    rows = [(0.0, f"Linux version {v.kernel} (buildd@lcy02-amd64-048) (x86_64-linux-gnu-gcc-12 (Ubuntu 12.3.0-1ubuntu1~22.04) 12.3.0) {v.profile.kernel_build}"), (0.0, v._file_text("/proc/cmdline").strip().replace("BOOT_IMAGE", "Command line: BOOT_IMAGE")),
            (0.0, f"DMI: Amazon EC2 {v.profile.instance_type}/, BIOS 1.0 10/16/2017"), (0.0, "Hypervisor detected: KVM"), (0.0, "kvm-clock: Using msrs 4b564d01 and 4b564d00"), (0.184213, f"smpboot: CPU0: AMD EPYC 7R13 Processor (family: 0x19, model: 0x1, stepping: 0x1)"),
            (0.412876, "ena 0000:00:05.0: Elastic Network Adapter (ENA) found at mem febf4000, mac addr " + v.profile.mac), (0.498211, "nvme nvme0: 2/0/0 default/read/poll queues"), (1.204511, "EXT4-fs (nvme0n1p1): mounted filesystem with ordered data mode. Quota mode: none."),
            (2.118220, "systemd[1]: Detected virtualization amazon."), (2.118244, "systemd[1]: Detected architecture x86-64."), (4.622101, "ena 0000:00:05.0 ens5: Local page cache is disabled for less than 16 channels")]
    human_time = any(re.fullmatch(r"-\w*T", a) for a in c.args)
    c.write("".join((f"[{format_time(v.boot_time + t, '%a %b %e %H:%M:%S %Y')}] " if human_time else f"[{t:>12.6f}] ") + text + "\n" for t, text in rows))
    return 0


@raw("sysctl")
def _sysctl(c: Call) -> int:
    v, code = c.vst, 0
    fixed = {"kernel.ostype": "Linux", "kernel.osrelease": v.kernel, "kernel.version": v.profile.kernel_build, "vm.swappiness": "60", "fs.file-max": "9223372036854775807", "net.core.somaxconn": "4096", "net.ipv4.tcp_syncookies": "1", "kernel.dmesg_restrict": "1",
             "kernel.kptr_restrict": "1", "kernel.yama.ptrace_scope": "1", "kernel.unprivileged_userns_clone": "1", "kernel.pid_max": "4194304", "net.ipv4.conf.all.rp_filter": "2", "vm.overcommit_memory": "0", "net.ipv6.conf.all.disable_ipv6": "0"}
    fixed.update(v.extra.get("sysctl", {}))
    live = {key: "/proc/sys/" + key.replace(".", "/") for key in ("kernel.hostname", "kernel.randomize_va_space", "net.ipv4.ip_forward", "vm.nr_hugepages")}

    def value(key: str) -> Optional[str]:
        return v._file_text(live[key]).strip() if key in live else fixed.get(key)
    names = [a for a in c.args if not a.startswith("-")]
    if any(a in ("-a", "-A", "--all") for a in c.args):
        c.write("".join(f"{k} = {value(k)}\n" for k in sorted(set(fixed) | set(live))))
        return 0
    if "-p" in c.args or "--system" in c.args:
        names = [line.replace(" ", "") for line in split_lines(v._file_text(names[0] if names else "/etc/sysctl.conf")) if "=" in line and not line.strip().startswith(("#", ";"))]
    for item in names:
        key, equals, new = item.partition("=")
        key = key.strip().replace("/", ".")
        if value(key) is None:
            c.error(f"sysctl: cannot stat /proc/sys/{key.replace('.', '/')}: No such file or directory\n")
            code = 255
        elif equals and v.current_uid:
            c.error(f"sysctl: permission denied on key \"{key}\"\n")
            code = 255
        else:
            if equals and key in live:
                v.write_file(live[key], new.strip())
            elif equals:
                v.extra.setdefault("sysctl", {})[key] = new.strip()
            c.write(f"{new.strip() if equals else value(key)}\n" if "-n" in c.args else "" if "-q" in c.args else f"{key} = {new.strip() if equals else value(key)}\n")
    return code


@raw("modprobe insmod rmmod modinfo depmod kmod")
def _modprobe(c: Call) -> int:
    name = c.name.split("/")[-1]
    module = next((a for a in c.args if not a.startswith("-")), "")
    if name == "modinfo":
        if not module or module not in c.vst._file_text("/proc/modules"):
            return c.fail(f"ERROR: Module {module} not found.")
        c.write(f"filename:       /lib/modules/{c.vst.kernel}/kernel/{module}.ko\nlicense:        GPL\nvermagic:       {c.vst.kernel} SMP mod_unload modversions \n")
        return 0
    if c.vst.current_uid:
        return c.fail(f"ERROR: could not {'remove' if name == 'rmmod' or '-r' in c.args else 'insert'} {'module ' if name != 'modprobe' else chr(39)}{module}{chr(39) if name == 'modprobe' else ''}: Operation not permitted")
    if name == "insmod":
        return c.fail(f"ERROR: could not {'load module ' + module + ': No such file or directory' if not c.vst.exists(module) else 'insert module ' + module + ': Key was rejected by service'}")
    if module and module not in c.vst._file_text("/proc/modules") and module not in ("br_netfilter", "ip_tables", "msr", "nf_conntrack", "tun", "veth", "cpuid", "dm_mod", "loop"):
        return c.fail(f"FATAL: Module {module} not found in directory /lib/modules/{c.vst.kernel}" if name == "modprobe" else f"ERROR: Module {module} is not currently loaded")
    return 0


@raw("lsb_release")
def _lsb(c: Call) -> int:
    letters = "".join(a.lstrip("-") for a in c.args) or "v"
    c.error("No LSB modules are available.\n" if set(letters) & set("av") else "")
    for key, label, value in (("i", "Distributor ID", "Ubuntu"), ("d", "Description", c.vst.os_release), ("r", "Release", "22.04"), ("c", "Codename", "jammy")):
        if key in letters or "a" in letters:
            c.write(f"{value}\n" if "s" in letters else f"{label}:\t{value}\n")
    return 0


@raw("printenv locale getconf ldd stty tput clear reset mesg wall logger runlevel timedatectl update-rc.d auditctl aa-status chage chsh chfn newgrp ldconfig needrestart")
def _small(c: Call) -> int:
    name, args, v = c.name.split("/")[-1], c.args, c.vst
    if name == "printenv":
        if args:
            for key in args:
                if key not in v.env:
                    return 1
                c.write(v.env[key] + "\n")
        else:
            c.write("".join(f"{k}={x}\n" for k, x in v.env.items() if k in v.frame.exported))
    elif name == "locale":
        c.write("C\nC.UTF-8\nPOSIX\n" if "-a" in args else "LANG=C.UTF-8\nLANGUAGE=\n" + "".join(f'LC_{k}="C.UTF-8"\n' for k in "CTYPE NUMERIC TIME COLLATE MONETARY MESSAGES PAPER NAME ADDRESS TELEPHONE MEASUREMENT IDENTIFICATION".split()) + "LC_ALL=\n")
    elif name == "getconf":
        known = {"LONG_BIT": "64", "PAGE_SIZE": "4096", "PAGESIZE": "4096", "_NPROCESSORS_ONLN": str(v.profile.vcpus), "_NPROCESSORS_CONF": str(v.profile.vcpus), "ARG_MAX": "2097152", "GNU_LIBC_VERSION": "glibc 2.35", "CLK_TCK": "100"}
        if not args or args[0] not in known:
            return c.fail(f"Unrecognized variable `{args[0] if args else ''}'", 2)
        c.write(known[args[0]] + "\n")
    elif name == "ldd":
        if args[:1] == ["--version"]:
            c.write("ldd (Ubuntu GLIBC 2.35-0ubuntu3.8) 2.35\nCopyright (C) 2022 Free Software Foundation, Inc.\n")
        else:
            for path in args:
                v.lookup(path)
                c.write("\tlinux-vdso.so.1 (0x00007ffd3a5f2000)\n\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f1c4e000000)\n\t/lib64/ld-linux-x86-64.so.2 (0x00007f1c4e2ad000)\n")
    elif name == "stty":
        if not (c.sh.interactive and c.io.stdin.is_tty):
            return c.fail("'standard input': Inappropriate ioctl for device")
        c.write("24 80\n" if args == ["size"] else "speed 38400 baud; line = 0;\n-brkint -imaxbel iutf8\n" if not args or args == ["-a"] else "")
    elif name == "tput":
        c.write({"cols": "80\n", "lines": "24\n", "colors": "256\n"}.get(args[0] if args else "", ""))
    elif name in ("clear", "reset"):
        c.write("\x1b[H\x1b[2J\x1b[3J")
    elif name == "mesg":
        c.write("is y\n" if not args else "")
    elif name == "logger":
        rest = [a for a in args if not a.startswith("-")]
        v.log("/var/log/syslog", v.current_user, " ".join(rest) if rest else c.io.stdin.read().strip())
    elif name == "runlevel":
        c.write("N 5\n")
    elif name == "timedatectl":
        stamp = format_time(v.now(), "%a %Y-%m-%d %H:%M:%S UTC")
        c.write(f"               Local time: {stamp}\n           Universal time: {stamp}\n                 RTC time: {format_time(v.now(), '%a %Y-%m-%d %H:%M:%S')}\n                Time zone: Etc/UTC (UTC, +0000)\nSystem clock synchronized: yes\n              NTP service: active\n          RTC in local TZ: no\n")
    elif name == "auditctl":
        if root_only(c, "You must be root to run this program.\n"):
            return 4
        c.write("No rules\n" if "-l" in args else "enabled 0\nfailure 1\npid 0\nrate_limit 0\nbacklog_limit 64\nlost 0\nbacklog 0\n" if "-s" in args else "")
    elif name == "aa-status":
        if root_only(c, "apparmor module is loaded.\nYou do not have enough privilege to read the profile set.\n"):
            return 4
        c.write("apparmor module is loaded.\n34 profiles are loaded.\n34 profiles are in enforce mode.\n0 profiles are in complain mode.\n")
    elif name == "chage" and "-l" in args:
        c.write("Last password change\t\t\t\t\t: Sep 17, 2026\nPassword expires\t\t\t\t\t: never\nPassword inactive\t\t\t\t\t: never\nAccount expires\t\t\t\t\t\t: never\nMinimum number of days between password change\t\t: 0\nMaximum number of days between password change\t\t: 99999\nNumber of days of warning before password expires\t: 7\n")
    return 0


@raw("vi vim view rvim nano ed pico emacs visudo vipw crontab-e")
def _editor(c: Call) -> int:
    if c.args[:1] == ["--version"]:
        c.write(" GNU nano, version 6.2\n" if "nano" in c.name else "VIM - Vi IMproved 8.2 (2019 Dec 12, compiled Aug 27 2025 15:13:04)\nIncluded patches: 1-3995, 4563, 4646\n")
        return 0
    if "nano" in c.name or "pico" in c.name:
        c.error("Error opening terminal: unknown.\n")
        return 1
    c.error("Vim: Warning: Input is not from a terminal\nVim: Error reading input, exiting...\nVim: Finished.\n")
    return 1


# ---------------------------------------------------------------------- services, logs, jobs
SERVICES: Dict[str, Tuple[str, str]] = {      # unit: (description, how the process line starts)
    "ssh": ("OpenBSD Secure Shell server", "sshd: /usr/sbin/sshd"), "nginx": ("A high performance web server and a reverse proxy server", "nginx: master"), "docker": ("Docker Application Container Engine", "/usr/bin/dockerd"),
    "containerd": ("containerd container runtime", "/usr/bin/containerd"), "cron": ("Regular background program processing daemon", "/usr/sbin/cron"), "postgresql@14-main": ("PostgreSQL Cluster 14-main", "/usr/lib/postgresql/14"),
    "rsyslog": ("System Logging Service", "/usr/sbin/rsyslogd"), "dbus": ("D-Bus System Message Bus", "@dbus-daemon"), "systemd-journald": ("Journal Service", "/lib/systemd/systemd-journald"), "systemd-logind": ("User Login Management", "/lib/systemd/systemd-logind"),
    "systemd-networkd": ("Network Configuration", "/lib/systemd/systemd-networkd"), "systemd-resolved": ("Network Name Resolution", "/lib/systemd/systemd-resolved"), "systemd-udevd": ("Rule-based Manager for Device Events and Files", "/lib/systemd/systemd-udevd"),
    "snap.amazon-ssm-agent.amazon-ssm-agent": ("Service for snap application amazon-ssm-agent.amazon-ssm-agent", "/snap/amazon-ssm-agent"), "ufw": ("Uncomplicated firewall", ""), "apparmor": ("Load AppArmor profiles", "")}
ALIASES = {"sshd": "ssh", "postgresql": "postgresql@14-main", "syslog": "rsyslog"}


def service(c: Call, name: str) -> Optional[Dict[str, Any]]:
    """State of one unit, from the unit table or a unit file that the visitor wrote."""
    v = c.vst
    name = re.sub(r"\.service$", "", name.split("/")[-1])
    name = ALIASES.get(name, name)
    if name in SERVICES:
        text, start = SERVICES[name]
        procs = [p for p in v.procs.values() if start and p.cmd.startswith(start)]
        return {"name": name, "text": text, "start": start, "proc": procs[0] if procs else None, "path": f"/lib/systemd/system/{name}.service", "enabled": name not in v.extra.get("disabled", set()), "oneshot": not start}
    path = f"/etc/systemd/system/{name}.service"
    unit = v._file_text(path)
    if not unit:
        return None
    command = next((line.split("=", 1)[1].strip() for line in unit.splitlines() if line.startswith("ExecStart=")), "")
    text = next((line.split("=", 1)[1].strip() for line in unit.splitlines() if line.startswith("Description=")), f"{name}.service")
    procs = [p for p in v.procs.values() if command and p.cmd == command and p.ppid == 1]
    return {"name": name, "text": text, "start": command, "proc": procs[0] if procs else None, "path": path, "enabled": v.exists(f"/etc/systemd/system/multi-user.target.wants/{name}.service"), "oneshot": False}


@raw("systemctl service")
def _systemctl(c: Call) -> int:
    v, args = c.vst, [a for a in c.args if not a.startswith("-") or a == "--status-all"]
    if c.name.split("/")[-1] == "service":
        if args[:1] == ["--status-all"]:
            c.write("".join(f" [ {'+' if (service(c, n) or {}).get('proc') else '-'} ]  {n}\n" for n in ("apparmor", "cron", "dbus", "docker", "nginx", "postgresql", "rsyslog", "ssh", "udev", "ufw")))
            return 0
        if len(args) < 2:
            c.error("Usage: service < option > | --status-all | [ service_name [ command | --full-restart ] ]\n")
            return 1
        args = [args[1], args[0]]
    verb, units = (args[0] if args else "list-units"), args[1:]
    if verb in ("list-units", "list-unit-files"):
        known = [s for s in (service(c, n) for n in SERVICES) if s]
        if verb == "list-units":
            rows = [["  UNIT", "LOAD", "ACTIVE", "SUB", "DESCRIPTION"]] + [[f"  {s['name']}.service", "loaded", "active", "running" if s["proc"] else "exited", s["text"]] for s in known if s["proc"] or s["oneshot"]]
        else:
            rows = [["UNIT FILE", "STATE", "VENDOR PRESET"]] + [[f"{s['name']}.service", "enabled" if s["enabled"] else "disabled", "enabled"] for s in known]
        c.write(table(rows) + f"\n{len(rows) - 1} loaded units listed. Pass --all to see loaded but inactive units, too.\n" if verb == "list-units" else table(rows) + f"\n{len(rows) - 1} unit files listed.\n")
        return 0
    if verb in ("daemon-reload", "daemon-reexec", "reset-failed"):
        return 1 if root_only(c, "Failed to reload daemon: Interactive authentication required.\nSee system logs and 'systemctl status' for details.\n") else 0
    if verb in ("reboot", "poweroff", "halt"):
        return _shutdown(Call(c.sh, verb, [], c.io))
    if verb == "get-default":
        c.write("graphical.target\n")
        return 0
    if verb == "is-system-running":
        c.write("running\n")
        return 0
    code = 0
    for unit in units:
        s = service(c, unit)
        full = unit if "." in unit else unit + ".service"
        if s is None:
            if verb in ("is-active", "is-enabled"):
                c.write("inactive\n" if verb == "is-active" else "")
                c.error(f"Failed to get unit file state for {full}: No such file or directory\n" if verb == "is-enabled" else "")
                code = 3 if verb == "is-active" else 1
            elif verb == "status":
                c.error(f"Unit {full} could not be found.\n")
                code = 4
            else:
                c.error(f"Failed to {verb} {full}: Unit {full} not found.\n" if verb not in ("enable", "disable", "mask") else f"Failed to {verb} unit: Unit file {full} does not exist.\n")
                code = 5 if verb not in ("enable", "disable", "mask") else 1
            continue
        proc, name = s["proc"], s["name"]
        if verb == "is-active":
            c.write("active\n" if proc or s["oneshot"] else "inactive\n")
            code = code or (0 if proc or s["oneshot"] else 3)
        elif verb == "is-enabled":
            c.write("enabled\n" if s["enabled"] else "disabled\n")
            code = code or (0 if s["enabled"] else 1)
        elif verb in ("status", "show", "cat"):
            state = "enabled" if s["enabled"] else "disabled"
            if proc:
                kids = [proc] + [p for p in v.procs.values() if p.ppid == proc.pid]
                when = format_time(proc.start, "%a %Y-%m-%d %H:%M:%S UTC")
                span = v.now() - proc.start
                ago = f"{int(span // 86400)} days ago" if span > 172800 else f"{int(span // 3600)}h ago" if span > 7200 else f"{int(span // 60)}min ago" if span > 60 else f"{int(span)}s ago"
                c.write(f"● {name}.service - {s['text']}\n     Loaded: loaded ({s['path']}; {state}; vendor preset: enabled)\n     Active: active (running) since {when}; {ago}\n   Main PID: {proc.pid} ({proc.comm})\n      Tasks: {len(kids)} (limit: 38313)\n"
                        f"     Memory: {sum(p.rss for p in kids) / 1024:.1f}M\n        CPU: {cpu_seconds(c, proc)}.{proc.pid % 900 + 100}s\n     CGroup: /system.slice/{name}.service\n" + "".join(f"             {'└─' if p is kids[-1] else '├─'}{p.pid} {p.cmd}\n" for p in kids)
                        + f"\n{format_time(proc.start, '%b %d %H:%M:%S')} {v.hostname} systemd[1]: Started {s['text']}.\n")
            elif name in v.extra.get("failed", {}):
                when = v.extra["failed"][name]
                stamp, binary = format_time(when, "%b %d %H:%M:%S"), s["start"].split()[0] if s["start"] else ""
                c.write(f"× {name}.service - {s['text']}\n     Loaded: loaded ({s['path']}; {state}; vendor preset: enabled)\n     Active: failed (Result: exit-code) since {format_time(when, '%a %Y-%m-%d %H:%M:%S UTC')}; {int(v.now() - when)}s ago\n"
                        f"    Process: {max(v.procs) - 1} ExecStart={s['start']} (code=exited, status=203/EXEC)\n   Main PID: {max(v.procs) - 1} (code=exited, status=203/EXEC)\n        CPU: 1ms\n\n"
                        f"{stamp} {v.hostname} systemd[1]: Started {s['text']}.\n{stamp} {v.hostname} systemd[{max(v.procs) - 1}]: {name}.service: Failed to locate executable {binary}: No such file or directory\n{stamp} {v.hostname} systemd[1]: {name}.service: Failed with result 'exit-code'.\n")
                code = 3
            else:
                c.write(f"○ {name}.service - {s['text']}\n     Loaded: loaded ({s['path']}; {state}; vendor preset: enabled)\n     Active: {'active (exited)' if s['oneshot'] else 'inactive (dead)'}\n")
                code = 0 if s["oneshot"] else 3
        elif v.current_uid:
            c.error(f"Failed to {verb} {name}.service: Interactive authentication required.\nSee system logs and 'systemctl status {name}.service' for details.\n" if verb not in ("enable", "disable", "mask") else f"Failed to {verb} unit: Interactive authentication required.\n")
            code = 1
        elif verb in ("stop", "restart", "try-restart", "start", "reload", "kill"):
            if proc and verb in ("stop", "restart", "try-restart", "kill"):
                for p in [q for q in v.procs.values() if q.ppid == proc.pid or q is proc]:
                    v.end_process(p.pid)
            binary = s["start"].split()[0].lstrip("-@+!") if s["start"] and name not in SERVICES else ""
            if binary and verb in ("start", "restart") and not v.exists(binary):
                v.extra.setdefault("failed", {})[name] = v.now()
                v.log("/var/log/syslog", "systemd[1]", f"{name}.service: Failed with result 'exit-code'.")
            elif verb in ("start", "restart") and not (verb == "start" and proc) and s["start"]:
                v.extra.get("failed", {}).pop(name, None)
                line = proc.cmd if proc else {"nginx": "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;", "docker": "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock", "cron": "/usr/sbin/cron -f -P", "ssh": "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"}.get(name, s["start"])
                new = v.spawn(line, "root", "?", "Ss", 96.0 if re.search(r"xmr|miner|stratum", line) else 0.0)
                new.ppid, new.rss, new.vsz = 1, proc.rss if proc else 5248, proc.vsz if proc else 55228
                if name == "nginx":
                    v.sockets.append({"proto": "tcp", "local_addr": "0.0.0.0:80", "remote_addr": "0.0.0.0:*", "state": "LISTEN", "pid": new.pid, "program": "nginx", "fd": 6})
            v.log("/var/log/syslog", "systemd[1]", f"{'Stopped' if verb == 'stop' else 'Started'} {s['text']}.")
        if verb in ("enable", "disable") and v.current_uid == 0:
            wants = f"/etc/systemd/system/multi-user.target.wants/{name}.service"
            v.make_dirs("/etc/systemd/system/multi-user.target.wants")
            if name in SERVICES:
                (v.extra.setdefault("disabled", set()).discard if verb == "enable" else v.extra.setdefault("disabled", set()).add)(name)
            elif verb == "enable" and not v.exists(wants):
                v.make_node(wants, "link", 0o777, s["path"])
                c.error(f"Created symlink {wants} → {s['path']}.\n")
            elif verb == "disable" and v.exists(wants):
                v.unlink(wants)
                c.error(f"Removed {wants}.\n")
            if "--now" in c.args:
                _systemctl(Call(c.sh, "systemctl", ["start" if verb == "enable" else "stop", name], c.io))
    return code


@raw("journalctl")
def _journalctl(c: Call) -> int:
    v, args = c.vst, list(c.args)
    if any(a.startswith(("--vacuum", "--rotate", "--flush")) for a in args):
        return 1 if root_only(c, "Failed to vacuum: Permission denied\n") else 0
    count, unit = 0, ""
    while args:
        arg = args.pop(0)
        if arg in ("-n", "--lines") and args:
            count = int(re.sub(r"\D", "", args.pop(0)) or 10)
        elif re.fullmatch(r"-n\d+", arg):
            count = int(arg[2:])
        elif arg in ("-u", "--unit") and args:
            unit = ALIASES.get(args[0].replace(".service", ""), args[0].replace(".service", ""))
            args.pop(0)
    lines = sorted(split_lines(v._file_text("/var/log/syslog")) + split_lines(v._file_text(AUTH_LOG)), key=lambda s: s[4:15])
    if unit:
        lines = [x for x in lines if f" {unit}" in x or (unit == "ssh" and "sshd" in x)]
    c.write("\n".join(lines[-count:] if count else lines) + "\n" if lines else "-- No entries --\n")
    if "-f" in c.args:
        raise StillRunning
    return 0


@raw("crontab")
def _crontab(c: Call) -> int:
    v, args, user = c.vst, list(c.args), c.vst.current_user
    if "-u" in args and args.index("-u") + 1 < len(args):
        user = args.pop(args.index("-u") + 1)
        args.remove("-u")
        if v.current_uid and user != v.current_user:
            c.error("must be privileged to use -u\n")
            return 1
    path = f"/var/spool/cron/crontabs/{user}"
    if "-l" in args or "-r" in args or "-ri" in args:
        with privileged(v):
            if not v.exists(path):
                c.error(f"no crontab for {user}\n")
                return 1
            if "-l" in args:
                c.write(v.read_file(path))
            else:
                v.unlink(path)
        return 0
    if "-e" in args:
        c.error(f"no crontab for {user} - using an empty one\n" if not v._file_text(path) else "")
        c.error("Error opening terminal: unknown.\ncrontab: \"/usr/bin/sensible-editor\" exited with status 1\n")
        return 1
    source = next((a for a in args if a == "-" or not a.startswith("-")), "-")
    try:
        text = read_input(c, source)
    except VFSError as problem:
        c.error(f"{source}: {problem}\n")
        return 1
    fields = ("minute", "hour", "day-of-month", "month", "day-of-week")
    for number, line in enumerate(split_lines(text)):
        plain = line.strip()
        if not plain or plain.startswith("#") or re.match(r"^[A-Za-z_]\w*\s*=", plain) or re.match(r"^@(reboot|hourly|daily|midnight|weekly|monthly|yearly|annually)\s+\S", plain):
            continue
        parts = plain.split(None, 5)
        bad = next((fields[i] for i in range(5) if i >= len(parts) or not re.fullmatch(r"[\d*/,\-]+|[A-Za-z]{3}([,-][A-Za-z]{3})*", parts[i])), "command" if len(parts) < 6 else "")
        if bad:
            c.error(f"\"{source}\":{number}: bad {bad}\nerrors in crontab file, can't install.\n")
            return 1
    with privileged(v):
        node = v.write_file(path, text, mode=0o600)
    node.mode, node.uid, node.gid = 0o600, (v.user_entry(user) or {"uid": 0})["uid"], 107
    v.log("/var/log/syslog", f"crontab[{v.next_pid()}]", f"({v.current_user}) REPLACE ({user})")
    return 0


@raw("at atq atrm batch")
def _at(c: Call) -> int:
    v, name = c.vst, c.name.split("/")[-1]
    jobs = v.extra.setdefault("at", [])
    if name == "atq" or "-l" in c.args:
        c.write("".join(f"{n}\t{when} a {user}\n" for n, when, user, _ in jobs))
    elif name == "atrm" or "-r" in c.args or "-d" in c.args:
        v.extra["at"] = [j for j in jobs if str(j[0]) not in c.args]
    else:
        text = c.io.stdin.read()
        if "-f" in c.args[:-1]:
            text = v.read_file(c.args[c.args.index("-f") + 1])
        when = v.now() + 60
        match = re.search(r"\+\s*(\d+)\s*(minute|hour|day|week)", " ".join(c.args))
        if match:
            when = v.now() + int(match.group(1)) * {"minute": 60, "hour": 3600, "day": 86400, "week": 604800}[match.group(2)]
        stamp = format_time(when // 60 * 60, "%a %b %e %H:%M:%S %Y")
        number = v.extra["at_next"] = v.extra.get("at_next", 0) + 1
        jobs.append((number, stamp, v.current_user, text[:4000]))
        c.error(f"warning: commands will be executed using /bin/sh\njob {number} at {stamp}\n")
    return 0


@raw("shutdown reboot halt poweroff init telinit")
def _shutdown(c: Call) -> int:
    name = c.name.split("/")[-1]
    if name in ("init", "telinit") and c.args[:1] not in (["0"], ["6"]):
        return 0
    if root_only(c, "Failed to set wall message, ignoring: Interactive authentication required.\nFailed to reboot system via logind: Interactive authentication required.\nFailed to open initctl fifo: Permission denied\nFailed to talk to init daemon.\n"):
        return 1
    if name == "shutdown" and "-c" in c.args:
        return 0
    if name == "shutdown" and "now" not in c.args and not any(a == "+0" for a in c.args):
        c.error(f"Shutdown scheduled for {format_time(c.vst.now() + 60, '%a %Y-%m-%d %H:%M:%S UTC')}, use 'shutdown -c' to cancel.\n")
        return 0
    del c.vst.frames[1:]
    c.sh.result.ended = True
    raise ControlFlow("exit", 0)


# ---------------------------------------------------------------------- accounts
def replace_line(v: VSTStateTree, path: str, name: str, new: Optional[str]) -> None:
    """Replaces, removes or appends the line of one account in passwd, shadow or group."""
    lines = v._file_text(path).splitlines()
    kept = [line if not line.startswith(name + ":") else new for line in lines]
    if new is not None and new not in kept:
        kept.append(new)
    v.write_file(path, "".join(line + "\n" for line in kept if line is not None))


def set_password(v: VSTStateTree, user: str, password: str) -> None:
    seed = hashlib.sha512(f"{v.profile.seed}|{user}|{password}".encode()).hexdigest()
    letters = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    digest = "".join(letters[int(seed[i:i + 2], 16) % 64] for i in range(0, 86))
    replace_line(v, "/etc/shadow", user, f"{user}:$y$j9T${digest[:22]}${digest[22:65]}:{int(v.now() // 86400)}:0:99999:7:::")
    v.extra.setdefault("passwords", {})[user] = password


@raw("useradd adduser usermod userdel deluser groupadd addgroup groupdel delgroup gpasswd groupmod")
def _useradd(c: Call) -> int:
    v, name, args = c.vst, c.name.split("/")[-1], list(c.args)
    if v.current_uid:
        c.error(f"{name}: Only root may add a user or group to the system.\n" if name in ("adduser", "addgroup", "deluser", "delgroup") else f"{name}: Permission denied.\n{name}: cannot lock /etc/{'group' if 'group' in name else 'passwd'}; try again later.\n")
        return 1
    options: Dict[str, str] = {}
    rest: List[str] = []
    valued = {"useradd": "ugGsdcepkKfbR", "usermod": "ugGsdcelpfR", "gpasswd": "ad", "groupadd": "gKp"}.get(name, "")
    longs = {"--shell": "s", "--home": "d", "--home-dir": "d", "--uid": "u", "--gid": "g", "--ingroup": "g", "--groups": "G", "--gecos": "c", "--password": "p", "--comment": "c", "--create-home": "m", "--append": "a", "--remove": "r", "--login": "l", "--non-unique": "o", "--system": "r", "--no-create-home": "M", "--disabled-password": "D"}
    while args:
        arg = args.pop(0)
        if arg.startswith("--"):
            key, equals, value = arg.partition("=")
            short = longs.get(key, "?")
            options[short] = value if equals else args.pop(0) if short in "sdugGcpl" and args else ""
        elif arg.startswith("-") and len(arg) > 1:
            letters = arg[1:]
            while letters:
                letter, letters = letters[0], letters[1:]
                if letter in valued:
                    options[letter] = letters or (args.pop(0) if args else "")
                    break
                options[letter] = ""
        else:
            rest.append(arg)
    if not rest:
        c.error(f"Usage: {name} [options] LOGIN\n")
        return 2
    user = rest[0]
    groups = {g: line for line in v._file_text("/etc/group").splitlines() for g in [line.split(":")[0]]}

    def join(group: str, member: str, add: bool = True) -> bool:
        line = groups.get(group) or next((x for x in groups.values() if x.split(":")[2] == group), None)
        if line is None:
            c.error(f"{name}: group '{group}' does not exist\n")
            return False
        fields = line.split(":")
        members = [m for m in fields[3].split(",") if m and m != member] + ([member] if add else [])
        replace_line(v, "/etc/group", fields[0], ":".join(fields[:3] + [",".join(members)]))
        return True
    if name in ("groupadd", "addgroup") or (name == "adduser" and False):
        if user in groups:
            c.error(f"groupadd: group '{user}' already exists\n" if name == "groupadd" else f"addgroup: The group `{user}' already exists.\n")
            return 9 if name == "groupadd" else 1
        gid = options.get("g") or str(max([int(x.split(":")[2]) for x in groups.values() if int(x.split(":")[2]) < 60000] + [1000]) + 1)
        replace_line(v, "/etc/group", user, f"{user}:x:{gid}:")
        return 0
    if name in ("groupdel", "delgroup"):
        if user not in groups:
            c.error(f"groupdel: group '{user}' does not exist\n")
            return 6
        replace_line(v, "/etc/group", user, None)
        return 0
    if name == "gpasswd":
        member = options.get("a") or options.get("d") or ""
        c.write(f"{'Adding' if 'a' in options else 'Removing'} user {member} {'to' if 'a' in options else 'from'} group {user}\n")
        return 0 if join(user, member, "a" in options) else 3
    if name == "adduser" and len(rest) == 2:
        if v.user_entry(user) is None:
            c.error(f"adduser: The user `{user}' does not exist.\n")
            return 1
        c.write(f"Adding user `{user}' to group `{rest[1]}' ...\nAdding user {user} to group {rest[1]}\nDone.\n")
        return 0 if join(rest[1], user) else 1
    entry = v.user_entry(user)
    if name in ("useradd", "adduser"):
        if entry is not None:
            c.error(f"useradd: user '{user}' already exists\n" if name == "useradd" else f"adduser: The user `{user}' already exists.\n")
            return 9 if name == "useradd" else 1
        if not re.fullmatch(r"[a-z_][a-z0-9_.-]*\$?", user):
            c.error(f"useradd: invalid user name '{user}': use --badname to ignore\n")
            return 3
        ids = v.user_names()
        low = 100 if "r" in options else 1000
        uid = int(options["u"]) if options.get("u", "").isdigit() else next(n for n in range(low, 60000) if n not in ids)
        if uid in ids and "o" not in options and "u" in options:
            c.error(f"useradd: UID {uid} is not unique\n")
            return 4
        gid = options.get("g", "")
        if gid and not gid.isdigit():
            gid = groups.get(gid, "::100").split(":")[2]
        if not gid:
            gid = str(uid)
            replace_line(v, "/etc/group", user, f"{user}:x:{gid}:")
        home = options.get("d") or f"/home/{user}"
        shell = options.get("s") or ("/bin/bash" if name == "adduser" else "/bin/sh")
        replace_line(v, "/etc/passwd", user, f"{user}:x:{uid}:{gid}:{options.get('c', '')}:{home}:{shell}")
        replace_line(v, "/etc/shadow", user, f"{user}:{options.get('p') or '!'}:{int(v.now() // 86400)}:0:99999:7:::")
        for group in [g for g in options.get("G", "").split(",") if g]:
            groups = {g: line for line in v._file_text("/etc/group").splitlines() for g in [line.split(":")[0]]}
            join(group, user)
        if ("m" in options or name == "adduser") and "M" not in options and not v.exists(home):
            v.make_dirs(home)
            for file in (".bashrc", ".profile", ".bash_logout"):
                node = v.write_file(f"{home}/{file}", v._file_text(f"/home/ubuntu/{file}"))
                node.uid, node.gid = uid, int(gid)
            node = v.lookup(home)
            node.uid, node.gid, node.mode = uid, int(gid), 0o750
        v.log(AUTH_LOG, f"useradd[{v.next_pid()}]", f"new user: name={user}, UID={uid}, GID={gid}, home={home}, shell={shell}, from=/dev/pts/0")
        if name == "adduser":
            c.write(f"Adding user `{user}' ...\nAdding new group `{user}' ({gid}) ...\nAdding new user `{user}' ({uid}) with group `{user}' ...\nCreating home directory `{home}' ...\nCopying files from `/etc/skel' ...\n")
        return 0
    if entry is None:
        c.error(f"{name}: user '{user}' does not exist\n" if name != "deluser" else f"/usr/sbin/deluser: The user `{user}' does not exist.\n")
        return 6 if name != "deluser" else 2
    if name in ("userdel", "deluser"):
        if name == "userdel" and any(p.user == user for p in v.procs.values()) and "f" not in options:
            c.error(f"userdel: user {user} is currently used by process {next(p.pid for p in v.procs.values() if p.user == user)}\n")
            return 8
        for path in ("/etc/passwd", "/etc/shadow", "/etc/group"):
            replace_line(v, path, user, None)
        if "r" in options and v.exists(entry["home"]):
            _, parent, last = v._walk(entry["home"], False)
            parent.children.pop(last, None)
        return 0
    line = [f"{options.get('l') or user}", "x", options.get("u") or str(entry["uid"]), options.get("g") or str(entry["gid"]), options.get("c", entry["gecos"]), options.get("d") or entry["home"], options.get("s") or entry["shell"]]
    replace_line(v, "/etc/passwd", user, ":".join(line))
    if "p" in options:
        replace_line(v, "/etc/shadow", user, f"{user}:{options['p']}:{int(v.now() // 86400)}:0:99999:7:::")
    for group in [g for g in options.get("G", "").split(",") if g]:
        groups = {g: x for x in v._file_text("/etc/group").splitlines() for g in [x.split(":")[0]]}
        if not join(group, user):
            return 6
    return 0


@raw("passwd chpasswd")
def _passwd(c: Call) -> int:
    v = c.vst
    if c.name.endswith("chpasswd"):
        lines = split_lines(c.io.stdin.read())
        if v.current_uid:
            for number, line in enumerate(lines, 1):
                c.error(f"chpasswd: (user {line.split(':')[0]}) pam_chauthtok() failed, error:\nAuthentication token manipulation error\nchpasswd: (line {number}, user {line.split(':')[0]}) password not changed\n")
            return 1
        for number, line in enumerate(lines, 1):
            user, colon, password = line.partition(":")
            if not colon or v.user_entry(user) is None:
                c.error(f"chpasswd: line {number}: missing new password\n" if not colon else f"chpasswd: (user {user}) pam_chauthtok() failed, error:\nAuthentication token manipulation error\nchpasswd: (line {number}, user {user}) password not changed\n")
                return 1
            set_password(v, user, password)
            v.log(AUTH_LOG, f"chpasswd[{v.next_pid()}]", f"pam_unix(chpasswd:chauthtok): password changed for {user}")
        return 0
    flags = [a for a in c.args if a.startswith("-")]
    user = next((a for a in c.args if not a.startswith("-")), v.current_user)
    if v.user_entry(user) is None:
        return c.fail(f"user '{user}' does not exist")
    if v.current_uid and user != v.current_user:
        c.error(f"passwd: You may not view or modify password information for {user}.\n")
        return 1
    if "-S" in flags:
        c.write(f"{user} P 09/17/2026 0 99999 7 -1\n")
        return 0
    if set(flags) & {"-l", "-u", "-d", "-e"}:
        if v.current_uid:
            return c.fail("Permission denied.")
        c.write("passwd: password expiry information changed.\n")
        return 0
    if v.current_uid:
        c.error(f"Changing password for {user}.\nCurrent password: ")
    typed = [] if c.io.stdin.is_tty else split_lines(c.io.stdin.read())
    typed = typed[1:] if v.current_uid else typed
    if len(typed) < 2 or typed[0] != typed[1]:
        c.error("New password: Retype new password: Sorry, passwords do not match.\n" if len(typed) > 1 else "\n")
        c.error("passwd: Authentication token manipulation error\npasswd: password unchanged\n")
        return 10
    c.error("New password: Retype new password: passwd: password updated successfully\n")
    with privileged(v):
        set_password(v, user, typed[0])
    v.log(AUTH_LOG, f"passwd[{v.next_pid()}]", f"pam_unix(passwd:chauthtok): password changed for {user}")
    return 0


@raw("getent")
def _getent(c: Call) -> int:
    if not c.args:
        return c.fail("wrong number of arguments\nTry `getent --help' or `getent --usage' for more information.")
    base, keys = c.args[0], c.args[1:]
    paths = {"passwd": "/etc/passwd", "group": "/etc/group", "hosts": "/etc/hosts", "shadow": "/etc/shadow", "ahosts": "/etc/hosts"}
    if base not in paths:
        return c.fail(f"Unknown database: {base}\nTry `getent --help' or `getent --usage' for more information.")
    if base == "shadow" and c.vst.current_uid:
        return 2
    lines = [x for x in c.vst._file_text(paths[base]).splitlines() if x and not x.startswith("#")]
    if "hosts" in base:
        from .commands_network import resolve
        for key in keys:
            address = resolve(c, key)
            if not address:
                return 2
            c.write(f"{address:<15} {key}\n")
        return 0
    found = [x for x in lines if not keys or x.split(":")[0] in keys or x.split(":")[2] in keys]
    c.write("".join(x + "\n" for x in found))
    return 0 if found else 2


# ---------------------------------------------------------------------- packages
PACKAGES = {"apt": "2.4.13", "base-files": "12ubuntu4.7", "bash": "5.1-6ubuntu1.1", "ca-certificates": "20240203~22.04.1", "containerd.io": "1.7.22-1", "coreutils": "8.32-4.1ubuntu1.2", "cron": "3.0pl1-137ubuntu3", "curl": "7.81.0-1ubuntu1.20", "docker-ce": "5:27.3.1-1~ubuntu.22.04~jammy",
            "dpkg": "1.21.1ubuntu2.3", "gcc": "4:11.2.0-1ubuntu1", "git": "1:2.34.1-1ubuntu1.12", "iproute2": "5.15.0-1ubuntu2", "iptables": "1.8.7-1ubuntu5.2", "libc6": "2.35-0ubuntu3.8", "libssl3": "3.0.2-0ubuntu1.18", "make": "4.3-4.1build1", "net-tools": "1.60+git20181103.0eebece-1ubuntu5",
            "nginx": "1.18.0-6ubuntu14.5", "openssh-client": "1:8.9p1-3ubuntu0.10", "openssh-server": "1:8.9p1-3ubuntu0.10", "openssl": "3.0.2-0ubuntu1.18", "passwd": "1:4.8.1-2ubuntu2.2", "perl": "5.34.0-3ubuntu1.3", "postgresql-14": "14.15-0ubuntu0.22.04.1", "python3": "3.10.6-1~22.04.1",
            "rsync": "3.2.7-0ubuntu0.22.04.4", "sudo": "1.9.9-1ubuntu2.4", "systemd": "249.11-0ubuntu3.12", "tar": "1.34+dfsg-1ubuntu0.1.22.04.2", "ufw": "0.36.1-4ubuntu0.1", "unzip": "6.0-26ubuntu3.2", "vim": "2:8.2.3995-1ubuntu2.23", "wget": "1.21.2-2ubuntu1.1"}
PROVIDES = {**{package: program for program, package in COMMAND_HINTS.items()}, "htop": "htop", "tor": "tor", "cpulimit": "cpulimit", "proxychains": "proxychains", "nmap": "nmap", "python3-pip": "pip3", "build-essential": "g++", "libssl-dev": "", "libpcap-dev": "", "sshpass": "sshpass", "xmrig": "xmrig",
            "fail2ban": "fail2ban-client", "golang": "go", "nodejs": "node", "npm": "npm", "apache2": "apache2", "mysql-server": "mysqld", "redis-server": "redis-server", "tcpdump": "tcpdump", "screen": "screen", "tmux": "tmux", "zip": "zip", "p7zip-full": "7z", "whois": "whois", "bc": "bc", "gdb": "gdb", "cmake": "cmake", "autoconf": "autoconf"}


@raw("apt apt-get apt-cache apt-mark apt-key aptitude dpkg dpkg-query")
def _apt(c: Call) -> int:
    v, name = c.vst, c.name.split("/")[-1]
    installed: Dict[str, str] = v.extra.setdefault("packages", dict(PACKAGES))
    if name in ("dpkg", "dpkg-query"):
        if any(a in ("-l", "--list", "-W") for a in c.args):
            wanted = [a for a in c.args if not a.startswith("-")]
            rows = [(k, x) for k, x in sorted(installed.items()) if not wanted or any(re.fullmatch(w.replace("*", ".*"), k) for w in wanted)]
            if wanted and not rows:
                c.error(f"dpkg-query: no packages found matching {wanted[0]}\n")
                return 1
            if "-W" in c.args:
                c.write("".join(f"{k}\t{x}\n" for k, x in rows))
            else:
                c.write("Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n||/ Name                 Version                            Architecture Description\n"
                        "+++-====================-==================================-============-=================================\n" + "".join(f"ii  {k:<20} {x:<34} amd64        {k}\n" for k, x in rows))
            return 0
        if "--print-architecture" in c.args:
            c.write("amd64\n")
            return 0
        if "-S" in c.args or "-L" in c.args or "-s" in c.args:
            c.error(f"dpkg-query: no path found matching pattern {c.args[-1]}\n")
            return 1
        return 2 if root_only(c, "dpkg: error: requested operation requires superuser privilege\n") else 0
    verb = next((a for a in c.args if not a.startswith("-")), "")
    names = [a for a in c.args if not a.startswith("-")][1:]
    if verb == "list" or name == "apt-mark":
        c.write("Listing... Done\n" + "".join(f"{k}/jammy-updates,now {x} amd64 [installed]\n" for k, x in sorted(installed.items())))
        return 0
    if verb in ("search", "show", "policy", "madison"):
        for item in names:
            if item in installed or item in PROVIDES:
                c.write(f"Package: {item}\nVersion: {installed.get(item, '1.0-1ubuntu1')}\nSection: utils\nMaintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n\n" if verb == "show" else f"{item}/jammy {installed.get(item, '1.0-1ubuntu1')} amd64\n  {item}\n\n")
        return 0
    if not verb:
        c.write("apt 2.4.13 (amd64)\nUsage: apt [options] command\n\napt is a commandline package manager and provides commands for\nsearching and managing as well as querying information about packages.\n")
        return 0
    if name == "apt" and not on_terminal(c):
        c.error("\nWARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n\n")
    if v.current_uid:
        lock = "/var/lib/apt/lists/lock" if verb == "update" else "/var/lib/dpkg/lock-frontend"
        c.error(f"E: Could not open lock file {lock} - open (13: Permission denied)\n" + (f"E: Unable to lock directory /var/lib/apt/lists/\n" if verb == "update" else f"E: Unable to acquire the dpkg frontend lock ({lock}), are you root?\n"))
        return 100
    mirror = f"http://{v.profile.region}.ec2.archive.ubuntu.com/ubuntu"
    if verb == "update":
        c.sh.delay(2.4)
        c.write(f"Hit:1 {mirror} jammy InRelease\nGet:2 {mirror} jammy-updates InRelease [128 kB]\nHit:3 {mirror} jammy-backports InRelease\nGet:4 http://security.ubuntu.com/ubuntu jammy-security InRelease [129 kB]\nHit:5 https://download.docker.com/linux/ubuntu jammy InRelease\nFetched 257 kB in 1s (241 kB/s)\nReading package lists...\n")
        return 0
    c.write("Reading package lists...\nBuilding dependency tree...\nReading state information...\n")
    if verb in ("install", "reinstall"):
        fresh = []
        for item in names:
            base = item.split("=")[0]
            if base in installed:
                c.write(f"{base} is already the newest version ({installed[base]}).\n")
            elif base in PROVIDES or f"/usr/bin/{base}" and v.exists(f"/usr/bin/{base}"):
                fresh.append(base)
            else:
                c.error(f"E: Unable to locate package {item}\n")
                return 100
        c.write((f"The following NEW packages will be installed:\n  {' '.join(sorted(fresh))}\n" if fresh else "") + f"0 upgraded, {len(fresh)} newly installed, 0 to remove and 17 not upgraded.\n")
        for index, item in enumerate(fresh, 1):
            size = 40 + v.profile.number("deb" + item, 1900)
            version = f"{1 + v.profile.number('v' + item, 8)}.{v.profile.number('w' + item, 30)}-1ubuntu{1 + v.profile.number('x' + item, 4)}"
            c.sh.delay(1.1)
            c.write(f"Get:{index} {mirror} jammy/universe amd64 {item} amd64 {version} [{size} kB]\nSelecting previously unselected package {item}.\nPreparing to unpack .../{item}_{version}_amd64.deb ...\nUnpacking {item} ({version}) ...\nSetting up {item} ({version}) ...\n")
            installed[item] = version
            program = PROVIDES.get(item, "")
            if program and not v.exists(f"/usr/bin/{program}"):
                node = v.write_file(f"/usr/bin/{program}", elf_stub(program), mode=0o755)
                node.fixed_size, node.program, node.mode = size * 2300, program, 0o755
        c.write("Processing triggers for man-db (2.10.2-1) ...\n" if fresh else "")
        return 0
    if verb in ("remove", "purge", "autoremove"):
        gone = [n for n in names if n in installed]
        for item in names:
            if item not in installed:
                c.write(f"Package '{item}' is not installed, so not removed\n")
        c.write((f"The following packages will be REMOVED:\n  {' '.join(gone)}\n" if gone else "") + f"0 upgraded, 0 newly installed, {len(gone)} to remove and 17 not upgraded.\n")
        for item in gone:
            c.write(f"Removing {item} ({installed.pop(item)}) ...\n")
            program = PROVIDES.get(item, item)
            for folder in ("/usr/bin/", "/usr/sbin/"):
                if v.exists(folder + program):
                    v.unlink(folder + program)
        return 0
    c.write("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
    return 0


@raw("pip pip3")
def _pip(c: Call) -> int:
    verb = c.args[0] if c.args else ""
    if verb in ("--version", "-V"):
        c.write("pip 22.0.2 from /usr/lib/python3/dist-packages/pip (python 3.10)\n")
    elif verb in ("list", "freeze"):
        rows = [("boto3", "1.34.46"), ("botocore", "1.34.46"), ("cryptography", "3.4.8"), ("Jinja2", "3.0.3"), ("pip", "22.0.2"), ("PyYAML", "5.4.1"), ("requests", "2.25.1"), ("urllib3", "1.26.5")]
        c.write("".join(f"{a}=={b}\n" for a, b in rows) if verb == "freeze" else "Package      Version\n------------ -------\n" + "".join(f"{a:<12} {b}\n" for a, b in rows))
    elif verb == "install":
        for item in [a for a in c.args[1:] if not a.startswith("-")]:
            version = f"{1 + c.vst.profile.number('pip' + item, 5)}.{c.vst.profile.number('piq' + item, 20)}.0"
            c.sh.delay(0.9)
            c.write(f"Collecting {item}\n  Downloading {item}-{version}-py3-none-any.whl ({10 + c.vst.profile.number('pis' + item, 400)} kB)\nInstalling collected packages: {item}\nSuccessfully installed {item}-{version}\n")
    else:
        c.write("\nUsage:   \n  pip3 <command> [options]\n\nCommands:\n  install                     Install packages.\n  download                    Download packages.\n  uninstall                   Uninstall packages.\n  freeze                      Output installed packages in requirements format.\n  list                        List installed packages.\n")
    return 0


@raw("openssl")
def _openssl(c: Call) -> int:
    verb, args = (c.args[0] if c.args else ""), c.args[1:]
    if verb == "version":
        c.write("OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)\n")
        return 0
    if verb == "rand":
        size = int(next((a for a in args if a.isdigit()), "16"))
        data = b"".join(hashlib.sha256(f"{c.vst.session_id}|{c.vst.now()}|{c.sh.steps}|{i}".encode()).digest() for i in range(size // 32 + 1))[:min(size, 65536)]
        import base64
        c.write(data.hex() + "\n" if "-hex" in args else base64.b64encode(data).decode() + "\n")
        return 0
    if verb in ("dgst", "sha256", "md5", "sha1", "sha512"):
        algorithm = next((a.lstrip("-") for a in args if a.lstrip("-") in ("md5", "sha1", "sha256", "sha512")), verb if verb != "dgst" else "sha256")
        files = [a for a in args if not a.startswith("-")]
        text = read_input(c, files[0] if files else "-")
        c.write(f"{algorithm.upper()}({files[0] if files else 'stdin'})= {hashlib.new(algorithm, text.encode('utf-8', 'surrogateescape')).hexdigest()}\n")
        return 0
    if verb in ("enc", "base64") and ("-base64" in args or "-a" in args or verb == "base64") and not any(a.startswith("-aes") for a in args):
        source = next((args[i + 1] for i, a in enumerate(args[:-1]) if a == "-in"), "")
        return COMMANDS["base64"](Call(c.sh, "base64", (["-d"] if "-d" in args else ["-w", "0"] if "-A" in args else ["-w", "64"]) + ([source] if source else []), c.io))
    if verb == "passwd":
        word = next((a for a in reversed(args) if not a.startswith("-")), "") or c.io.stdin.readline().strip()
        salt = next((args[i + 1] for i, a in enumerate(args[:-1]) if a == "-salt"), c.vst.profile.base62(f"salt{word}", 8))
        kind = "6" if "-6" in args else "5" if "-5" in args else "1"
        c.write(f"${kind}${salt}${c.vst.profile.base62('crypt' + salt + word, {'1': 22, '5': 43, '6': 86}[kind])}\n")
        return 0
    if verb == "s_client":
        target = next((args[i + 1] for i, a in enumerate(args[:-1]) if a == "-connect"), "")
        c.sh.observe("connect", target)
        c.sh.delay(3.0)
        c.error("connect:errno=110\n")
        return 1
    return c.sh.generate(["openssl"] + c.args, c.io)
