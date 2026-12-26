"""The less known programs of an Ubuntu server: namespaces, limits, daemons, alternatives, disks, numbers.

Scripts that look around ask for them, and loaders use some: unshare, start-stop-daemon, fallocate,
getopt, split, pkexec. They answer as the real programs answer a normal user, or root.
"""
import hashlib
import math
import re
from typing import Any, Dict, List, Tuple

from . import commands_files, commands_network, commands_scripting, commands_text  # noqa: F401  (their commands are used below)
from .command_support import Opts, Usage, format_time, human, on_terminal, raw, read_input, split_lines, table, utility
from .commands_system import open_shell, run_as
from .shell_runtime import COMMANDS, IO, Call, Stdin, Stream
from .vst_state_tree import DISK_KB, USED_KB, VFSError, to_bytes, to_text

HINT = "\nTry '{n} --help' for more information."


def base_name(c: Call) -> str:
    return c.name.split("/")[-1]


def split_options(args: List[str], valued: str) -> Tuple[Dict[str, str], List[str]]:
    """The options before the first other word. valued: those that take the next word as their value."""
    found, rest, takes = {}, list(args), valued.split()
    while rest and rest[0].startswith("-") and len(rest[0]) > 1:
        word = rest.pop(0)
        if word == "--":
            break
        name, equals, value = word.partition("=")
        found[name] = value if equals else rest.pop(0) if name in takes and rest else ""
    return found, rest


# ---------------------------------------------------------------------- other names of programs that exist
def _alias(name: str, target: str) -> None:
    COMMANDS[name] = lambda c: COMMANDS[target](Call(c.sh, target, c.args, c.io))


for _pair in ("zegrep=zgrep zfgrep=zgrep uncompress=gunzip md5sum.textutils=md5sum which.debianutils=which nisdomainname=domainname ypdomainname=domainname sensible-pager=less "
              "zmore=more editor=nano sensible-editor=nano unlzma=unxz zdiff=diff zcmp=cmp pidwait=pgrep").split():
    _alias(*_pair.split("="))


# ---------------------------------------------------------------------- one answer is enough
REFUSED = {                    # what a normal user reads from programs that need root, and the exit code. {n}: the name of the program
    "pwconv pwunconv": ("{n}: Permission denied.\n{n}: cannot lock /etc/passwd; try again later.", 5),
    "grpconv grpunconv": ("{n}: Permission denied.\n{n}: cannot lock /etc/group; try again later.", 5),
    "pwck": ("{n}: Permission denied.\n{n}: cannot lock /etc/passwd; try again later.", 4),
    "grpck": ("{n}: Permission denied.\n{n}: cannot lock /etc/group; try again later.", 4),
    "newusers": ("{n}: Permission denied.\n{n}: cannot lock /etc/passwd; try again later.", 1),
    "chgpasswd": ("{n}: Permission denied.\n{n}: cannot lock /etc/group; try again later.", 1),
    "vigr": ("{n}: Permission denied.\n{n}: Couldn't lock file: Permission denied", 5),
    "update-passwd": ("Error opening shadow file /etc/shadow: Permission denied", 2),
    "dpkg-reconfigure dpkg-preconfigure": ("/usr/sbin/{n} must be run as root", 1),
    "debconf-show debconf-set-selections debconf-communicate": ('debconf: DbDriver "passwords" warning: could not open /var/cache/debconf/passwords.dat: Permission denied', 0),
    "login": ("login: Cannot possibly work without effective root", 1),
    "sulogin": ("sulogin: only superuser can run this program", 1),
    "cron": ("cron: can't open or create /var/run/crond.pid: Permission denied", 1),
    "rsyslogd": ("rsyslogd: pidfile '/run/rsyslogd.pid' and pid 601 already exist.\nIf you want to run multiple instances of rsyslog, you need to specify\ndifferent pid files for them (-i option).", 1),
    "fstrim": ("fstrim: /: FITRIM ioctl failed: Operation not permitted", 1),
    "pivot_root switch_root": ("{n}: failed to change root from `.' to `.': Operation not permitted", 1),
}
NEEDS = {                      # what programs say without an operand
    "addpart delpart resizepart ldattach blockdev agetty getty": ("{n}: not enough arguments" + HINT, 1),
    "chcpu chmem ipcmk partx setterm": ("{n}: bad usage" + HINT, 1),
    "blkdiscard": ("{n}: no device specified", 1),
    "blkzone": ("{n}: no command specified", 1),
    "fsfreeze": ("{n}: neither --freeze or --unfreeze specified", 1),
    "hardlink": ("{n}: no directory or file specified", 1),
    "fincore": ("{n}: no file specified" + HINT, 1),
    "chcon pathchk": ("{n}: missing operand" + HINT, 1),
    "scriptreplay scriptlive": ("{n}: timing file not specified", 1),
    "rtcwake": ("{n}: must provide wake time (see --seconds, --time and --date options)", 1),
    "dpkg-deb dpkg-split dpkg-statoverride": ("{n}: error: need an action option\n\nType {n} --help for help.", 2),
    "diff3 sdiff": ("{n}: missing operand after '{n}'\n{n}: Try '{n} --help' for more information.", 2),
    "logsave": ("Usage: logsave [-asv] logfile program", 1),
    "pam_getenv": ("Usage: pam_getenv [-l] [-s] env_var", 255),
    "mkhomedir_helper": ("Usage: mkhomedir_helper <username> [<umask> [<skeldir>]]", 14),
    "pldd": ("Exactly one parameter with process ID required.\nTry `pldd --help' or `pldd --usage' for more information.", 1),
    "readprofile": ("readprofile: /proc/profile: No such file or directory", 1),
    "wdctl": ("wdctl: No default device is available.: No such file or directory", 1),
    "invoke-rc.d": ("invoke-rc.d: syntax error: missing required parameter, --help assumed", 103),
    "cpgr cppw": ("{n}: wrong number of arguments, -h for usage\n{n}: no changes", 1),
    "write": ("write: usage: write <user> [<ttyname>]", 1),
}
QUIET = {"ischroot": 1, "clear_console": 0, "toe": 0, "faillog": 0, "zdump": 0, "locale-check": 0, "zramctl": 0, "expiry": 0, "savelog": 0, "tabs": 0, "ipcrm": 0, "installkernel": 0, "e2scrub": 0, "zic": 0, "deb-systemd-helper": 0}


def _fixed(table: Dict[str, Tuple[str, int]], when: Any) -> None:
    def make(text: str, code: int) -> Any:
        def run(c: Call) -> int:
            if not when(c):
                return 0
            c.error(text.replace("{n}", base_name(c)) + "\n")
            return code
        return run
    for names, (text, code) in table.items():
        for name in names.split():
            COMMANDS[name] = make(text, code)


_fixed(REFUSED, lambda c: c.vst.current_uid != 0)
_fixed(NEEDS, lambda c: not [a for a in c.args if not a.startswith("-")])
for _name, _code in QUIET.items():
    COMMANDS[_name] = lambda c, code=_code: code


# ---------------------------------------------------------------------- numbers and text
@raw("factor")
def _factor(c: Call) -> int:
    code = 0
    for word in c.args or c.io.stdin.read().split():
        if not re.fullmatch(r"\+?\d{1,18}", word):
            code = c.fail(f"‘{word}’ is not a valid positive integer")
            continue
        number, parts, divisor = int(word), [], 2
        while divisor * divisor <= number and divisor < 1000000:
            while number % divisor == 0:
                parts.append(divisor)
                number //= divisor
            divisor += 1 if divisor == 2 else 2
        c.write(f"{int(word)}:" + "".join(f" {part}" for part in parts + ([number] if number > 1 else [])) + "\n")
    return code


@utility("numfmt", "z", "dftspFg", "delimiter=d from=f to=t suffix=s padding=p field=F format=g round=g", 1)
def _numfmt(c: Call, o: Opts, words: List[str]) -> int:
    units, code = "KMGTPEZY", 0
    for word in words or c.io.stdin.read().split():
        match = re.fullmatch(r"(-?\d+(?:\.\d+)?)([KMGTPEZY]?)(i?)", word)
        if not match or match.group(2) and "f" not in o:
            code = c.fail(f"invalid number: ‘{word}’" if not match else f"rejecting suffix in input: ‘{word}’ (consider using --from)", 2)
            continue
        value, target = float(match.group(1)), str(o.get("t", "none"))
        if match.group(2):
            value *= (1024 if str(o["f"]).startswith("iec") or match.group(3) else 1000) ** (units.index(match.group(2)) + 1)
        step, power = 1000 if target == "si" else 1024, 0
        while target != "none" and abs(value) >= step and power < 8:
            value, power = value / step, power + 1
        tenth = math.ceil(round(value * 10, 6)) / 10
        text = f"{value:g}" if not power and value % 1 else f"{value:.0f}" if not power else f"{tenth:.1f}" if tenth < 10 else str(math.ceil(value))
        c.write((text + (units[power - 1] + ("i" if target == "iec-i" else "") if power else "") + str(o.get("s", ""))).rjust(o.number("p")) + "\n")
    return code


@utility("split", "dxeuv", "balnt", "bytes=b lines=l number=n suffix-length=a numeric-suffixes=d hex-suffixes=x additional-suffix=t verbose=v")
def _split(c: Call, o: Opts, words: List[str]) -> int:
    path, prefix = (words + ["-", "x"][len(words):])[:2] if len(words) < 2 else words[:2]
    try:
        text = read_input(c, path)
    except VFSError as problem:
        return c.fail(f"cannot open '{path}' for reading: {problem}")
    if "b" in o or "n" in o:
        match = re.fullmatch(r"(\d+)([kKmM]?)B?", str(o.get("b", "0")))
        size = max(1, int(match.group(1)) * {"": 1, "k": 1024, "m": 1048576}[match.group(2).lower()] if match and "b" in o else -(-len(text) // max(1, o.number("n", 1))))
        pieces = [text[i:i + size] for i in range(0, len(text), size)]
    else:
        lines, count = text.splitlines(True), max(1, o.number("l", 1000))
        pieces = ["".join(lines[i:i + count]) for i in range(0, len(lines), count)]
    width, letters = o.number("a", 2), "0123456789" if "d" in o else "0123456789abcdef" if "x" in o else "abcdefghijklmnopqrstuvwxyz"
    if len(pieces) > min(len(letters) ** width, 2000):
        return c.fail("output file suffixes exhausted")
    for number, piece in enumerate(pieces):
        suffix = ""
        for _ in range(width):
            number, digit = divmod(number, len(letters))
            suffix = letters[digit] + suffix
        c.vst.write_file(f"{prefix}{suffix}{o.get('t', '')}", piece)
    return 0


@utility("join", "i", "t12aveoj", "ignore-case=i", 1)
def _join(c: Call, o: Opts, files: List[str]) -> int:
    if len(files) != 2:
        raise Usage(f"missing operand after ‘{files[0]}’{HINT.replace('{n}', 'join')}" if files else f"missing operand{HINT.replace('{n}', 'join')}")
    mark, places = o.get("t"), [o.number("1", o.number("j", 1)) - 1, o.number("2", o.number("j", 1)) - 1]
    tables = [[line.split(mark) for line in split_lines(read_input(c, path))] for path in files]
    glue, used = mark or " ", set()
    for left in tables[0]:
        key = left[places[0]] if places[0] < len(left) else ""
        pairs = [(i, right) for i, right in enumerate(tables[1]) if (right[places[1]] if places[1] < len(right) else "") == key]
        for index, right in pairs:
            used.add(index)
            c.write(glue.join([key] + left[:places[0]] + left[places[0] + 1:] + right[:places[1]] + right[places[1] + 1:]) + "\n")
        if not pairs and "1" in o.every.get("a", []):
            c.write(glue.join(left) + "\n")
    for index, right in enumerate(tables[1]):
        if index not in used and "2" in o.every.get("a", []):
            c.write(glue.join(right) + "\n")
    return 0


@raw("tsort")
def _tsort(c: Call) -> int:
    words = read_input(c, c.args[0] if c.args else "-").split()
    after: Dict[str, List[str]] = {word: [] for word in words}
    for first, second in zip(words[::2], words[1::2]):
        if first != second:
            after[first].append(second)
    waiting = {word: sum(word in others for others in after.values()) for word in after}
    while waiting:
        ready = [word for word in waiting if not waiting[word]] or [next(iter(waiting))]
        for word in ready:
            c.write(word + "\n")
            del waiting[word]
            for other in after[word]:
                if other in waiting:
                    waiting[other] = max(0, waiting[other] - 1)
    return 0


@utility("link", "", "")
def _link(c: Call, o: Opts, words: List[str]) -> int:
    if len(words) != 2:
        raise Usage(f"missing operand{f' after ‘{words[0]}’' if words else ''}{HINT.replace('{n}', 'link')}")
    return COMMANDS["ln"](Call(c.sh, "ln", ["-P"] + words, c.io))


@raw("basenc")
def _basenc(c: Call) -> int:
    kind = next((a[2:] for a in c.args if a in ("--base64", "--base32", "--base16", "--base64url")), "")
    rest = [a for a in c.args if a != f"--{kind}"]
    if not kind:
        return c.fail("missing encoding type" + HINT.replace("{n}", "basenc"))
    if kind == "base16":
        if "-d" in rest or "--decode" in rest:
            return COMMANDS["xxd"](Call(c.sh, "xxd", ["-r", "-p"] + [a for a in rest if not a.startswith("-")], c.io))
        return COMMANDS["xxd"](Call(c.sh, "xxd", ["-p", "-u", "-c", "38"] + rest, c.io))
    return COMMANDS[kind[:6]](Call(c.sh, kind[:6], rest, c.io))


@raw("tempfile")
def _tempfile(c: Call) -> int:
    c.error("WARNING: tempfile is deprecated; consider using mktemp instead.\n")
    return COMMANDS["mktemp"](Call(c.sh, "mktemp", ["/tmp/fileXXXXXX"], c.io))


@raw("mcookie")
def _mcookie(c: Call) -> int:
    c.write(hashlib.md5(f"{c.vst.session_id}|{c.vst.now()}|{c.sh.steps}".encode()).hexdigest() + "\n")
    return 0


@raw("getopt")
def _getopt(c: Call) -> int:
    args, short, given, longs, name, quiet = list(c.args), "", False, [], "getopt", False
    if args[:1] in (["-T"], ["--test"]):
        return 4
    plain = bool(args) and not args[0].startswith("-")             # the old form: getopt ab: "$@"
    if plain:
        short, given, args = args[0], True, args[1:]
    bare = plain
    while args and not plain:
        arg = args.pop(0)
        if arg == "--":
            break
        key, equals, value = arg.partition("=") if arg.startswith("--") else (arg[:2], "", arg[2:])
        if key in ("-o", "--options", "-l", "--long", "--longoptions", "-n", "--name", "-s", "--shell"):
            value = value or (args.pop(0) if args and not equals else "")
            if key in ("-o", "--options"):
                short, given = value, True
            elif key in ("-n", "--name"):
                name = value
            elif key not in ("-s", "--shell"):
                longs += [word for word in re.split(r"[,\s]+", value) if word]
        elif key in ("-q", "--quiet"):
            quiet = True
        elif key in ("-u", "--unquoted"):
            bare = True
        elif not arg.startswith("-"):
            args.insert(0, arg)
            break
    if not given:
        return c.fail("missing optstring argument" + HINT.replace("{n}", "getopt"), 2)
    table = {word.rstrip(":"): len(word) - len(word.rstrip(":")) for word in longs}
    letters = {match.group(1): len(match.group(2)) for match in re.finditer(r"([^:])(:{0,2})", short.lstrip("+-"))}
    out: List[str] = []
    rest: List[str] = []
    errors: List[str] = []

    def quote(text: str) -> str:
        return text if bare else "'" + text.replace("'", "'\\''") + "'"
    while args:
        arg = args.pop(0)
        if arg == "--":
            rest += args
            break
        if arg.startswith("--"):
            word, equals, value = arg[2:].partition("=")
            found = [w for w in table if w == word] or [w for w in table if w.startswith(word)]
            if len(found) != 1:
                errors.append(f"unrecognized option '--{word}'" if not found else f"option '--{word}' is ambiguous; possibilities: " + " ".join(f"'--{w}'" for w in found))
            elif table[found[0]] == 1 and not equals and not args:
                errors.append(f"option '--{found[0]}' requires an argument")
            elif not table[found[0]] and equals:
                errors.append(f"option '--{found[0]}' doesn't allow an argument")
            else:
                out.append("--" + found[0])
                if table[found[0]]:
                    out.append(quote(value if equals or table[found[0]] == 2 else args.pop(0)))
        elif arg.startswith("-") and len(arg) > 1:
            cluster = arg[1:]
            while cluster:
                letter, cluster = cluster[0], cluster[1:]
                if letter not in letters:
                    errors.append(f"invalid option -- '{letter}'")
                elif letters[letter] == 1 and not cluster and not args:
                    errors.append(f"option requires an argument -- '{letter}'")
                else:
                    out.append("-" + letter)
                    if letters[letter]:
                        out.append(quote(cluster or (args.pop(0) if letters[letter] == 1 else "")))
                        cluster = ""
        elif short.startswith("+"):
            rest += [arg] + args
            break
        else:
            rest.append(arg)
    c.error("" if quiet else "".join(f"{name}: {text}\n" for text in errors))
    c.write(" " + " ".join(out + ["--"] + [quote(word) for word in rest]) + "\n")
    return 1 if errors else 0


# ---------------------------------------------------------------------- programs that start another program
@raw("unshare nsenter setpriv setarch linux32 linux64 i386 x86_64 choom uclampset prlimit chrt")
def _around(c: Call) -> int:
    name, v = base_name(c), c.vst
    args = list(c.args)
    if name == "setarch":
        if not args:
            return c.fail("no architecture argument or personality flags specified")
        if not args[0].startswith("-") and args.pop(0) not in ("x86_64", "i386", "i486", "i586", "i686", "linux32", "linux64", "athlon"):
            return c.fail(f"{c.args[0]}: Unrecognized architecture")
    found, rest = split_options(args, {"unshare": "--propagation --map-user --map-group -R --root -w --wd -S --setuid -G --setgid", "nsenter": "-t --target -S --setuid -G --setgid",
                                       "setpriv": "--reuid --regid --groups --inh-caps --ambient-caps --bounding-set --securebits --pdeathsig --selinux-label --apparmor-profile",
                                       "choom": "-n --adjust -p --pid", "prlimit": "-p --pid -o --output", "uclampset": "-m -M -p --pid", "chrt": "-T -P -D"}.get(name, ""))
    if name == "unshare" and v.current_uid:                      # as /proc/sys/kernel/unprivileged_userns_clone says
        return c.fail("unshare failed: Operation not permitted")
    if name == "nsenter" and v.current_uid and found:
        kind = next((kind for letter, kind in (("-m", "mnt"), ("--mount", "mnt"), ("-u", "uts"), ("-n", "net"), ("-p", "pid")) if letter in found), "ipc")
        return c.fail(f"cannot open /proc/{found.get('-t') or found.get('--target') or 1}/ns/{kind}: Permission denied")
    if name == "choom" and not rest:
        pid = found.get("-p") or found.get("--pid")
        if not pid:
            return c.fail("no PID or COMMAND specified" + HINT.replace("{n}", name))
        c.write(f"pid {pid}'s current OOM score: {0 if pid == '1' else 666}\npid {pid}'s current OOM score adjust value: 0\n")
        return 0
    if name == "chrt":
        if "-m" in found or "--max" in found:
            c.write("".join(f"SCHED_{kind} min/max priority\t: {limits}\n" for kind, limits in (("OTHER", "0/0"), ("FIFO", "1/99"), ("RR", "1/99"), ("BATCH", "0/0"), ("IDLE", "0/0"), ("DEADLINE", "0/0"))))
            return 0
        if "-p" in found or "--pid" in found or len(rest) < 2:
            pid = rest[-1] if rest and rest[-1].isdigit() else ""
            if not pid:
                return c.fail("bad usage" + HINT.replace("{n}", name))
            if int(pid) not in v.procs:
                return c.fail(f"failed to get pid {pid}'s policy: No such process")
            c.write(f"pid {pid}'s current scheduling policy: SCHED_OTHER\npid {pid}'s current scheduling priority: 0\n")
            return 0
        if v.current_uid and not set(found) & {"-i", "--idle", "-b", "--batch", "-o", "--other"}:
            return c.fail("failed to set pid 0's policy: Operation not permitted")
        rest = rest[1:]                                             # the priority
    if name == "prlimit" and not rest:
        rows = (("AS", "address space limit", "", "", "bytes"), ("CORE", "max core file size", "0", "", "bytes"), ("CPU", "CPU time", "", "", "seconds"), ("DATA", "max data size", "", "", "bytes"),
                ("FSIZE", "max file size", "", "", "bytes"), ("LOCKS", "max number of file locks held", "", "", "locks"), ("MEMLOCK", "max locked-in-memory address space", "4210704384", "4210704384", "bytes"),
                ("MSGQUEUE", "max bytes in POSIX mqueues", "819200", "819200", "bytes"), ("NICE", "max nice prio allowed to raise", "0", "0", ""), ("NOFILE", "max number of open files", "1024", "1048576", "files"),
                ("NPROC", "max number of processes", "127734", "127734", "processes"), ("RSS", "max resident set size", "", "", "bytes"), ("RTPRIO", "max real-time priority", "0", "0", ""),
                ("RTTIME", "timeout for real-time tasks", "", "", "microsecs"), ("SIGPENDING", "max number of pending signals", "127734", "127734", "signals"), ("STACK", "max stack size", "8388608", "", "bytes"))
        c.write(f"{'RESOURCE':<10} {'DESCRIPTION':<34} {'SOFT':>10} {'HARD':>10} UNITS\n" + "".join(f"{a:<10} {b:<34} {x or 'unlimited':>10} {y or 'unlimited':>10} {unit}".rstrip() + "\n" for a, b, x, y, unit in rows))
        return 0
    if name == "setpriv":
        if "-d" in found or "--dump" in found:
            groups = ",".join(str(number) for number, _ in v.groups_of(v.current_user))
            c.write(f"uid: {v.current_uid}\neuid: {v.current_uid}\ngid: {v.current_gid}\negid: {v.current_gid}\nSupplementary groups: {groups}\nno_new_privs: 0\n")
            return 0
        if not rest:
            return c.fail("No program specified")
        if ("--reuid" in found or "--regid" in found) and v.current_uid:
            return c.fail("setresuid failed: Operation not permitted" if "--reuid" in found else "setresgid failed: Operation not permitted")
        user = v.user_names().get(int(found["--reuid"]), found["--reuid"]) if found.get("--reuid", "").isdigit() else found.get("--reuid", "")
        if user and v.user_entry(user):
            return run_as(c, user, rest)
    return c.sh.invoke(rest, c.io, functions=False) if rest else open_shell(c)


@raw("runuser")
def _runuser(c: Call) -> int:
    if c.vst.current_uid:
        return c.fail("may not be used by non-root users")
    found, rest = split_options(c.args, "-u --user -g --group -G --supp-group")
    user = found.get("-u") or found.get("--user")
    if user:
        return run_as(c, user, rest) if c.vst.user_entry(user) and rest else c.fail(f"user {user} does not exist or the user entry does not contain all the required fields" if rest else "no command was specified")
    return COMMANDS["su"](Call(c.sh, "su", c.args, c.io))


@raw("sg")
def _sg(c: Call) -> int:
    words = [a for a in c.args if a not in ("-", "-c")]
    if not words:
        return c.error("Usage: sg group [[-c] command]\n") or 1
    if words[0] not in [name for _, name in c.vst.groups_of(c.vst.current_user)] and c.vst.current_uid:
        return c.error(f"sg: group '{words[0]}' does not exist\n" if words[0] not in c.vst.group_names().values() else "Password: \nInvalid password.\n") or 1
    return c.sh.invoke(["sh", "-c", " ".join(words[1:])], c.io) if words[1:] else open_shell(c)


@raw("pkexec")
def _pkexec(c: Call) -> int:
    found, rest = split_options(c.args, "--user")
    if "--version" in found:
        c.write("pkexec version 0.105\n")
        return 0
    if not rest:
        c.error("pkexec --version |\n       --help |\n       --disable-internal-agent |\n       [--user username] [PROGRAM] [ARGUMENTS...]\n\nSee the pkexec manual page for more details.\n")
        return 127
    program = c.sh.find_program(rest[0]) if "/" not in rest[0] else (rest[0], None) if c.vst.exists(rest[0]) else None
    if not program:
        c.error(f"Cannot run program {rest[0]}: No such file or directory\n")
        return 127
    if c.vst.current_uid == 0:
        return run_as(c, found.get("--user") or "root", rest)
    if on_terminal(c):
        user = c.vst.current_user
        c.error(f"==== AUTHENTICATING FOR org.freedesktop.policykit.exec ===\nAuthentication is needed to run `{program[0]}' as the super user\nAuthenticating as: {user.capitalize()} ({user})\nPassword: \n"
                "polkit-agent-helper-1: pam_authenticate failed: Authentication failure\n==== AUTHENTICATION FAILED ===\n")
    c.error("Error executing command as another user: Not authorized\n\nThis incident has been reported.\n")
    return 127


@raw("start-stop-daemon")
def _daemon(c: Call) -> int:
    cut = c.args.index("--") if "--" in c.args else len(c.args)
    args, extra, v = list(c.args[:cut]), c.args[cut + 1:], c.vst
    names = {"S": "start", "K": "stop", "T": "status", "x": "exec", "a": "startas", "n": "name", "p": "pidfile", "u": "user", "c": "chuid", "b": "background", "m": "make-pidfile", "q": "quiet",
             "o": "oknodo", "s": "signal", "R": "retry", "d": "chdir", "N": "nicelevel", "t": "test", "g": "group", "O": "output"}
    valued = ("exec", "startas", "name", "pidfile", "user", "chuid", "signal", "retry", "chdir", "nicelevel", "group", "output", "pid", "ppid", "umask")
    o: Dict[str, str] = {}
    while args:
        arg = args.pop(0)
        for key in [arg[2:].partition("=")[0]] if arg.startswith("--") else [names.get(letter, letter) for letter in arg[1:]] if arg.startswith("-") else []:
            o[key] = arg.partition("=")[2] or (args.pop(0) if key in valued and args else "")
    if not {"start", "stop", "status"} & set(o):
        return c.fail("need one of --start or --stop or --status" + HINT.replace("{n}", "start-stop-daemon"), 3)
    program = o.get("startas") or o.get("exec") or ""
    label = o.get("exec") or o.get("name") or "process"
    pids: List[int] = []
    if "pidfile" in o:
        text = v.read_file(o["pidfile"]).strip() if v.exists(o["pidfile"]) else ""
        pids = [int(text)] if text.isdigit() and int(text) in v.procs else []
    elif program or "name" in o:
        wanted = v.abspath(o["exec"]) if "exec" in o else o.get("name", program)
        pids = [p.pid for p in v.procs.values() if p.exe == wanted or p.cmd.split(" ")[0] == wanted or p.comm == wanted]
    if "status" in o:
        return 0 if pids else 3
    quiet = "quiet" in o
    if "stop" in o:
        if not pids:
            c.write("" if quiet else f"No {label} found running; none killed.\n" if "pidfile" not in o else f"No process in pidfile '{o['pidfile']}' found running; none killed.\n")
            return 0 if "oknodo" in o else 1
        return COMMANDS["kill"](Call(c.sh, "kill", ["-" + (o.get("signal") or "TERM").removeprefix("SIG")] + [str(pid) for pid in pids], c.io))
    if not program:
        return c.fail("--start needs --exec or --startas" + HINT.replace("{n}", "start-stop-daemon"), 3)
    if pids:
        c.write("" if quiet else f"{label} already running.\n")
        return 0 if "oknodo" in o else 1
    if not v.exists(program):
        return c.fail(f"unable to stat {program} (No such file or directory)", 2)
    if "chuid" in o and v.current_uid:
        return c.fail("unable to set initgroups to be able to change user (Operation not permitted)", 2)
    if "background" not in o:
        return c.sh.invoke([program] + extra, c.io, functions=False)
    before, sink = set(v.procs), []                                 # type: ignore[var-annotated]
    c.sh.invoke([program] + extra, IO(Stdin(""), Stream(c.sh, sink, 1), Stream(c.sh, sink, 2)), functions=False)
    started = [pid for pid in v.procs if pid not in before] or [v.spawn(" ".join([program] + extra), tty="?", stat="Ss", exe=v.abspath(program)).pid]
    if "make-pidfile" in o and "pidfile" in o:
        v.write_file(o["pidfile"], f"{started[-1]}\n")
    return 0


@raw("run-parts")
def _run_parts(c: Call) -> int:
    folders = [a for a in c.args if not a.startswith("-")]
    if not folders:
        return c.fail("missing operand" + HINT.replace("{n}", "run-parts"))
    try:
        items = c.vst.entries(c.vst.lookup(folders[0]))
    except VFSError as problem:
        return c.fail(f"failed to open directory {folders[0]}: {problem}")
    code = 0
    for node in items:
        path = f"{folders[0].rstrip('/')}/{node.name}"
        if not re.fullmatch(r"[A-Za-z0-9_-]+", node.name) or node.kind == "dir" or "--list" not in c.args and not c.vst.may(node, 1):
            continue
        if "--list" in c.args or "--test" in c.args:
            c.write(path + "\n")
        elif c.sh.invoke([path], c.io, functions=False):
            code = c.fail(f"{path} exited with return code {c.sh.status or 1}")
    return code


# ---------------------------------------------------------------------- processes, memory, namespaces
@raw("renice")
def _renice(c: Call) -> int:
    words = [a for a in c.args if a not in ("-n", "-p", "--priority", "--pid", "-g", "-u")]
    if len(words) < 2 or not re.fullmatch(r"[-+]?\d+", words[0]):
        return c.fail("not enough arguments" + HINT.replace("{n}", "renice") if len(words) < 2 else f"invalid priority '{words[0]}'" + HINT.replace("{n}", "renice"))
    code = 0
    for word in words[1:]:
        proc = c.vst.procs.get(int(word)) if word.isdigit() else None
        if not proc:
            code = c.fail(f"failed to get priority for {word} (process ID): No such process" if word.isdigit() else f"bad process ID value: {word}")
        elif c.vst.current_uid and (int(words[0]) < 0 or proc.user != c.vst.current_user):
            code = c.fail(f"failed to set priority for {word} (process ID): {'Permission denied' if proc.user == c.vst.current_user else 'Operation not permitted'}")
        else:
            c.write(f"{word} (process ID) old priority 0, new priority {min(19, int(words[0]))}\n")
    return code


@raw("pwdx pmap")
def _process_map(c: Call) -> int:
    name, code = base_name(c), 0
    pids = [a.replace("/proc/", "") for a in c.args if not a.startswith("-")]
    if not pids:
        c.error(f"\nUsage:\n {name} {'pid...' if name == 'pwdx' else '[options] PID [PID ...]'}\n")
        return 1
    for word in pids:
        proc = c.vst.procs.get(int(word)) if word.isdigit() else None
        if not proc:
            code = c.fail(f"invalid process id: {word}") if name == "pwdx" and not word.isdigit() else c.error(f"{word}: No such process\n" if name == "pwdx" else "") or 1
            continue
        mine = not c.vst.current_uid or proc.user == c.vst.current_user
        if name == "pwdx":
            c.write(f"{word}: {c.vst.current_working_dir if proc.pid == c.vst.shell_pid else '/'}\n") if mine else c.error(f"{word}: Permission denied\n")
            code = code if mine else 1
        else:
            c.write(f"{word}:   {proc.cmd}\n")
            size = c.vst.profile.number("map" + proc.comm, 900) + 40
            c.write(f"000055d0c4a1b000 {size:>6}K r-x-- {proc.comm}\n00007f3a5c000000   1620K r-x-- libc.so.6\n00007ffd2c9a1000    132K rw---   [ stack ]\n total {proc.vsz:>16}K\n" if mine else "")
    return code


@raw("lsns")
def _lsns(c: Call) -> int:
    v = c.vst
    own = [p for p in v.procs.values() if not v.current_uid or p.user == v.current_user] or list(v.procs.values())
    c.write("        NS TYPE   NPROCS   PID USER   COMMAND\n")
    for number, kind in ((4026531834, "time"), (4026531835, "cgroup"), (4026531836, "pid"), (4026531837, "user"), (4026531838, "uts"), (4026531839, "ipc"), (4026531840, "net"), (4026531841, "mnt")):
        c.write(f"{number} {kind:<6} {len(own):>6} {own[0].pid:>5} {own[0].user:<6} {own[0].cmd[:60]}\n")
    return 0


@raw("ipcs lslocks")
def _ipcs(c: Call) -> int:
    if base_name(c) == "lslocks":
        c.write("COMMAND           PID  TYPE SIZE MODE  M START END PATH\ncron              601 FLOCK      WRITE 0     0   0 /run...\n")
        return 0
    c.write("\n------ Message Queues --------\nkey        msqid      owner      perms      used-bytes   messages    \n\n------ Shared Memory Segments --------\n"
            "key        shmid      owner      perms      bytes      nattch     status      \n\n------ Semaphore Arrays --------\nkey        semid      owner      perms      nsems     \n\n")
    return 0


# ---------------------------------------------------------------------- files and disks
@raw("namei")
def _namei(c: Call) -> int:
    paths, code = [a for a in c.args if not a.startswith("-")], 0
    if not paths:
        return c.fail("pathname argument is missing" + HINT.replace("{n}", "namei"))
    users, groups, long = c.vst.user_names(), c.vst.group_names(), any(re.fullmatch(r"-\w*[lo]\w*|--long|--owners", a) for a in c.args)
    for path in paths:
        c.write(f"f: {path}\n")
        built = "/" if path.startswith("/") else ""
        for part in (["/"] if built else []) + [p for p in path.split("/") if p]:
            built = built if part == "/" else built.rstrip("/") + "/" + part if built else part
            try:
                node = c.vst.lookup(built, follow=False)
            except VFSError as problem:
                c.write(f"{'' if not long else ' ' * 22}   {part} - {problem}\n")
                code = 1
                break
            tail = f" -> {node.target}" if node.kind == "link" else ""
            c.write(f"{node.type_char + node.permissions} {users.get(node.uid, node.uid):<4} {groups.get(node.gid, node.gid):<4} {part}{tail}\n" if long else f" {node.type_char} {part}{tail}\n")
    return code


@raw("fallocate")
def _fallocate(c: Call) -> int:
    found, rest = split_options(c.args, "-l --length -o --offset")
    if not rest:
        return c.fail("no filename specified")
    size = found.get("-l") or found.get("--length") or next((a[2:] for a in c.args if re.match(r"-l\d", a)), "")
    if not size:
        return c.fail("no length argument specified")
    match = re.fullmatch(r"(\d+)\s*([KMGT]?)(i?B)?", size, re.I)
    if not match:
        return c.fail("invalid length value specified")
    length = int(match.group(1)) * (1000 if (match.group(3) or "").upper() == "B" else 1024) ** " KMGT".index(match.group(2).upper() or " ")
    if length > (DISK_KB - USED_KB - c.vst.new_kilobytes()) * 1024:
        return c.fail("fallocate failed: No space left on device")
    return COMMANDS["truncate"](Call(c.sh, "fallocate", ["-s", str(length), rest[0]], c.io))


DISK_TOOLS = ("mkfs mkfs.ext2 mkfs.ext3 mkfs.ext4 mke2fs mkfs.minix mkfs.bfs mkfs.cramfs fsck fsck.ext2 fsck.ext3 fsck.ext4 e2fsck fsck.minix fsck.cramfs tune2fs dumpe2fs resize2fs e2label e2image e2freefrag "
              "e2mmpstatus e2undo e4crypt e4defrag filefrag debugfs badblocks mkswap parted wipefs swaplabel isosize findfs losetup")


@raw(DISK_TOOLS)
def _disk(c: Call) -> int:
    name, v = base_name(c), c.vst
    words = [a for a in c.args if not a.startswith("-")]
    paths = [a for a in words if a.startswith(("/", "./")) or v.exists(a)]
    e2 = "2fs" in name or "ext" in name or name.startswith("e") or name in ("mkfs", "debugfs", "filefrag")
    title = f"{'e2fsck' if 'fsck' in name else 'mke2fs' if name.startswith('mk') else name} 1.46.5 (30-Dec-2021)\n" if e2 else ""
    if name == "findfs":
        c.write("/dev/nvme0n1p1\n" if "cloudimg-rootfs" in "".join(words) else "/dev/nvme0n1p15\n" if "UEFI" in "".join(words) else "")
        return 0 if words else c.fail("bad usage" + HINT.replace("{n}", name), 2)
    if name == "losetup":
        return 0 if not paths and "-f" not in c.args else c.fail("cannot find an unused loop device: Permission denied" if not paths else f"{paths[0]}: failed to set up loop device: Permission denied") if v.current_uid else c.write("/dev/loop0\n" if "-f" in c.args and not paths else "") or 0
    if not paths:
        if name == "fsck":
            c.write("fsck from util-linux 2.37.2\n")
            return 0
        c.error((title if name in ("dumpe2fs", "resize2fs", "e2image", "tune2fs") else "") + f"Usage: {name} [options] device\n" if e2 or name == "parted" else f"{name}: no device specified" + HINT.replace("{n}", name) + "\n")
        return 1
    path = paths[0]
    try:
        node = v.lookup(path)
    except VFSError as problem:
        if e2:
            c.error(f"{title}{name}: {problem} while trying to open {path}\nCouldn't find valid filesystem superblock.\n" if not name.startswith("mk") else f"{title}The file {path} does not exist and no size was specified.\n")
        else:
            c.fail(f"cannot open {path}: {problem}")
        return 1
    if not v.may(node, 4) or name.startswith("mk") and not v.may(node, 2):
        c.error(f"{title}{name}: Permission denied while trying to {'determine filesystem size' if name.startswith('mk') else f'open {path}'}\n" if e2 else f"{name}: cannot open {path}: Permission denied\n")
        return 1
    identity = "-".join(hashlib.md5(f"{path}{v.now()}".encode()).hexdigest()[a:b] for a, b in ((0, 8), (8, 12), (12, 16), (16, 20), (20, 32)))
    if name == "mkswap":
        size = node.size // 4096 * 4096 - 4096
        if size < 36864:
            return c.fail("error: swap area needs to be at least 40 KiB")
        if node.mode & 0o077:
            c.error(f"mkswap: {path}: insecure permissions {node.mode & 0o777:04o}, fix with: chmod 0600 {path}\n")
        page = b"\0" * 1024 + b"\1\0\0\0" + (size // 4096).to_bytes(4, "little") + b"\0" * 4 + bytes.fromhex(identity.replace("-", ""))
        whole, node.content = node.size, to_text(page.ljust(4086, b"\0") + b"SWAPSPACE2")
        node.fixed_size = whole
        unit, name = (1073741824, "GiB") if size >= 1073741824 else (1048576, "MiB") if size >= 1048576 else (1024, "KiB")
        c.write(f"Setting up swapspace version 1, size = {f'{size / unit:.1f}'.removesuffix('.0')} {name} ({size} bytes)\nno label, UUID={identity}\n")
        return 0
    if name.startswith("mk") and node.kind == "block":
        c.error(f"{title}{path} contains a ext4 file system labelled 'cloudimg-rootfs'\n\tlast mounted on / on {format_time(v.boot_time, '%a %b %e %H:%M:%S %Y')}\n{path} is mounted; will not make a {'filesystem' if e2 else 'file system'} here!\n")
        return 1
    if name.startswith("mk") and e2:
        blocks = node.size // 4096
        c.error(title)
        c.write(f"Discarding device blocks: done                            \nCreating filesystem with {blocks} 4k blocks and {max(16, blocks // 4)} inodes\nFilesystem UUID: {identity}\n\n"
                "Allocating group tables: done                            \nWriting inode tables: done                            \nCreating journal (4096 blocks): done\nWriting superblocks and filesystem accounting information: done\n\n")
        return 0
    if "fsck" in name and node.kind == "block":
        c.error(title)
        c.write(f"{path} is mounted.\ne2fsck: Cannot continue, aborting.\n\n\n")
        return 8
    if name == "e2label" and node.kind == "block":
        c.write("cloudimg-rootfs\n" if not path.endswith("15") else "")
        return 0
    if name == "filefrag":
        c.write(f"{path}: {1 if node.size else 0} extent{'' if node.size else 's'} found\n")
        return 0
    if e2 and node.kind != "block":
        c.error(f"{title}{name}: Bad magic number in super-block while trying to open {path}\nCouldn't find valid filesystem superblock.\n")
        return 1
    return 0


@raw("swapon swapoff")
def _swap(c: Call) -> int:
    """A swap file that root switches on is part of free, top, /proc/meminfo and /proc/swaps."""
    name, v = base_name(c), c.vst
    found, paths = split_options(c.args, "-p --priority -o --options -L -U")
    areas: List[Tuple[str, int]] = v.extra.setdefault("swap", [])
    if name == "swapon" and not paths and not {"-a", "--all"} & set(found):
        if areas and {"-s", "--summary"} & set(found):
            c.write(v.read_file("/proc/swaps"))
        elif areas:
            c.write(table([["NAME", "TYPE", "SIZE", "USED", "PRIO"]] + [[path, "file", human(kb * 1024).replace(".0", ""), "0B", str(-2 - i)] for i, (path, kb) in enumerate(areas)]))
        return 0
    if name == "swapoff" and v.current_uid:
        return c.fail("Not superuser.")
    if name == "swapoff" and {"-a", "--all"} & set(found):
        areas.clear()
    code = 0
    for path in paths:
        full = v.abspath(path)
        known = [a for a in areas if a[0] == full]
        try:
            node = v.lookup(path)
            if not v.may(node, 4):
                raise VFSError("Permission denied")
        except VFSError as problem:
            code = c.fail(f"cannot open {path}: {problem}" if name == "swapon" else f"{path}: swapoff failed: {problem}", 255 if name == "swapon" else 4)
            continue
        if name == "swapoff":
            code = 0 if known else c.fail(f"{path}: swapoff failed: Invalid argument", 4)
            areas[:] = [a for a in areas if a[0] != full]
            continue
        if node.kind == "file" and node.mode & 0o077:
            c.error(f"swapon: {path}: insecure permissions {node.mode & 0o777:04o}, {node.mode & 0o600:04o} suggested.\n")
        if to_bytes(node.content[:4096])[4086:4096] != b"SWAPSPACE2":
            code = c.fail(f"{path}: read swap header failed", 255)
        elif v.current_uid or known:
            code = c.fail(f"{path}: swapon failed: {'Device or resource busy' if known else 'Operation not permitted'}", 255)
        else:
            areas.append((full, node.size // 1024 - 4))
    return code


@raw("hwclock")
def _hwclock(c: Call) -> int:
    if c.vst.current_uid:
        return c.fail("Cannot access the Hardware Clock via any known method.\nhwclock: Use the --verbose option to see the details of our search for an access method.")
    c.write(format_time(c.vst.now(), "%Y-%m-%d %H:%M:%S.%6N+00:00") + "\n")
    return 0


@raw("lastb")
def _lastb(c: Call) -> int:
    if c.vst.current_uid:
        return c.fail("cannot open /var/log/btmp: Permission denied")
    c.write(f"\nbtmp begins {format_time(c.vst.boot_time, '%a %b %e %H:%M:%S %Y')}\n")
    return 0


# ---------------------------------------------------------------------- packages, documentation, daemons
ALTERNATIVES = {"awk": ["/usr/bin/gawk", "/usr/bin/mawk"], "nc": ["/bin/nc.openbsd"], "vi": ["/usr/bin/vim.basic", "/usr/bin/vim.tiny"], "editor": ["/bin/ed", "/bin/nano", "/usr/bin/vim.basic", "/usr/bin/vim.tiny"], "pager": ["/bin/more", "/usr/bin/less"]}


@raw("update-alternatives")
def _alternatives(c: Call) -> int:
    action = next((a for a in c.args if a.startswith("--") and a not in ("--force", "--verbose", "--quiet")), "")
    name = next((a for a in c.args if not a.startswith("-")), "")
    if not action:
        c.error(f"update-alternatives: error: unknown argument '{name}'\n" if name else "update-alternatives: need --display, --query, --list, --get-selections, --config, --set, --set-selections, --install, --remove, --all, --remove-all or --auto\n\n"
                "Use 'update-alternatives --help' for program usage information.\n")
        return 2
    if action == "--get-selections":
        c.write("".join(f"{key:<30} auto     {paths[0]}\n" for key, paths in sorted(ALTERNATIVES.items())))
        return 0
    if action in ("--install", "--set", "--remove", "--remove-all", "--auto", "--config") and c.vst.current_uid:
        c.error(f"update-alternatives: error: unable to create file '/var/lib/dpkg/alternatives/{name.split('/')[-1]}.dpkg-tmp': Permission denied\n")
        return 2
    if action == "--install":
        return 0
    if name not in ALTERNATIVES:
        c.error(f"update-alternatives: error: no alternatives for {name}\n")
        return 2
    paths = ALTERNATIVES[name]
    if action == "--list":
        c.write("".join(path + "\n" for path in paths))
    elif action in ("--display", "--query"):
        c.write(f"{name} - auto mode\n  link best version is {paths[0]}\n  link currently points to {paths[0]}\n  link {name} is /usr/bin/{name}\n" + "".join(f"{path} - priority {10 - at}\n" for at, path in enumerate(paths)))
    return 0


@raw("man whatis")
def _man(c: Call) -> int:
    words = [a for a in c.args if not a.startswith("-") and not a.isdigit()]
    if base_name(c) == "whatis":
        for word in words:
            c.error(f"{word}: nothing appropriate.\n")
        return 16 if words else c.error("whatis what?\n") or 1
    if not words:
        c.error("What manual page do you want?\nFor example, try 'man man'.\n")
        return 1
    c.write("This system has been minimized by removing packages and content that are\nnot required on a system that users do not log into.\n\nTo restore this content, including manpages, you can run the 'unminimize'\n"
            "command. You will still need to ensure the 'man-db' package is installed.\n")
    return 0


@raw("nginx")
def _nginx(c: Call) -> int:
    v, arg = c.vst, c.args[0] if c.args else ""
    if arg in ("-v", "-V"):
        c.error("nginx version: nginx/1.18.0 (Ubuntu)\n" + ("built with OpenSSL 3.0.2 15 Mar 2022\nTLS SNI support enabled\nconfigure arguments: --with-cc-opt='-g -O2 -fstack-protector-strong -Wformat -Werror=format-security -fPIC -Wdate-time -D_FORTIFY_SOURCE=2' "
                "--with-ld-opt='-Wl,-z,relro -Wl,-z,now -fPIC' --prefix=/usr/share/nginx --conf-path=/etc/nginx/nginx.conf --http-log-path=/var/log/nginx/access.log --error-log-path=/var/log/nginx/error.log --lock-path=/var/lock/nginx.lock "
                "--pid-path=/run/nginx.pid --with-http_ssl_module --with-http_stub_status_module --with-http_realip_module --with-http_v2_module --with-threads\n" if arg == "-V" else ""))
        return 0
    if arg == "-s":
        return c.error("nginx: [alert] kill(892, 1) failed (1: Operation not permitted)\n") or 1 if v.current_uid else 0
    if v.current_uid:
        stamp = format_time(v.now(), "%Y/%m/%d %H:%M:%S")
        pid = v.next_pid()
        c.error('nginx: [alert] could not open error log file: open() "/var/log/nginx/error.log" failed (13: Permission denied)\n'
                f'{stamp} [warn] {pid}#{pid}: the "user" directive makes sense only if the master process runs with super-user privileges, ignored in /etc/nginx/nginx.conf:1\n'
                f'{stamp} [emerg] {pid}#{pid}: ' + ('open() "/run/nginx.pid" failed (13: Permission denied)\n' if arg in ("-t", "-T") else "bind() to 0.0.0.0:80 failed (13: Permission denied)\n")
                + ("nginx: configuration file /etc/nginx/nginx.conf test failed\n" if arg in ("-t", "-T") else ""))
        return 1
    if arg in ("-t", "-T"):
        c.error("nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\nnginx: configuration file /etc/nginx/nginx.conf test is successful\n")
        if arg == "-T" and v.exists("/etc/nginx/nginx.conf"):
            c.write("# configuration file /etc/nginx/nginx.conf:\n" + v.read_file("/etc/nginx/nginx.conf"))
        return 0
    c.error("nginx: [emerg] bind() to 0.0.0.0:80 failed (98: Address already in use)\n" * 5 + "nginx: [emerg] still could not bind()\n")
    return 1


@raw("sshd")
def _sshd(c: Call) -> int:
    if not c.name.startswith("/") and c.args[:1] not in (["-V"], ["-T"], ["-t"]):
        c.error("sshd re-exec requires execution with an absolute path\n")
        return 255
    if c.args[:1] == ["-V"]:
        c.error("unknown option -- V\n")
        COMMANDS["ssh"](Call(c.sh, "ssh", ["-V"], c.io))
        c.error("usage: sshd [-46DdeiqTt] [-C connection_spec] [-c host_cert_file]\n            [-E log_file] [-f config_file] [-g login_grace_time]\n            [-h host_key_file] [-o option] [-p port] [-u len]\n")
        return 1
    if c.vst.current_uid:
        c.error("sshd: no hostkeys available -- exiting.\n")
        return 1
    if c.args[:1] == ["-T"]:
        c.write("port 22\naddressfamily any\nlistenaddress 0.0.0.0:22\nlistenaddress [::]:22\nusepam yes\nlogingracetime 120\nx11displayoffset 10\nmaxauthtries 6\nmaxsessions 10\npermitrootlogin without-password\npubkeyauthentication yes\n"
                "passwordauthentication yes\nkbdinteractiveauthentication no\nprintmotd no\nx11forwarding yes\npermitemptypasswords no\nsubsystem sftp /usr/lib/openssh/sftp-server\n")
    return 0


@raw("npm helm gpg")
def _versions(c: Call) -> int:
    name = base_name(c)
    line = {"npm": "8.5.1", "helm": 'version.BuildInfo{Version:"v3.16.2", GitCommit:"13654a52f7c70a143b1dd51416d633e1071faffb", GitTreeState:"clean", GoVersion:"go1.22.7"}',
            "gpg": "gpg (GnuPG) 2.2.27\nlibgcrypt 1.9.4\nCopyright (C) 2021 Free Software Foundation, Inc.\nLicense GNU GPL-3.0-or-later <https://gnu.org/licenses/gpl.html>\nThis is free software: you are free to change and redistribute it.\n"
                   "There is NO WARRANTY, to the extent permitted by law."}[name]
    if c.args[:1] in (["-v"], ["--version"], ["version"]):
        c.write(line + "\n")
        return 0
    if name == "npm" and not c.args:
        c.write("npm <command>\n\nUsage:\n\nnpm install        install all the dependencies in your project\nnpm install <foo>  add the <foo> dependency to your project\nnpm test           run this project's tests\nnpm run <foo>      run the script named <foo>\n")
        return 1
    return c.sh.generate([name] + c.args, c.io)
