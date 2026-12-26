"""Helpers shared by the command modules: option parsing, input reading, dates, sizes, safe regex."""
import hashlib
import re
import time
from datetime import date
from typing import Any, Callable, Dict, Iterator, List, Tuple

from .shell_runtime import COMMANDS, BudgetExceeded, Call
from .vst_state_tree import VFSError, VNode, to_text

COREUTILS = set("ls cat cp mv rm mkdir rmdir touch ln chmod chown chgrp head tail wc sort uniq cut tr tee date id whoami uname uptime echo df du stat basename dirname env printenv sleep seq yes "
                "base64 md5sum sha256sum nproc readlink realpath mktemp truncate dd install sync tac nl od who users groups timeout nohup nice arch tty".split())


class Usage(Exception):
    pass


class Opts(dict):
    """Parsed options: flag letter -> True, or the value (last one wins); lists in .every."""

    def __init__(self) -> None:
        super().__init__()
        self.every: Dict[str, List[str]] = {}

    def add(self, key: str, value: Any = True) -> None:
        self[key] = value
        self.every.setdefault(key, []).append(value)

    def number(self, key: str, default: int = 0) -> int:
        try:
            return int(self.get(key, default))
        except (TypeError, ValueError):
            raise Usage(f"invalid number: '{self.get(key)}'")


def options(c: Call, flags: str, valued: str, longs: Dict[str, str]) -> Tuple[Opts, List[str]]:
    out, rest, args = Opts(), [], list(c.args)
    hint = f"\nTry '{c.name} --help' for more information."
    while args:
        arg = args.pop(0)
        if arg == "--":
            rest += args
            break
        if arg.startswith("--") and len(arg) > 2:
            name, equals, value = arg[2:].partition("=")
            matches = [k for k in longs if k == name] or [k for k in longs if k.startswith(name)]
            if not matches:
                raise Usage(f"unrecognized option '{arg}'{hint}")
            key = longs[matches[0]]
            if key in valued and not equals:
                if not args:
                    raise Usage(f"option '--{name}' requires an argument{hint}")
                value = args.pop(0)
            out.add(key, value if key in valued or equals else True)
        elif arg.startswith("-") and len(arg) > 1:
            letters = arg[1:]
            while letters:
                key, letters = letters[0], letters[1:]
                if key in valued:
                    if not letters and not args:
                        raise Usage(f"option requires an argument -- '{key}'{hint}")
                    out.add(key, letters or args.pop(0))
                    letters = ""
                elif key in flags:
                    out.add(key)
                else:
                    raise Usage(f"invalid option -- '{key}'{hint}")
        else:
            rest.append(arg)
    return out, rest


def utility(names: str, flags: str = "", valued: str = "", longs: str = "", usage_code: int = 1) -> Callable:
    """Registers fn(call, opts, operands). longs: 'all=a human-readable=h'."""
    table = dict(item.split("=") for item in longs.split())

    def register(fn: Callable[[Call, Opts, List[str]], int]) -> Callable:
        def run(c: Call) -> int:
            base = c.name.split("/")[-1]
            if c.args[:1] == ["--version"]:
                c.write(f"{base} ({'GNU coreutils' if base in COREUTILS else base}) {'8.32' if base in COREUTILS else '1.0'}\n")
                return 0
            if c.args == ["--help"]:
                c.write(f"Usage: {base} [OPTION]... [ARGUMENT]...\n")
                return 0
            try:
                opts, rest = options(c, flags, valued, table)
                return fn(c, opts, rest) or 0
            except Usage as problem:
                return c.fail(str(problem), usage_code)
            except VFSError as problem:
                return c.fail(str(problem))
        for name in names.split():
            COMMANDS[name] = run
        return fn
    return register


def raw(names: str) -> Callable:
    """Registers fn(call) for commands that parse their own arguments."""
    def register(fn: Callable[[Call], int]) -> Callable:
        def run(c: Call) -> int:
            try:
                return fn(c) or 0
            except Usage as problem:
                return c.fail(str(problem))
            except VFSError as problem:
                return c.fail(str(problem))
        for name in names.split():
            COMMANDS[name] = run
        return fn
    return register


def on_terminal(c: Call) -> bool:
    """True when stdout is the visitor's terminal, not a pipe or file."""
    return c.sh.interactive and c.io.out.chunks is c.sh.result.chunks


def device_text(c: Call, node: VNode, limit: int) -> str:
    """Bytes read from a character device."""
    if node.name in ("zero", "full"):
        return "\0" * limit
    if node.name in ("random", "urandom"):
        out, block = b"", 0
        while len(out) < limit:
            out += hashlib.sha256(f"{c.vst.session_id}|{c.sh.steps}|{c.vst.now()}|{block}".encode()).digest()
            block += 1
        return to_text(out[:limit])
    return ""


def read_input(c: Call, path: str, limit: int = 0) -> str:
    """Contents of one operand; '-' is stdin. limit bounds endless devices; without one they block."""
    if path == "-":
        return c.io.stdin.read()
    node = c.vst.lookup(path)
    if node.kind == "char" and node.name in ("zero", "full", "random", "urandom"):
        if not limit:
            raise BudgetExceeded
        return device_text(c, node, limit)
    return c.vst.read_file(path)


def inputs(c: Call, files: List[str], message: str = "{path}: {error}") -> Iterator[Tuple[str, str]]:
    """(name, text) for every readable operand. Failures are reported and set c.sh.status to 1."""
    c.sh.status = 0
    for path in files or ["-"]:
        try:
            yield path, read_input(c, path)
        except VFSError as problem:
            c.fail(message.format(path=path, error=problem))
            c.sh.status = 1


def human(size: float, suffix: str = "") -> str:
    """ls -h, df -h and du -h style sizes: rounded up, one decimal below 10."""
    if size < 1024:
        return f"{int(size)}{suffix}"
    for unit in "KMGTP":
        size /= 1024
        if size < 1024:
            if size < 9.95:
                return f"{-(-size * 10 // 1) / 10:.1f}{unit}"
            return f"{int(-(-size // 1))}{unit}"
    return f"{size:.0f}E"


def format_time(stamp: float, layout: str) -> str:
    """strftime with the GNU extensions, always UTC, the same on every platform."""
    t = time.gmtime(stamp)
    table = {"Y": f"{t.tm_year}", "y": f"{t.tm_year % 100:02d}", "C": f"{t.tm_year // 100}", "m": f"{t.tm_mon:02d}", "d": f"{t.tm_mday:02d}", "e": f"{t.tm_mday:2d}", "H": f"{t.tm_hour:02d}", "M": f"{t.tm_min:02d}",
             "S": f"{t.tm_sec:02d}", "k": f"{t.tm_hour:2d}", "I": f"{(t.tm_hour + 11) % 12 + 1:02d}", "l": f"{(t.tm_hour + 11) % 12 + 1:2d}", "p": "AM" if t.tm_hour < 12 else "PM", "P": "am" if t.tm_hour < 12 else "pm",
             "j": f"{t.tm_yday:03d}", "u": f"{t.tm_wday + 1}", "w": f"{(t.tm_wday + 1) % 7}", "s": f"{int(stamp)}", "N": f"{int((stamp % 1) * 1e9):09d}", "Z": "UTC", "z": "+0000", "n": "\n", "t": "\t", "%": "%",
             "a": ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")[t.tm_wday], "A": ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")[t.tm_wday],
             "b": MONTHS[t.tm_mon - 1], "h": MONTHS[t.tm_mon - 1], "B": ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December")[t.tm_mon - 1]}
    sunday, year = (t.tm_wday + 1) % 7, date(t.tm_year, t.tm_mon, t.tm_mday).isocalendar()
    table.update(U=f"{(t.tm_yday + 6 - sunday) // 7:02d}", W=f"{(t.tm_yday + 6 - t.tm_wday) // 7:02d}", V=f"{year[1]:02d}", G=str(year[0]), g=f"{year[0] % 100:02d}", q=str((t.tm_mon + 2) // 3),
                 r=f"{table['I']}:{table['M']}:{table['S']} {table['p']}")
    table.update({":z": "+00:00", "::z": "+00:00:00"})
    table.update(F=f"{table['Y']}-{table['m']}-{table['d']}", T=f"{table['H']}:{table['M']}:{table['S']}", R=f"{table['H']}:{table['M']}", D=f"{table['m']}/{table['d']}/{table['y']}",
                 c=f"{table['a']} {table['b']} {table['e']} {table['H']}:{table['M']}:{table['S']} {table['Y']}", x=f"{table['m']}/{table['d']}/{table['y']}", X=f"{table['H']}:{table['M']}:{table['S']}")

    def swap(match: "re.Match[str]") -> str:
        marks, width, key = match.groups()
        value = table.get(key)
        if value is None:
            return match.group(0)
        if key == "N":
            return value[:int(width)] if width else value.lstrip("0") or "0" if "-" in marks else value
        number = value.strip().isdigit()
        if number and marks:
            bare = value.strip().lstrip("0") or "0"
            value = bare if "-" in marks else bare.rjust(int(width or len(value)), "0" if "0" in marks else " ")
        elif "^" in marks:
            value = value.upper()
        return value.rjust(int(width), "0" if number and "_" not in marks else " ") if width and "-" not in marks else value
    return re.sub(r"%([-_0^#]*)(\d*)(:{0,2}[a-zA-Z%])", swap, layout)


MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
CLASSES = {"alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "upper": "A-Z", "lower": "a-z", "space": r"\s", "blank": r" \t", "punct": r"!-/:-@\[-`{-~", "xdigit": "0-9a-fA-F", "print": " -~", "word": r"\w"}


def safe_regex(pattern: str, basic: bool = True, ignore_case: bool = False) -> "re.Pattern[str]":
    """Compiles a grep, sed or awk pattern. Refuses patterns that could backtrack for ages."""
    if len(pattern) > 1000:
        raise VFSError("Regular expression too big")
    for name, chars in CLASSES.items():
        pattern = pattern.replace(f"[:{name}:]", chars)
    if basic:
        out, i, in_class = "", 0, False
        while i < len(pattern):
            char = pattern[i]
            if in_class:
                out += "\\\\" if char == "\\" and pattern[i + 1:i + 2] not in ("s", "[") else char
                in_class = not (char == "]" and pattern[i - 1] not in "[^")
            elif char == "\\" and i + 1 < len(pattern):
                following = pattern[i + 1]
                out += following if following in "(){}|+?" else r"\b" if following in "<>" else "\\" + following
                i += 1
            elif char in "(){}|+?":
                out += "\\" + char
            elif char == "*" and (not out or out.endswith("(") or out == "^"):
                out += "\\*"
            else:
                in_class = char == "["
                out += char
            i += 1
        pattern = out
    else:
        pattern = pattern.replace("\\<", r"\b").replace("\\>", r"\b")
    if re.search(r"\((?:[^()]|\([^()]*\))*[+*}](?:[^()]|\([^()]*\))*\)[+*{]", pattern) or pattern.count("*") + pattern.count("+") > 12:
        raise VFSError("exceeded PCRE's backtracking limit")
    try:
        return re.compile(pattern, re.IGNORECASE if ignore_case else 0)
    except (re.error, OverflowError, RecursionError):
        raise VFSError("Unmatched ( or \\(" if "(" in pattern else "Invalid regular expression")


def split_lines(text: str) -> List[str]:
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def table(rows: List[List[str]], right: str = "", gap: str = " ") -> str:
    """Aligned columns. right lists the indexes (as digits) of right-aligned columns."""
    if not rows:
        return ""
    widths = [max(len(r[i]) for r in rows if i < len(r)) for i in range(max(len(r) for r in rows))]
    out = ""
    for row in rows:
        cells = [cell.rjust(widths[i]) if str(i) in right else cell.ljust(widths[i]) for i, cell in enumerate(row)]
        out += gap.join(cells).rstrip() + "\n"
    return out
