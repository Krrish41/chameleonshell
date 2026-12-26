"""File, directory and archive utilities. All of them work on the Virtual State Tree only."""
import fnmatch
import hashlib
import io
import re
import time
from typing import Any, Callable, List, Optional, Tuple

from .command_support import MONTHS, Opts, Usage, device_text, format_time, human, inputs, on_terminal, raw, read_input, utility
from .shell_runtime import IO, Call, Stream
from .vst_state_tree import DISK_KB, MAX_BYTES, USED_KB, VFSError, VNode, to_bytes, to_text


# ---------------------------------------------------------------------- listing
def long_date(c: Call, stamp: float) -> str:
    recent = c.vst.now() - 15778476 < stamp <= c.vst.now() + 60
    return format_time(stamp, "%b %e %H:%M" if recent else "%b %e  %Y")


def link_count(node: VNode) -> int:
    return 2 + sum(1 for n in node.children.values() if n.kind == "dir") if node.kind == "dir" else node.nlink


def columns(names: List[str], width: int = 80) -> str:
    for rows in range(1, len(names) + 1):
        grid = [names[i::rows] for i in range(rows)]
        sizes = [max(len(n) for n in names[i * rows:(i + 1) * rows]) + 2 for i in range((len(names) + rows - 1) // rows)]
        if sum(sizes) - 2 <= width or rows == len(names):
            return "".join("".join(n.ljust(sizes[i]) for i, n in enumerate(row)).rstrip() + "\n" for row in grid)
    return ""


@utility("ls dir vdir", "aAlhrtRS1dFinsgoGpCcukqQUxXvLHBN", "ITw", "all=a almost-all=A human-readable=h recursive=R reverse=r directory=d size=s inode=i numeric-uid-gid=n classify=F color=k group-directories-first=U full-time=E time-style=q si=h", 2)
def _ls(c: Call, o: Opts, paths: List[str]) -> int:
    long = any(k in o for k in "lngoE")
    style = "full-iso" if "E" in o else str(o.get("q", ""))
    layout = style[1:] if style.startswith("+") else {"long-iso": "%Y-%m-%d %H:%M", "full-iso": "%Y-%m-%d %H:%M:%S.%N +0000"}.get(style, "")
    users, groups = c.vst.user_names(), c.vst.group_names()
    code = 0

    def label(node: VNode, name: str) -> str:
        if "F" in o or "p" in o:
            name += {"dir": "/", "link": "@" if "F" in o else "", "sock": "=" if "F" in o else "", "fifo": "|" if "F" in o else ""}.get(node.kind, "*" if "F" in o and node.mode & 0o111 else "")
        return name

    def show(items: List[Tuple[str, VNode]], total: bool) -> None:
        if "S" in o:
            items.sort(key=lambda p: (-p[1].size, p[0]))
        elif "t" in o:
            items.sort(key=lambda p: (-p[1].mtime, p[0]))
        if "r" in o:
            items.reverse()
        if long:
            if total:
                blocks = sum(4 if n.kind == "dir" else 0 if n.kind != "file" else -(-n.size // 4096) * 4 for _, n in items)
                c.write(f"total {human(blocks * 1024) if 'h' in o else blocks}\n")
            rows = []
            for name, n in items:
                owner = str(n.uid) if "n" in o else users.get(n.uid, str(n.uid))
                group = str(n.gid) if "n" in o else groups.get(n.gid, str(n.gid))
                size = {"null": "1, 3", "zero": "1, 5", "random": "1, 8", "urandom": "1, 9", "tty": "5, 0", "full": "1, 7", "console": "5, 1"}.get(n.name, "136, 0") if n.kind == "char" else "259, 0" if n.kind == "block" else human(n.size) if "h" in o else str(n.size)
                rows.append([f"{n.ino} " if "i" in o else "", n.type_char + n.permissions, str(link_count(n)), owner, group, size, format_time(n.mtime, layout) if layout else long_date(c, n.mtime), label(n, name) + (f" -> {n.target}" if n.kind == "link" else "")])
            widths = [max((len(r[i]) for r in rows), default=0) for i in range(6)]
            for r in rows:
                who = "" if "g" in o else r[3].ljust(widths[3]) + " "
                who += "" if "o" in o or "G" in o else r[4].ljust(widths[4]) + " "
                c.write(f"{r[0]}{r[1]} {r[2].rjust(widths[2])} {who}{r[5].rjust(widths[5])} {r[6]} {r[7]}\n")
            return
        names = [(f"{n.ino} " if "i" in o else "") + label(n, name) for name, n in items]
        if names:
            c.write(columns(names) if on_terminal(c) and "1" not in o else "\n".join(names) + "\n")

    files, folders = [], []
    for path in paths or ["."]:
        try:
            node = c.vst.lookup(path, follow=not (long or "d" in o) or path.endswith("/"))
            (folders if node.kind == "dir" and "d" not in o else files).append((path, node))
        except VFSError as problem:
            code = c.fail(f"cannot access '{path}': {problem}", 2)
    if files:
        show(files, False)
    queue = list(folders)
    shown = bool(files)
    while queue:
        path, node = queue.pop(0)
        c.sh.step()
        try:
            kids = [(k.name, k) for k in c.vst.entries(node)]
        except VFSError as problem:
            code = c.fail(f"cannot open directory '{path}': {problem}", 2)
            continue
        if "a" not in o and "A" not in o:
            kids = [k for k in kids if not k[0].startswith(".")]
        if len(paths) > 1 or "R" in o:
            c.write(("\n" if shown else "") + f"{path}:\n")
        shown = True
        if "a" in o:
            try:
                parent = c.vst.lookup(path.rstrip("/") + "/..")
            except VFSError:
                parent = node
            kids = [(".", node), ("..", parent)] + kids
        show(kids, True)
        if "R" in o:
            queue = [(f"{path.rstrip('/')}/{name}", k) for name, k in kids if k.kind == "dir" and name not in (".", "..")] + queue
    return code


@utility("tree", "adfpughD", "LPI", "")
def _tree(c: Call, o: Opts, paths: List[str]) -> int:
    counts = [0, 0]

    def walk(node: VNode, prefix: str, depth: int) -> None:
        c.sh.step()
        kids = [k for k in c.vst.entries(node) if "a" in o or not k.name.startswith(".")]
        kids = [k for k in kids if k.kind == "dir"] if "d" in o else kids
        for index, kid in enumerate(kids):
            last = index == len(kids) - 1
            c.write(f"{prefix}{'`-- ' if last else '|-- '}{kid.name}{' -> ' + kid.target if kid.kind == 'link' else ''}\n")
            counts[0 if kid.kind == "dir" else 1] += 1
            if kid.kind == "dir" and depth < o.number("L", 99) and c.vst.may(kid, 4):
                walk(kid, prefix + ("    " if last else "|   "), depth + 1)
    path = (paths or ["."])[0]
    c.write(path + "\n")
    walk(c.vst.lookup(path), "", 1)
    c.write(f"\n{counts[0]} directories, {counts[1]} files\n")
    return 0


@utility("cat tac", "nbAEsTuvet", "", "number=n show-all=A show-ends=E squeeze-blank=s number-nonblank=b")
def _cat(c: Call, o: Opts, files: List[str]) -> int:
    number, empty = 0, False
    for _, text in inputs(c, files):
        if c.name.endswith("tac"):
            text = "".join(reversed(text.splitlines(True)))
        if not o:
            c.write(text)
            continue
        for line in text.splitlines(True):
            body, end = line.rstrip("\n"), "\n" if line.endswith("\n") else ""
            if "s" in o and empty and not body:
                continue
            empty = not body
            if "A" in o or "T" in o or "t" in o:
                body = body.replace("\t", "^I")
            if "A" in o or "v" in o or "e" in o or "t" in o:
                body = "".join(ch if " " <= ch <= "~" or ch == "\t" else f"^{chr(ord(ch) ^ 64)}" if ord(ch) < 128 else "M-" + chr(ord(ch) & 127) for ch in body)
            if "A" in o or "E" in o or "e" in o:
                end = "$" + end
            if "n" in o or ("b" in o and body):
                number += 1
                body = f"{number:>6}\t{body}"
            c.write(body + end)
    return c.sh.status


@raw("head tail")
def _head(c: Call) -> int:
    head = c.name.split("/")[-1] == "head"
    count, unit, files, quiet, follow = "10", "n", [], False, False
    args = list(c.args)
    while args:
        arg = args.pop(0)
        long = re.fullmatch(r"--(lines|bytes)=(.+)", arg)
        if long:
            count, unit = long.group(2), long.group(1)[0].replace("l", "n").replace("b", "c")
        elif re.fullmatch(r"-\d+", arg):
            count = arg[1:]
        elif re.match(r"-[nc]", arg):
            unit = arg[1]
            count = arg[2:] or (args.pop(0) if args else "")
        elif arg in ("-q", "--quiet", "--silent"):
            quiet = True
        elif arg in ("-f", "-F", "--follow"):
            follow = True
        elif arg == "-v":
            quiet = False
        elif arg.startswith("-") and arg != "-":
            raise Usage(f"invalid option -- '{arg[1:2]}'\nTry '{c.name} --help' for more information.")
        else:
            files.append(arg)
    scale = re.fullmatch(r"([+-]?)(\d+)([kKMG]?)", count)
    if not scale:
        return c.fail(f"invalid number of {'lines' if unit == 'n' else 'bytes'}: ‘{count}’")
    size = min(int(scale.group(2)) * {"": 1, "k": 1024, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3}[scale.group(3)], 2 ** 31)
    code = 0
    for index, path in enumerate(files or ["-"]):
        try:
            text = read_input(c, path, limit=min(size, 1 << 20) if unit == "c" else 65536)
        except VFSError as problem:
            code = c.fail(f"cannot open '{path}' for reading: {problem}" if str(problem) != "Is a directory" else f"error reading '{path}': {problem}")
            continue
        if len(files) > 1 and not quiet:
            c.write(("\n" if index else "") + f"==> {path} <==\n")
        parts: Any = text.splitlines(True) if unit == "n" else to_bytes(text)
        if head:
            piece = parts[:-size or None] if scale.group(1) == "-" else parts[:size]
        else:
            piece = parts[max(size - 1, 0):] if scale.group(1) == "+" else parts[max(0, len(parts) - size):] if size else parts[:0]
        c.write("".join(piece) if unit == "n" else to_text(piece))
    if follow and not head:
        from .shell_runtime import BudgetExceeded
        raise BudgetExceeded
    return code


# ---------------------------------------------------------------------- create, copy, remove
@utility("touch", "acmfh", "drt", "reference=r date=d no-create=c")
def _touch(c: Call, o: Opts, files: List[str]) -> int:
    if not files:
        raise Usage("missing file operand\nTry 'touch --help' for more information.")
    code, stamp = 0, c.vst.now()
    if "r" in o:
        try:
            stamp = c.vst.lookup(o["r"]).mtime
        except VFSError as problem:
            return c.fail(f"failed to get attributes of '{o['r']}': {problem}")
    elif "t" in o or "d" in o:
        stamp = parse_date(c, o.get("t") or o.get("d"), "t" in o)
    for path in files:
        try:
            if not c.vst.exists(path):
                if "c" in o:
                    continue
                c.vst.write_file(path, "", append=True)
            node = c.vst.lookup(path)
            if not (c.vst.may(node, 2) or node.uid == c.vst.current_uid) or node.generator:
                raise VFSError("Permission denied")
            node.mtime = stamp
        except VFSError as problem:
            code = c.fail(f"cannot touch '{path}': {problem}")
    return code


def parse_date(c: Call, text: str, compact: bool = False) -> float:
    import calendar
    text = text.strip()
    if compact:
        m = re.fullmatch(r"(?:(\d{2})?(\d{2}))?(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d{2}))?", text)
        if not m:
            raise Usage(f"invalid date format ‘{text}’")
        year = int((m.group(1) or "20") + (m.group(2) or format_time(c.vst.now(), "%y")))
        return calendar.timegm((year, int(m.group(3)), int(m.group(4)), int(m.group(5)), int(m.group(6)), int(m.group(7) or 0)))
    if text.startswith("@") and re.fullmatch(r"@-?\d+", text):
        return float(text[1:])
    now = c.vst.now()
    year, month, day = time.gmtime(now)[:3]
    clock: Optional[Tuple[int, int, float]] = None
    weekday: Optional[Tuple[str, int]] = None
    dated, shift, months, rest = False, 0.0, 0, text.lower()
    units = {"sec": 1, "second": 1, "min": 60, "minute": 60, "hour": 3600, "day": 86400, "week": 604800, "fortnight": 1209600}
    names, days = "|".join(MONTHS).lower(), ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
    while rest:                                     # one piece after the other, as GNU date reads them
        m = re.match(r"[\s,]+|(?:utc|gmt|z)\b", rest)
        if not m and (m := re.match(r"(\d{4})[-/](\d{1,2})[-/](\d{1,2})(?:t(?=\d))?", rest)):
            year, month, day, dated = int(m.group(1)), int(m.group(2)), int(m.group(3)), True
        if not m and (m := re.match(r"(\d{1,2})/(\d{1,2})/(\d{4})", rest)):
            year, month, day, dated = int(m.group(3)), int(m.group(1)), int(m.group(2)), True
        if not m and (m := re.match(r"(\d{1,2}):(\d{2})(?::(\d{2}(?:\.\d+)?))?(?:\s*(am|pm)\b|\s*([-+])(\d{1,2})(?::?(\d{2}))?(?!\d))?", rest)):
            hour = int(m.group(1)) % 12 + (12 if m.group(4) == "pm" else 0) if m.group(4) else int(m.group(1))
            clock = (hour, int(m.group(2)), float(m.group(3) or 0))
            if hour > 23 or clock[1] > 59 or clock[2] > 60:
                break
            if m.group(5):                          # 10:20 +2 is a time zone, whatever follows
                shift += (int(m.group(6)) * 3600 + int(m.group(7) or 0) * 60) * (-1 if m.group(5) == "+" else 1)
        if not m and (m := re.match(r"(?:([-+]?)\s*(\d+)\s*|(last|next|this|an?)\s+)?(second|sec|minute|min|hour|day|week|fortnight|month|year)s?\b(\s+ago\b)?", rest)):
            count = int(m.group(2)) if m.group(2) else {"last": -1, "this": 0}.get(m.group(3) or "", 1)
            count *= (-1 if m.group(1) == "-" else 1) * (-1 if m.group(5) else 1)
            if m.group(4) in ("month", "year"):
                months += count * (12 if m.group(4) == "year" else 1)
            else:
                shift += count * units[m.group(4)]
        if not m and clock and (m := re.match(r"([-+])(\d{2}):?(\d{2})\b", rest)):
            shift += (int(m.group(2)) * 3600 + int(m.group(3)) * 60) * (-1 if m.group(1) == "+" else 1)
        if not m and (m := re.match(rf"(\d{{1,2}})[ -]?({names})[a-z]*\b(?:[ ,-]+(\d{{4}})\b)?", rest)):
            year, month, day, dated = int(m.group(3) or year), names.split("|").index(m.group(2)) + 1, int(m.group(1)), True
        if not m and (m := re.match(rf"({names})[a-z]*\.?\s+(\d{{1,2}})(?:st|nd|rd|th)?\b(?!:)(?:[ ,]+(\d{{4}})\b)?", rest)):
            year, month, day, dated = int(m.group(3) or year), names.split("|").index(m.group(1)) + 1, int(m.group(2)), True
        if not m and dated and (m := re.match(r"\d{4}\b", rest)):
            year = int(m.group())
        if not m and (m := re.match(r"(now|today|yesterday|tomorrow)\b", rest)):
            shift += {"yesterday": -86400, "tomorrow": 86400}.get(m.group(), 0)
        if not m and (m := re.match(r"(?:(last|next)\s+)?(mon|tue|wed|thu|fri|sat|sun)[a-z]*\b", rest)):
            weekday = (m.group(1) or "", days.index(m.group(2)))
        if not m:
            break
        rest = rest[m.end():]
    if rest or not 1 <= month <= 12 or not 1 <= day <= 31:
        raise Usage(f"invalid date ‘{text}’")
    if weekday and not dated:                       # beside a date the weekday says nothing, wherever it stands
        ahead = (weekday[1] - time.gmtime(now).tm_wday) % 7
        shift += 86400 * (ahead - 7 if weekday[0] == "last" else ahead + 7 if weekday[0] == "next" and not ahead else ahead)
        clock = clock or (0, 0, 0.0)
    total = year * 12 + month - 1 + months
    if not dated and clock is None:
        clock = (time.gmtime(now).tm_hour, time.gmtime(now).tm_min, now % 60)
    hour, minute, second = clock or (0, 0, 0.0)
    return calendar.timegm((total // 12, total % 12 + 1, day, hour, minute, 0)) + second + shift


@utility("mkdir", "pvZ", "m", "parents=p verbose=v mode=m")
def _mkdir(c: Call, o: Opts, paths: List[str]) -> int:
    if not paths:
        raise Usage("missing operand\nTry 'mkdir --help' for more information.")
    code = 0
    for path in paths:
        try:
            if "p" in o:
                c.vst.make_dirs(path)
            else:
                c.vst.make_node(path, "dir", int(o["m"], 8) if re.fullmatch(r"[0-7]+", str(o.get("m", ""))) else None)
            if "v" in o:
                c.write(f"mkdir: created directory '{path}'\n")
        except VFSError as problem:
            code = c.fail(f"cannot create directory ‘{path}’: {problem}")
    return code


@utility("rmdir", "pv", "", "ignore-fail-on-non-empty=i parents=p")
def _rmdir(c: Call, o: Opts, paths: List[str]) -> int:
    code = 0
    for path in paths:
        try:
            node = c.vst.lookup(path, follow=False)
            if node.kind != "dir":
                raise VFSError("Not a directory")
            if node.children:
                raise VFSError("Directory not empty")
            c.vst.unlink(path)
        except VFSError as problem:
            code = c.fail(f"failed to remove '{path}': {problem}")
    return code


@utility("rm unlink shred", "rRfivduzn", "", "recursive=r force=f verbose=v no-preserve-root=N preserve-root=P one-file-system=d interactive=i remove=u zero=z")
def _rm(c: Call, o: Opts, paths: List[str]) -> int:
    if not paths:
        if "f" in o:
            return 0
        raise Usage("missing operand\nTry 'rm --help' for more information.")
    recursive, code = "r" in o or "R" in o, 0
    if c.name.endswith("shred") and "u" not in o:
        for path in paths:
            c.vst.write_file(path, "")
        return 0

    def drop(path: str, node: VNode) -> bool:
        c.sh.step()
        if node.kind == "dir":
            ok = True
            if node.children and not c.vst.may(node, 2):
                c.fail(f"cannot remove '{path}': Permission denied")
                return False
            for name in list(node.children):
                ok = drop(f"{path.rstrip('/')}/{name}", node.children[name]) and ok
            if not ok:
                return False
        try:
            c.vst.unlink(path)
            if "v" in o:
                c.write(f"removed {'directory ' if node.kind == 'dir' else ''}'{path}'\n")
            return True
        except VFSError as problem:
            c.fail(f"cannot remove '{path}': {problem}")
            return False
    for path in paths:
        try:
            node = c.vst.lookup(path, follow=False)
        except VFSError as problem:
            if not ("f" in o and str(problem) in ("No such file or directory", "Not a directory")):
                code = c.fail(f"cannot remove '{path}': {problem}")
            continue
        if path.rstrip("/").split("/")[-1] in (".", ".."):
            code = c.fail(f"refusing to remove '.' or '..' directory: skipping '{path}'")
        elif node is c.vst.root and "N" not in o:
            code = c.fail("it is dangerous to operate recursively on '/'\nrm: use --no-preserve-root to override this failsafe")
        elif node.kind == "dir" and not recursive:
            code = c.fail(f"cannot remove '{path}': Is a directory")
        elif node is c.vst.root:
            for name in list(node.children):
                code = 0 if drop("/" + name, node.children[name]) and not code else 1
        elif not drop(path, node):
            code = 1
    return code


@utility("cp mv install scp", "rRafpvunidlLPTHxDqCB", "tmogSP", "recursive=r archive=a force=f verbose=v parents=x preserve=p no-clobber=n update=u target-directory=t mode=m interactive=i")
def _copy(c: Call, o: Opts, paths: List[str]) -> int:
    base = c.name.split("/")[-1]
    if base == "scp" and any(re.match(r"^[^/]+:", p) for p in paths):
        remote = next(p for p in paths if re.match(r"^[^/]+:", p))
        host = remote.split(":")[0].split("@")[-1]
        c.sh.observe("connect", f"{host}:22")
        c.sh.delay(4.0)
        c.error(f"ssh: connect to host {host} port 22: Connection timed out\nlost connection\n")
        return 1
    if "t" in o:
        paths = paths + [o["t"]]
    if len(paths) < 2:
        raise Usage(f"missing {'file operand' if not paths else f'destination file operand after {paths[0]!r}'}\nTry '{base} --help' for more information.")
    target, sources, code = paths[-1], paths[:-1], 0
    into = c.vst.exists(target) and c.vst.lookup(target).kind == "dir"
    if len(sources) > 1 and not into:
        return c.fail(f"target '{target}' is not a directory")

    def copy(node: VNode, dest: str) -> None:
        c.sh.step()
        if node.kind == "dir":
            if not c.vst.exists(dest):
                c.vst.make_node(dest, "dir", node.mode & 0o777)
            for kid in list(node.children.values()):
                copy(kid, f"{dest.rstrip('/')}/{kid.name}")
            return
        if node.kind == "link" and ("a" in o or "P" in o or "d" in o):
            c.vst.make_node(dest, "link", 0o777, node.target)
            return
        if not c.vst.may(node, 4):
            raise VFSError(f"cannot open '{node.name}' for reading: Permission denied")
        new = c.vst.write_file(dest, node.content if node.kind != "char" else device_text(c, node, 4096), mode=node.mode & 0o777)
        if new.kind == "file" and not new.generator:
            new.program, new.fixed_size = node.program, node.fixed_size
            new.mode = node.mode & (0o7777 if c.vst.current_uid == 0 and ("p" in o or "a" in o) else 0o777)
            if "p" in o or "a" in o:
                new.mtime = node.mtime
            if "m" in o and re.fullmatch(r"[0-7]{3,4}", o["m"]):
                new.mode = int(o["m"], 8)
    for source in sources:
        verb = "cannot stat"
        dest = f"{target.rstrip('/')}/{source.rstrip('/').split('/')[-1]}" if into else target
        try:
            node = c.vst.lookup(source, follow=base != "mv")
            if "n" in o and c.vst.exists(dest):
                continue
            if base == "mv":
                verb = "cannot move"
                c.vst.move(source, dest)
            else:
                if node.kind == "dir" and not ("r" in o or "R" in o or "a" in o):
                    code = c.fail(f"-r not specified; omitting directory '{source}'")
                    continue
                if c.vst.exists(dest) and c.vst.lookup(dest) is node:
                    code = c.fail(f"'{source}' and '{dest}' are the same file")
                    continue
                verb = "cannot create regular file"
                copy(node, dest)
            if "v" in o:
                c.write(f"{'renamed ' if base == 'mv' else ''}'{source}' -> '{dest}'\n")
        except VFSError as problem:
            text = str(problem)
            code = c.fail(text if text.startswith("cannot open") else f"{verb} '{source if verb == 'cannot stat' else dest if verb.endswith('file') else source}'{f' to {dest!r}' if verb == 'cannot move' else ''}: {text}")
    return code


@utility("ln", "sfnvrT", "t", "symbolic=s force=f verbose=v")
def _ln(c: Call, o: Opts, paths: List[str]) -> int:
    if not paths:
        raise Usage("missing file operand\nTry 'ln --help' for more information.")
    source = paths[0]
    target = paths[1] if len(paths) > 1 else source.rstrip("/").split("/")[-1]
    if c.vst.exists(target) and c.vst.lookup(target).kind == "dir":
        target = f"{target.rstrip('/')}/{source.rstrip('/').split('/')[-1]}"
    try:
        if "f" in o and c.vst.exists(target):
            c.vst.unlink(target)
        if "s" in o:
            c.vst.make_node(target, "link", 0o777, source)
        else:
            node = c.vst.lookup(source)
            if node.kind == "dir":
                return c.fail(f"{source}: hard link not allowed for directory")
            old, parent, name = c.vst._walk(target, follow=False)
            if old is not None:
                raise VFSError("File exists")
            if not c.vst.may(parent, 2):
                raise VFSError("Permission denied")
            parent.children[name] = node
            node.nlink += 1
        return 0
    except VFSError as problem:
        return c.fail(f"failed to {'create symbolic link' if 's' in o else 'access'} '{target if 's' in o else source}': {problem}")


def change_mode(mode: int, spec: str, is_dir: bool) -> int:
    if re.fullmatch(r"[0-7]{1,4}", spec):
        return int(spec, 8)
    for clause in spec.split(","):
        m = re.fullmatch(r"([ugoa]*)((?:[-+=][rwxXstugo]*)+)", clause)
        if not m:
            raise Usage(f"invalid mode: ‘{spec}’\nTry 'chmod --help' for more information.")
        who = m.group(1).replace("a", "ugo") or "ugo"
        for op, perms in re.findall(r"([-+=])([rwxXstugo]*)", m.group(2)):
            bits = 0
            for name, shift, special in (("u", 6, 0o4000), ("g", 3, 0o2000), ("o", 0, 0)):
                if name not in who:
                    continue
                value = (4 if "r" in perms else 0) | (2 if "w" in perms else 0) | (1 if "x" in perms or ("X" in perms and (is_dir or mode & 0o111)) else 0)
                if op == "=":
                    mode &= ~(7 << shift)
                bits |= value << shift
                if "s" in perms:
                    bits |= special
            if "t" in perms:
                bits |= 0o1000
            mode = mode & ~bits if op == "-" else mode | bits
    return mode


@raw("chmod chown chgrp")
def _chmod(c: Call) -> int:
    base = c.name.split("/")[-1]
    args = [a for a in c.args if a in ("-", "--") or not re.fullmatch(r"-[RfvchLHP]+|--(recursive|verbose|quiet|silent|changes|no-dereference|reference=.*)", a)]
    flags = "".join(a for a in c.args if a not in args)
    recursive = "R" in flags or "recursive" in flags
    if len(args) < 2:
        raise Usage(f"missing operand{'' if not args else f' after ‘{args[0]}’'}\nTry '{base} --help' for more information.")
    spec, paths, code = args[0], args[1:], 0
    users = {v: k for k, v in c.vst.user_names().items()}
    groups = {v: k for k, v in c.vst.group_names().items()}

    def apply(path: str, node: VNode) -> None:
        nonlocal code
        c.sh.step()
        if node.generator or (c.vst.current_uid not in (0, node.uid)) or (base != "chmod" and c.vst.current_uid != 0) or "i" in node.attrs:
            what = "changing permissions of" if base == "chmod" else "changing ownership of" if base == "chown" else "changing group of"
            code = c.fail(f"{what} '{path}': Operation not permitted")
        elif base == "chmod":
            node.mode = change_mode(node.mode, spec, node.kind == "dir")
            node.ctime = c.vst.now()
        else:
            owner, _, group = (("", ":", spec) if base == "chgrp" else (spec.replace(".", ":") if ":" not in spec and "." in spec else spec).partition(":"))
            for text, known, kind in ((owner, users, "user"), (group, groups, "group")):
                if text and not text.isdigit() and text not in known:
                    raise Usage(f"invalid {kind}: ‘{spec}’")
            if owner:
                node.uid = int(owner) if owner.isdigit() else users[owner]
            if group:
                node.gid = int(group) if group.isdigit() else groups[group]
        if recursive and node.kind == "dir":
            for kid in list(node.children.values()):
                if kid.kind != "link":
                    apply(f"{path.rstrip('/')}/{kid.name}", kid)
    for path in paths:
        try:
            apply(path, c.vst.lookup(path))
        except VFSError as problem:
            code = c.fail(f"cannot access '{path}': {problem}")
    return code


@raw("chattr lsattr")
def _chattr(c: Call) -> int:
    code = 0
    if c.name.endswith("lsattr"):
        for path in [a for a in c.args if not a.startswith("-")] or ["."]:
            node = c.vst.lookup(path)
            kids = [(f"{path.rstrip('/')}/{k.name}", k) for k in c.vst.entries(node) if not k.name.startswith(".")] if node.kind == "dir" and "-d" not in c.args else [(path, node)]
            for name, kid in kids:
                c.write(f"----{'i' if 'i' in kid.attrs else '-'}{'a' if 'a' in kid.attrs else '-'}--------e------- {name}\n")
        return 0
    specs = [a for a in c.args if re.fullmatch(r"[-+=][aAcCdDeijPsStTu]+", a)]
    for path in [a for a in c.args if a not in specs and not re.fullmatch(r"-[RVf]+", a)]:
        node = c.vst.lookup(path)
        if c.vst.current_uid != 0:
            code = c.fail(f"Operation not permitted while setting flags on {path}")
            continue
        for spec in specs:
            for letter in spec[1:]:
                node.attrs = node.attrs.replace(letter, "") + ("" if spec[0] == "-" else letter)
    return code


@utility("truncate", "co", "sr", "size=s reference=r no-create=c io-blocks=o")
def _truncate(c: Call, o: Opts, files: List[str]) -> int:
    if "s" not in o and "r" not in o:
        raise Usage("you must specify either ‘--size’ or ‘--reference’\nTry 'truncate --help' for more information.")
    if not files:
        raise Usage("missing file operand\nTry 'truncate --help' for more information.")
    spec = re.fullmatch(r"([-+<>]?)(\d+)(?:([KMGT])(i?B)?)?", str(o.get("s", "0")))
    if not spec:
        return c.fail(f"Invalid number: ‘{o['s']}’")
    sign, size = spec.group(1), int(spec.group(2)) * (1000 if spec.group(4) == "B" else 1024) ** " KMGT".index(spec.group(3) or " ")
    if "r" in o:
        size = c.vst.lookup(o["r"]).size
    if size > 16 * 1024 ** 4:
        return c.fail(f"failed to truncate '{files[0]}' at {size} bytes: File too large")
    for path in files:
        known = c.vst.exists(path)
        if not known and "c" in o:
            continue
        data, old = to_bytes(c.vst.read_file(path)) if known else b"", c.vst.lookup(path).size if known else 0
        want = max(0, {"": size, "+": old + size, "-": old - size, "<": min(old, size), ">": max(old, size)}[sign])
        node = c.vst.write_file(path, to_text((data + b"\0" * (min(want, 65536) - len(data)))[:want]))
        if want > 65536 and node.kind == "file":
            node.fixed_size = want
    return 0


@utility("mktemp", "dutq", "p", "directory=d tmpdir=p dry-run=u")
def _mktemp(c: Call, o: Opts, names: List[str]) -> int:
    template = names[0] if names else "tmp.XXXXXXXXXX"
    unique = hashlib.sha256(f"{c.vst.session_id}{c.vst.now()}{c.sh.steps}{c.vst.nodes_created}".encode()).hexdigest()
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    marks = iter(int(unique[i:i + 2], 16) for i in range(0, 64, 2))
    path = re.sub(r"X{3,}$", lambda m: "".join(alphabet[next(marks) % 62] for _ in m.group()), template)
    path = path if names and "/" in template else f"{o.get('p') if isinstance(o.get('p'), str) else '/tmp'}/{path}"
    if "u" not in o:
        c.vst.make_node(path, "dir", 0o700) if "d" in o else c.vst.write_file(path, "", mode=0o600)
    c.write(path + "\n")
    return 0


@raw("mkfifo mknod")
def _mkfifo(c: Call) -> int:
    for path in [a for a in c.args if not a.startswith("-")][:1]:
        try:
            c.vst.make_node(path, "fifo")
        except VFSError as problem:
            return c.fail(f"cannot create fifo '{path}': {problem}" if c.name.endswith("fifo") else f"{path}: {problem}")
    return 0


@raw("dd")
def _dd(c: Call) -> int:
    args = dict(a.split("=", 1) for a in c.args if "=" in a)

    def size(text: str) -> int:
        m = re.fullmatch(r"(\d+)([cwbkKMG]?)B?", text)
        if not m:
            raise VFSError(f"invalid number: ‘{text}’")
        return int(m.group(1)) * {"": 1, "c": 1, "w": 2, "b": 512, "k": 1024, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3}[m.group(2)]
    block = size(args.get("bs", args.get("ibs", "512"))) or 512
    count = size(args["count"]) if "count" in args else 0
    total = block * count
    source = args.get("if", "-")
    try:
        text = read_input(c, source, limit=min(total or 2 ** 20, 2 ** 20))
    except VFSError as problem:
        return c.fail(f"failed to open '{source}': {problem}")
    data = to_bytes(text)[size(args.get("skip", "0")) * block:]
    data = data[:total] if total else data
    moved, full = total if total and source.startswith("/dev/") and data else len(data), 0
    if "of" in args:
        room = (DISK_KB - USED_KB - c.vst.new_kilobytes()) * 1024 // block * block
        node = c.vst.write_file(args["of"], to_text(data), append="notrunc" in args.get("conv", "") or "append" in args.get("oflag", ""))
        if node.kind == "file" and moved > room:
            moved, full = room, 1
            c.fail(f"error writing '{args['of']}': No space left on device")
        if moved > len(data) and node.kind == "file":
            node.fixed_size = moved
    else:
        c.write(to_text(data))

    def amount(value: float, base: int) -> str:
        step = 0
        while value >= base:
            value, step = value / base, step + 1
        unit = " kMGT"[step].strip() if base == 1000 else ("", "Ki", "Mi", "Gi", "Ti")[step]
        return f"{value:.1f} {unit}B" if step and value < 9.95 else f"{value:.0f} {unit}B"
    seconds = moved / 1.6e9 + (71 + c.sh.steps * 7919 % 61) / 1e6
    c.sh.delay(seconds)
    if args.get("status") != "none":
        whole, part = divmod(moved, block)
        about = f" ({amount(moved, 1000)}, {amount(moved, 1024)})" if moved >= 1024 else f" ({amount(moved, 1000)})" if moved >= 1000 else ""
        c.error(f"{whole + full}+{1 if part else 0} records in\n{whole}+{1 if part else 0} records out\n"
                f"{moved} byte{'' if moved == 1 else 's'}{about} copied, {seconds:.6g} s, {amount(moved / seconds, 1000)}/s\n")
    return full


# ---------------------------------------------------------------------- inspect
@utility("stat", "Lft", "c", "format=c printf=c dereference=L file-system=f terse=t", 1)
def _stat(c: Call, o: Opts, files: List[str]) -> int:
    users, groups, code = c.vst.user_names(), c.vst.group_names(), 0
    for path in files:
        try:
            n = c.vst.lookup(path, follow="L" in o)
        except VFSError as problem:
            code = c.fail(f"cannot statx '{path}': {problem}")
            continue
        kind = {"dir": "directory", "link": "symbolic link", "char": "character special file", "block": "block special file", "sock": "socket", "fifo": "fifo"}.get(n.kind, "regular file" if n.size else "regular empty file")
        stamp = format_time(n.mtime, "%F %T.%N +0000")
        changed = format_time(n.ctime, "%F %T.%N +0000")
        table = {"n": path, "s": str(n.size), "a": f"{n.mode:o}", "A": n.type_char + n.permissions, "U": users.get(n.uid, "UNKNOWN"), "G": groups.get(n.gid, "UNKNOWN"), "u": str(n.uid), "g": str(n.gid), "F": kind,
                 "i": str(n.ino), "h": str(link_count(n)), "y": stamp, "Y": str(int(n.mtime)), "x": stamp, "X": str(int(n.mtime)), "z": changed, "Z": str(int(n.ctime)), "w": changed, "W": str(int(n.ctime)),
                 "b": str(-(-n.size // 4096) * 8), "B": "512", "o": "4096", "N": f"'{path}'" + (f" -> '{n.target}'" if n.kind == "link" else ""), "d": "66305", "D": "10301", "t": "0", "T": "0", "m": "/", "%": "%"}
        if "c" in o:
            c.write(re.sub(r"%([a-zA-Z%])", lambda m: table.get(m.group(1), "?"), o["c"]) + "\n")
            continue
        c.write(f"  File: {table['N'].strip(chr(39)) if n.kind != 'link' else path + ' -> ' + n.target}\n  Size: {n.size:<15}\tBlocks: {table['b']:<10} IO Block: 4096   {kind}\n"
                f"Device: 10301h/66305d\tInode: {n.ino:<11} Links: {table['h']}\nAccess: ({n.mode & 0o7777:04o}/{table['A']})  Uid: ({n.uid:>5}/{table['U']:>8})   Gid: ({n.gid:>5}/{table['G']:>8})\n"
                f"Access: {stamp}\nModify: {stamp}\nChange: {changed}\n Birth: {changed}\n")
    return code


def file_kind(n: VNode) -> str:
    if n.kind != "file":
        return {"dir": "directory", "link": f"symbolic link to {n.target}", "char": "character special (1/3)", "sock": "socket", "fifo": "fifo (named pipe)", "block": "block special (259/0)"}[n.kind]
    text = n.content[:4096]
    if n.generator or not text:
        return "empty"
    if text.startswith("\x7fELF"):
        return ("ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, "
                f"BuildID[sha1]={hashlib.sha1(n.name.encode()).hexdigest()}, for GNU/Linux 3.2.0, stripped")
    data = to_bytes(text)
    if data[4086:4096] == b"SWAPSPACE2":
        mark = data[1036:1052].hex()
        return f"Linux swap file, 4k page size, little endian, version 1, size {n.size // 4096 - 1} pages, 0 bad pages, no label, UUID={mark[:8]}-{mark[8:12]}-{mark[12:16]}-{mark[16:20]}-{mark[20:]}"
    for magic, kind in ((b"\x1f\x8b", "gzip compressed data, from Unix"), (b"PK\x03\x04", "Zip archive data, at least v2.0 to extract, compression method=deflate"), (b"\x89PNG", "PNG image data"), (b"BZh", "bzip2 compressed data, block size = 900k"), (b"\xfd7zXZ", "XZ compressed data")):
        if data.startswith(magic):
            return kind
    if data[257:262] == b"ustar":
        return "POSIX tar archive (GNU)"
    if text.startswith("#!"):
        name = text.split("\n")[0][2:].strip()
        label = "Bourne-Again shell" if "bash" in name else "POSIX shell" if name.endswith("sh") else "Python" if "python" in name else "Perl" if "perl" in name else name
        return f"{label} script, ASCII text executable"
    if "\0" in text or any("\udc80" <= ch <= "\udcff" for ch in text):
        return "data"
    if text.startswith("-----BEGIN"):
        return "PEM " + ("certificate" if "CERTIFICATE" in text[:40] else "private key" if "PRIVATE" in text[:60] else "data")
    if text.lstrip()[:1] in "{[" and text.rstrip()[-1:] in "}]":
        return "JSON data"
    return ("ASCII text" if text.isascii() else "UTF-8 Unicode text") + ("" if text.endswith("\n") else ", with no line terminators")


@utility("file", "bikLsz", "fF", "brief=b mime-type=i dereference=L")
def _file(c: Call, o: Opts, files: List[str]) -> int:
    width = max((len(f) for f in files), default=0) + 1
    for path in files:
        try:
            node = c.vst.lookup(path, follow="L" in o)
            kind = "regular file, no read permission" if node.kind == "file" and not c.vst.may(node, 4) else file_kind(node)
        except VFSError as problem:
            kind = f"cannot open `{path}' ({problem})"
        c.write(kind + "\n" if "b" in o else f"{path + ':':<{width}} {kind}\n")
    return 0


@utility("du", "shackmbx0", "dBt", "summarize=s human-readable=h all=a total=c max-depth=d bytes=b")
def _du(c: Call, o: Opts, paths: List[str]) -> int:
    limit = 0 if "s" in o else o.number("d", 99)
    total = 0

    def size(n: VNode, path: str, depth: int) -> int:
        c.sh.step()
        own = 4096 if n.kind == "dir" else 0 if n.kind != "file" else -(-n.size // 4096) * 4096
        if n.kind == "dir":
            if not c.vst.may(n, 4):
                c.fail(f"cannot read directory '{path}': Permission denied")
            else:
                own += sum(size(k, f"{path.rstrip('/')}/{k.name}", depth + 1) for k in n.children.values() if n.program != "procfs")
        if depth <= limit and (n.kind == "dir" or "a" in o or depth == 0):
            c.write(f"{human(own) if 'h' in o else own // (1 if 'b' in o else 2 ** 20 if 'm' in o else 1024)}\t{path}\n")
        return own
    for path in paths or ["."]:
        try:
            total += size(c.vst.lookup(path), path, 0)
        except VFSError as problem:
            return c.fail(f"cannot access '{path}': {problem}")
    if "c" in o:
        c.write(f"{human(total) if 'h' in o else total // 1024}\ttotal\n")
    return 0


@utility("df", "hHTaiklmP", "txB", "human-readable=h print-type=T all=a inodes=i")
def _df(c: Call, o: Opts, paths: List[str]) -> int:
    kb, written = 1024, c.vst.new_kilobytes()
    rows = [("/dev/root", "ext4", DISK_KB, USED_KB + written, "/"), ("tmpfs", "tmpfs", 16440064, 0, "/dev/shm"), ("tmpfs", "tmpfs", 6576028, 1156, "/run"), ("tmpfs", "tmpfs", 5120, 0, "/run/lock"),
            ("/dev/nvme0n1p15", "vfat", 106832, 6246, "/boot/efi"), ("tmpfs", "tmpfs", 3288012, 4, "/run/user/1000")]
    if paths:
        c.vst.lookup(paths[0])
        rows = rows[:1]
    head = ["Filesystem"] + (["Type"] if "T" in o else []) + (["Size", "Used", "Avail"] if "h" in o or "H" in o else ["1K-blocks", "Used", "Available"]) + ["Use%", "Mounted on"]
    out = [head]
    for name, kind, size, used, where in rows:
        values = [human(v * kb) if "h" in o or "H" in o else str(v) for v in (size, used, size - used)]
        out.append([name] + ([kind] if "T" in o else []) + values + [f"{-(-used * 100 // size)}%", where])
    widths = [max(5 if head[i] in ("Size", "Used", "Avail") else 14 if i == 0 else 0, *(len(r[i]) for r in out)) for i in range(len(head))]
    left = {0, 1} if "T" in o else {0}
    for r in out:
        c.write(" ".join(v.ljust(widths[i]) if i in left or i == len(r) - 1 else v.rjust(widths[i]) for i, v in enumerate(r)).rstrip() + "\n")
    return 0


@raw("readlink realpath")
def _readlink(c: Call) -> int:
    paths = [a for a in c.args if not a.startswith("-")]
    follow = c.name.endswith("realpath") or any(a in ("-f", "-e", "-m") for a in c.args)
    for path in paths:
        try:
            if follow:
                folder = path.rpartition("/")[0]
                if "-m" not in c.args and ".." in path.split("/") and folder and not c.vst.exists(folder):       # x/.. needs an x
                    raise VFSError("No such file or directory")
                trail, node = c.vst.abspath(path), None
                for _ in range(40):
                    built = ""
                    parts = [p for p in trail.split("/") if p]
                    for at, part in enumerate(parts, 1):
                        candidate = c.vst.lookup(built + "/" + part, follow=False) if c.vst.exists(built + "/" + part) else None
                        if candidate is None and "-m" not in c.args and (at < len(parts) or "-e" in c.args):
                            raise VFSError("No such file or directory")
                        if candidate is not None and candidate.kind == "link":
                            rest = trail[len(built) + 1 + len(part):]
                            trail = (candidate.target if candidate.target.startswith("/") else built + "/" + candidate.target) + rest
                            trail, node = resolve_dots(trail), candidate
                            break
                        built += "/" + part
                    else:
                        break
                c.write((trail or "/") + "\n")
            else:
                node = c.vst.lookup(path, follow=False)
                if node.kind != "link":
                    return 1
                c.write(node.target + "\n")
        except VFSError as problem:
            return c.fail(f"{path}: {problem}") if c.name.endswith("realpath") else 1
    return 0


def resolve_dots(path: str) -> str:
    stack: List[str] = []
    for part in path.split("/"):
        if part == "..":
            del stack[-1:]
        elif part and part != ".":
            stack.append(part)
    return "/" + "/".join(stack)


@raw("basename dirname")
def _basename(c: Call) -> int:
    args = [a for a in c.args if a not in ("-a", "-z")]
    if not args:
        return c.fail("missing operand")
    if c.name.endswith("dirname"):
        for path in args:
            head = path.rstrip("/").rpartition("/")
            c.write((head[0] or ("/" if head[1] else ".")) + "\n")
        return 0
    name = args[0].rstrip("/").split("/")[-1] or "/"
    if len(args) > 1 and name.endswith(args[1]) and name != args[1]:
        name = name[:-len(args[1])]
    c.write(name + "\n")
    return 0


@raw("which whereis")
def _which(c: Call) -> int:
    code = 0
    for name in [a for a in c.args if not a.startswith("-")]:
        found = c.sh.find_program(name)
        if c.name.endswith("whereis"):
            c.write(f"{name}:{' ' + found[0] if found else ''}\n")
        elif found:
            c.write(found[0] + "\n")
        else:
            code = 1
    return code


@utility("sync", "df", "", "")
def _sync(c: Call, o: Opts, files: List[str]) -> int:
    return 0


# ---------------------------------------------------------------------- find
@raw("find")
def _find(c: Call) -> int:
    args, paths = list(c.args), []
    while args and not args[0].startswith(("-", "(", "!")):
        paths.append(args.pop(0))
    limits = {"min": 0, "max": 99}
    users = {v: k for k, v in c.vst.user_names().items()}
    acted = [False]
    pending: List[Tuple[List[str], List[str]]] = []

    def number(text: str) -> Callable[[float], bool]:
        value = float(re.sub(r"[^\d.]", "", text) or 0)
        return (lambda v: v > value) if text.startswith("+") else (lambda v: v < value) if text.startswith("-") else (lambda v: int(v) == int(value))

    Test = Callable[[str, VNode, int], bool]

    def primary() -> Test:
        if not args:
            raise Usage("expected an expression")
        op = args.pop(0)
        if op in ("!", "-not"):
            inner = primary()
            return lambda p, n, d: not inner(p, n, d)
        if op == "(":
            inner = either()
            if not args or args.pop(0) != ")":
                raise Usage("invalid expression; I was expecting to find a ')' somewhere but did not see one.")
            return inner

        def value() -> str:
            if not args:
                raise Usage(f"missing argument to `{op}'")
            return args.pop(0)
        if op in ("-name", "-iname"):
            pattern = value()
            return (lambda p, n, d: fnmatch.fnmatchcase(p.rstrip("/").split("/")[-1] or "/", pattern)) if op == "-name" else (lambda p, n, d: fnmatch.fnmatchcase(p.split("/")[-1].lower(), pattern.lower()))
        if op in ("-path", "-ipath", "-wholename"):
            pattern = value()
            return lambda p, n, d: fnmatch.fnmatchcase(p, pattern)
        if op in ("-regex", "-iregex"):
            from .command_support import safe_regex
            compiled = safe_regex(value(), basic=False, ignore_case=op == "-iregex")
            return lambda p, n, d: compiled.fullmatch(p) is not None
        if op == "-type":
            kinds = {"f": "file", "d": "dir", "l": "link", "s": "sock", "c": "char", "b": "block", "p": "fifo"}
            wanted = {kinds.get(k) for k in value().split(",")}
            return lambda p, n, d: n.kind in wanted
        if op == "-perm":
            text = value()
            mode = change_mode(0, text.lstrip("-/"), False)
            if text.startswith("-"):
                return lambda p, n, d: n.kind != "link" and n.mode & mode == mode
            if text.startswith("/"):
                return lambda p, n, d: n.kind != "link" and bool(n.mode & mode) or mode == 0
            return lambda p, n, d: n.mode == mode
        if op == "-size":
            text = value()
            unit = {"c": 1, "w": 2, "b": 512, "k": 1024, "M": 2 ** 20, "G": 2 ** 30}.get(text[-1:], 512)
            check = number(text)
            return lambda p, n, d: n.kind == "file" and check(-(-n.size // unit))
        if op in ("-user", "-uid", "-group", "-gid"):
            text = value()
            if op in ("-user", "-uid"):
                uid = int(text) if text.isdigit() else users.get(text, -1)
                return lambda p, n, d: n.uid == uid
            names = c.vst.group_names()
            return lambda p, n, d: names.get(n.gid) == text or str(n.gid) == text
        if op in ("-mtime", "-mmin", "-atime", "-amin", "-ctime", "-cmin"):
            check, unit = number(value()), 60 if op.endswith("min") else 86400
            return lambda p, n, d: check((c.vst.now() - n.mtime) // unit)
        if op in ("-newer", "-anewer", "-cnewer"):
            stamp = c.vst.lookup(value()).mtime
            return lambda p, n, d: n.mtime > stamp
        if op in ("-maxdepth", "-mindepth"):
            limits["max" if op == "-maxdepth" else "min"] = int(re.sub(r"\D", "", value()) or 0)
            return lambda p, n, d: True
        if op == "-empty":
            return lambda p, n, d: (n.kind == "file" and n.size == 0) or (n.kind == "dir" and not n.children)
        if op in ("-writable", "-readable", "-executable"):
            bit = {"-writable": 2, "-readable": 4, "-executable": 1}[op]
            return lambda p, n, d: c.vst.may(n, bit)
        if op in ("-inum", "-links"):
            check = number(value())
            return lambda p, n, d: check(n.ino if op == "-inum" else link_count(n))
        if op in ("-xdev", "-mount", "-depth", "-follow", "-noleaf", "-true", "-nouser", "-nogroup", "-false", "-daystart"):
            result = op not in ("-false", "-nouser", "-nogroup")
            return lambda p, n, d: result
        if op == "-prune":
            def prune(p: str, n: VNode, d: int) -> bool:
                pruned.add(p)
                return True
            return prune
        acted[0] = True
        if op in ("-print", "-print0"):
            end = "\0" if op == "-print0" else "\n"
            return lambda p, n, d: c.write(p + end) is None
        if op == "-ls":
            names, groups = c.vst.user_names(), c.vst.group_names()
            return lambda p, n, d: c.write(f"{n.ino:>9} {-(-n.size // 4096) * 4:>6} {n.type_char}{n.permissions} {link_count(n):>3} {names.get(n.uid, n.uid):<8} {groups.get(n.gid, n.gid):<8} {n.size:>8} {long_date(c, n.mtime)} {p}\n") is None
        if op == "-printf":
            layout = value().replace("\\n", "\n").replace("\\t", "\t").replace("\\0", "\0")
            names, groups = c.vst.user_names(), c.vst.group_names()

            def printf(p: str, n: VNode, d: int) -> bool:
                swap = {"p": p, "f": p.split("/")[-1], "s": str(n.size), "m": f"{n.mode:o}", "M": n.type_char + n.permissions, "u": names.get(n.uid, str(n.uid)), "g": groups.get(n.gid, str(n.gid)), "h": p.rpartition("/")[0], "d": str(d),
                        "y": n.type_char.replace("-", "f"), "i": str(n.ino), "l": n.target, "t": format_time(n.mtime, "%a %b %e %T.%N %Y"), "%": "%"}
                c.write(re.sub(r"%(T@|T\+|[a-zA-Z%])", lambda m: f"{n.mtime:.10f}" if m.group(1) == "T@" else swap.get(m.group(1), ""), layout))
                return True
            return printf
        if op == "-delete":
            def delete(p: str, n: VNode, d: int) -> bool:
                try:
                    c.vst.unlink(p)
                    return True
                except VFSError as problem:
                    c.fail(f"cannot delete ‘{p}’: {problem}")
                    return False
            return delete
        if op in ("-exec", "-execdir", "-ok"):
            words: List[str] = []
            while args and args[0] not in (";", "+"):
                words.append(args.pop(0))
            if not args:
                raise Usage("missing argument to `-exec'")
            if args.pop(0) == "+":
                batch: List[str] = []
                pending.append((words, batch))
                return lambda p, n, d: batch.append(p) is None
            return lambda p, n, d: c.sh.invoke([w.replace("{}", p) for w in words], c.io, functions=False) == 0
        raise Usage(f"unknown predicate `{op}'")

    def both() -> Test:
        tests = [primary()]
        while args and args[0] not in ("-o", "-or", ")"):
            if args[0] in ("-a", "-and"):
                args.pop(0)
            tests.append(primary())
        return lambda p, n, d: all(t(p, n, d) for t in tests)

    def either() -> Test:
        tests = [both()]
        while args and args[0] in ("-o", "-or"):
            args.pop(0)
            tests.append(both())
        return lambda p, n, d: any(t(p, n, d) for t in tests)
    pruned: set = set()
    test: Optional[Test] = either() if args else None
    code = 0

    def walk(path: str, node: VNode, depth: int) -> None:
        nonlocal code
        c.sh.step()
        if depth >= limits["min"] and (test is None or test(path, node, depth)) and not acted[0]:
            c.write(path + "\n")
        if node.kind != "dir" or depth >= limits["max"] or path in pruned:
            return
        try:
            kids = c.vst.entries(node)
        except VFSError as problem:
            code = c.fail(f"‘{path}’: {problem}")
            return
        for kid in kids:
            walk(f"{path.rstrip('/')}/{kid.name}" if path != "/" else "/" + kid.name, kid, depth + 1)
    for path in paths or ["."]:
        try:
            walk(path, c.vst.lookup(path, follow=False), 0)
        except VFSError as problem:
            code = c.fail(f"‘{path}’: {problem}")
    for words, batch in pending:
        if batch:
            at = words.index("{}") if "{}" in words else len(words)
            c.sh.invoke(words[:at] + batch + words[at + 1:], c.io, functions=False)
    return code


@utility("locate", "ibc", "nl", "")
def _locate(c: Call, o: Opts, names: List[str]) -> int:
    hits, stack = [], [("", c.vst.root)]
    while stack:
        path, node = stack.pop()
        if names and names[0] in path:
            hits.append(path)
        if node.kind == "dir" and node.program != "procfs" and c.vst.may(node, 4):
            stack.extend((f"{path}/{k.name}", k) for k in node.children.values())
    c.write("".join(h + "\n" for h in sorted(hits)))
    return 0 if hits else 1


# ---------------------------------------------------------------------- archives: real formats, virtual files
def collect(c: Call, path: str) -> List[Tuple[str, VNode]]:
    node = c.vst.lookup(path, follow=False)
    out = [(path, node)]
    if node.kind == "dir":
        for kid in c.vst.entries(node):
            c.sh.step()
            out += collect(c, f"{path.rstrip('/')}/{kid.name}")
    return out


@raw("tar")
def _tar(c: Call) -> int:
    import tarfile
    args = list(c.args)
    if args and not args[0].startswith("-") and re.fullmatch(r"[cxtzjJvfpkOhPuraC]+", args[0]):
        args[0] = "-" + args[0]
    mode, archive, folder, verbose, names, strip, to_stdout = "", "", "", False, [], 0, False
    exclude: List[str] = []
    while args:
        arg = args.pop(0)
        if arg.startswith("--"):
            name, _, value = arg[2:].partition("=")
            if name in ("create", "extract", "list", "get"):
                mode = {"create": "c", "extract": "x", "get": "x", "list": "t"}[name]
            elif name == "file":
                archive = value or args.pop(0)
            elif name == "directory":
                folder = value or args.pop(0)
            elif name == "exclude":
                exclude.append(value or args.pop(0))
            elif name == "strip-components":
                strip = int(value or args.pop(0) or 0)
            elif name == "verbose":
                verbose = True
        elif arg.startswith("-") and len(arg) > 1:
            letters = arg[1:]
            for index, letter in enumerate(letters):
                if letter in "cxt":
                    mode = letter
                elif letter == "v":
                    verbose = True
                elif letter == "O":
                    to_stdout = True
                elif letter in "fCT":
                    value = letters[index + 1:] or (args.pop(0) if args else "")
                    if letter == "f":
                        archive = value
                    elif letter == "C":
                        folder = value
                    break
        else:
            names.append(arg)
    if not mode:
        c.error("tar: You must specify one of the '-Acdtrux', '--delete' or '--test-label' options\nTry 'tar --help' or 'tar --usage' for more information.\n")
        return 2
    base = folder.rstrip("/") + "/" if folder else ""
    code = 0
    if mode == "c":
        if not names:
            c.error("tar: Cowardly refusing to create an empty archive\nTry 'tar --help' or 'tar --usage' for more information.\n")
            return 2
        gz = archive.endswith(("gz", "tgz")) or any(a.startswith("-") and not a.startswith("--") and "z" in a or "z" in a and i == 0 for i, a in enumerate(c.args))
        buffer = io.BytesIO()
        told = False
        with tarfile.open(fileobj=buffer, mode="w:gz" if gz else "w") as tar:
            for name in names:
                if name.startswith("/") and not told:
                    told = True
                    c.error("tar: Removing leading `/' from member names\n")
                try:
                    members = collect(c, name if name.startswith("/") else base + name)
                except VFSError as problem:
                    c.error(f"tar: {name}: Cannot stat: {problem}\n")
                    code = 2
                    continue
                for path, node in members:
                    shown = path[len(base):] if base and path.startswith(base) else path
                    if any(fnmatch.fnmatch(shown, e) for e in exclude):
                        continue
                    if node.kind == "file" and not c.vst.may(node, 4):
                        c.error(f"tar: {shown}: Cannot open: Permission denied\n")
                        code = 2
                        continue
                    info = tarfile.TarInfo(shown.lstrip("/"))
                    info.mode, info.uid, info.gid, info.mtime = node.mode, node.uid, node.gid, int(node.mtime)
                    data = to_bytes(node.content) if node.kind == "file" else b""
                    info.type = {"dir": tarfile.DIRTYPE, "link": tarfile.SYMTYPE}.get(node.kind, tarfile.REGTYPE)
                    info.linkname, info.size = node.target, len(data)
                    tar.addfile(info, io.BytesIO(data))
                    if verbose:
                        (c.error if archive in ("", "-") else c.write)(shown + ("/" if node.kind == "dir" else "") + "\n")
        if code:
            c.error("tar: Exiting with failure status due to previous errors\n")
        if archive in ("", "-"):
            c.write(to_text(buffer.getvalue()))
        else:
            c.vst.write_file(archive, to_text(buffer.getvalue()))
        return code
    try:
        data = to_bytes(read_input(c, archive or "-"))
    except VFSError as problem:
        packed = any(re.fullmatch(r"-?[a-zA-Z]*[zjJ][a-zA-Z]*", a) for a in c.args[:1]) or any(a in ("-z", "-j", "-J", "--gzip", "--bzip2", "--xz") for a in c.args)
        who = "tar (child)" if packed else "tar"
        c.error(f"{who}: {archive}: Cannot open: {problem}\n{who}: Error is not recoverable: exiting now\n" + ("tar: Child returned status 2\ntar: Error is not recoverable: exiting now\n" if packed else ""))
        return 2
    try:
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            for index, member in enumerate(tar):
                c.sh.step()
                if index > 500 or member.size > MAX_BYTES // 4:
                    c.error("tar: write error: No space left on device\n")
                    return 2
                if names and not any(member.name == n.rstrip("/") or member.name.startswith(n.rstrip("/") + "/") for n in names):
                    continue
                shown = member.name + ("/" if member.isdir() else "")
                if mode == "t":
                    c.write((f"{tarfile.filemode(member.mode)} {member.uid}/{member.gid} {member.size:>9} {format_time(member.mtime, '%Y-%m-%d %H:%M')} " if verbose else "") + shown + "\n")
                    continue
                name = "/".join(member.name.split("/")[strip:])
                if not name or ".." in name.split("/"):
                    continue
                if to_stdout:
                    c.write(to_text(tar.extractfile(member).read()) if member.isfile() else "")
                    continue
                target = base + name.lstrip("/")
                if verbose:
                    c.write(shown + "\n")
                if member.isdir():
                    c.vst.make_dirs(target)
                    continue
                if "/" in target:
                    c.vst.make_dirs(target.rpartition("/")[0] or "/")
                if member.issym():
                    c.vst.make_node(target, "link", 0o777, member.linkname)
                elif member.isfile():
                    c.vst.write_file(target, to_text(tar.extractfile(member).read())).mode = member.mode & 0o777
    except (tarfile.TarError, EOFError, OSError):
        c.error("\ngzip: stdin: not in gzip format\ntar: Child returned status 1\ntar: Error is not recoverable: exiting now\n" if data[:2] != b"\x1f\x8b" and ("z" in "".join(a for a in c.args if a.startswith("-"))) else "tar: This does not look like a tar archive\ntar: Exiting with failure status due to previous errors\n")
        return 2
    return 0


def pack_decoy(name: str) -> str:
    """A small, real tar.gz with invented records, for archives in the decoy bucket."""
    import tarfile
    month = "-".join(re.findall(r"\d+", name)[:2]) or "2026-11"
    rows = ["customer_id,document_type,document_ref,country,verified_at"]
    for i in range(400):
        mark = hashlib.sha256(f"{name}|{i}".encode()).hexdigest()
        rows.append(f"C{int(mark[:6], 16) % 900000 + 100000},{('passport', 'national_id', 'utility_bill')[int(mark[6], 16) % 3]},doc_{mark[7:19]},{('US', 'GB', 'DE', 'SG')[int(mark[20], 16) % 4]},{month}-{int(mark[21:23], 16) % 28 + 1:02d}")
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for path, text in (("kyc_export/customers.csv", "\n".join(rows) + "\n"), ("kyc_export/MANIFEST", f"export {month}\nrows 400\n")):
            info = tarfile.TarInfo(path)
            info.size, info.mtime, info.mode = len(text), 1793498400, 0o640
            tar.addfile(info, io.BytesIO(text.encode()))
    return to_text(buffer.getvalue())


@utility("gzip gunzip zcat bzip2 bunzip2 bzcat xz unxz xzcat", "dcfkvtlnqr123456789", "S", "decompress=d stdout=c keep=k force=f")
def _gzip(c: Call, o: Opts, files: List[str]) -> int:
    base = c.name.split("/")[-1]
    codec, ending = {"b": ("bz2", ".bz2"), "x": ("lzma", ".xz"), "u": ("lzma", ".xz")}.get(base[0], ("gzip", ".gz")) if base not in ("gzip", "gunzip", "zcat") else ("gzip", ".gz")
    try:
        module = __import__(codec)
    except ImportError:
        return c.fail("cannot allocate memory")
    unpack, show = "d" in o or base not in ("gzip", "bzip2", "xz"), "c" in o or base.endswith("cat") or not files
    code = 0
    for path in files or ["-"]:
        try:
            data = to_bytes(read_input(c, path))
            if unpack:
                stream = module.open(io.BytesIO(data)) if codec != "lzma" else module.LZMAFile(io.BytesIO(data))
                result = stream.read(MAX_BYTES // 4)
            else:
                result = module.compress(data) if codec != "gzip" else module.compress(data, mtime=0)
            if show:
                c.write(to_text(result))
                continue
            target = path[:-len(ending)] if unpack and path.endswith(ending) else path + ending
            if unpack and not path.endswith(ending):
                code = c.fail(f"{path}: unknown suffix -- ignored", 2)
                continue
            c.vst.write_file(target, to_text(result))
            if "k" not in o:
                c.vst.unlink(path)
        except VFSError as problem:
            code = c.fail(f"{path}: {problem}")
        except (OSError, EOFError, ValueError, module.error if hasattr(module, "error") else OSError):
            code = c.fail(f"{'stdin' if path == '-' else path}: not in {'gzip' if codec == 'gzip' else base} format")
    return code


@utility("zip", "rqjmuv0123456789", "Px", "recurse-paths=r")
def _zip(c: Call, o: Opts, names: List[str]) -> int:
    import zipfile
    if len(names) < 2:
        return c.fail("zip error: Nothing to do!", 12)
    archive = names[0] if "." in names[0].split("/")[-1] else names[0] + ".zip"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as out:
        for name in names[1:]:
            for path, node in (collect(c, name) if "r" in o else [(name, c.vst.lookup(name))]):
                data = to_bytes(node.content) if node.kind == "file" and c.vst.may(node, 4) else b""
                shown = path.lstrip("/") + ("/" if node.kind == "dir" else "")
                out.writestr(shown, data)
                if "q" not in o:
                    c.write(f"  adding: {shown} ({'stored 0%' if not data else 'deflated ' + str(min(99, max(0, 100 - 100 * len(__import__('zlib').compress(data)) // len(data)))) + '%'})\n")
    c.vst.write_file(archive, to_text(buffer.getvalue()))
    return 0


@utility("unzip", "oqnlvtjp", "dP", "")
def _unzip(c: Call, o: Opts, names: List[str]) -> int:
    import zipfile
    if not names:
        return c.fail("cannot find or open archive", 9)
    try:
        data = to_bytes(c.vst.read_file(names[0]))
        with zipfile.ZipFile(io.BytesIO(data)) as source:
            c.write(f"Archive:  {names[0]}\n" if "q" not in o and "p" not in o else "")
            for info in source.infolist()[:500]:
                c.sh.step()
                if info.file_size > MAX_BYTES // 4 or ".." in info.filename.split("/"):
                    continue
                if "l" in o:
                    c.write(f"{info.file_size:>9}  {info.date_time[0]}-{info.date_time[1]:02d}-{info.date_time[2]:02d} {info.date_time[3]:02d}:{info.date_time[4]:02d}   {info.filename}\n")
                    continue
                target = (o.get("d", "").rstrip("/") + "/" if "d" in o else "") + info.filename.lstrip("/")
                if info.is_dir():
                    c.vst.make_dirs(target)
                    continue
                if "/" in target:
                    c.vst.make_dirs(target.rpartition("/")[0] or "/")
                c.vst.write_file(target, to_text(source.read(info)))
                if "q" not in o:
                    c.write(f"  inflating: {target}\n")
    except VFSError:
        c.error(f"unzip:  cannot find or open {names[0]}, {names[0]}.zip or {names[0]}.ZIP.\n")
        return 9
    except (zipfile.BadZipFile, RuntimeError):
        c.error("  End-of-central-directory signature not found.\n")
        return 9
    return 0


@utility("tee", "aip", "", "append=a")
def _tee(c: Call, o: Opts, files: List[str]) -> int:
    text, code = c.io.stdin.read(), 0
    c.write(text)
    for path in files:
        try:
            c.vst.write_file(path, text, append="a" in o)
        except VFSError as problem:
            code = c.fail(f"{path}: {problem}")
    return code


def quiet_io(c: Call) -> IO:
    """An IO whose output is thrown away."""
    return IO(c.io.stdin, Stream(c.sh, [], 1), Stream(c.sh, [], 2))
