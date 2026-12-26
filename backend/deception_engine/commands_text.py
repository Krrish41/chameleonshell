"""Text utilities: grep, sed, awk, sort, cut, tr, xargs, base64, checksums and friends."""
import base64
import hashlib
import re
import zlib
from decimal import ROUND_DOWN, Decimal, localcontext
from typing import Any, Callable, Dict, List, Optional, Tuple

from .command_support import Opts, Usage, format_time, inputs, raw, read_input, safe_regex, split_lines, utility
from .shell_runtime import IO, BudgetExceeded, Call, Stdin, ansi_c
from .vst_state_tree import VFSError, VNode, to_bytes, to_text


# ---------------------------------------------------------------------- grep
@utility("grep egrep fgrep zgrep rgrep", "ivnclLoqswxEFGPrRhHaIzbU", "eAmBCfd", "ignore-case=i invert-match=v line-number=n count=c files-with-matches=l files-without-match=L only-matching=o quiet=q silent=q no-messages=s "
         "word-regexp=w line-regexp=x extended-regexp=E fixed-strings=F perl-regexp=P recursive=r regexp=e file=f max-count=m after-context=A before-context=B context=C color=G colour=G text=a include=N exclude=N exclude-dir=N", 2)
def _grep(c: Call, o: Opts, rest: List[str]) -> int:
    base = c.name.split("/")[-1]
    patterns = [p for e in o.every.get("e", []) for p in str(e).split("\n")]
    if "f" in o:
        patterns += split_lines(read_input(c, o["f"]))
    if not patterns and "f" not in o:
        if not rest:
            c.error("Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n")
            return 2
        patterns = rest.pop(0).split("\n")
    compiled = []
    for pattern in patterns:
        if "F" in o or base == "fgrep":
            text = re.escape(pattern)
        else:
            text = safe_regex(pattern, basic=not ("E" in o or "P" in o or base == "egrep")).pattern
        text = rf"(?<!\w)(?:{text})(?!\w)" if "w" in o else rf"^(?:{text})$" if "x" in o else text
        compiled.append(re.compile(text, re.IGNORECASE if "i" in o else 0))
    recursive = "r" in o or "R" in o or base == "rgrep"
    files: List[str] = []
    code = 0
    for path in rest or (["."] if recursive else ["-"]):
        if path == "-":
            files.append(path)
            continue
        try:
            node = c.vst.lookup(path)
        except VFSError as problem:
            if "s" not in o:
                c.fail(f"{path}: {problem}")
            code = 2
            continue
        if node.kind == "dir" and not recursive:
            c.fail(f"{path}: Is a directory")
            code = 2
        elif node.kind == "dir":
            files += walk_files(c, path, node)
        else:
            files.append(path)
    named = "H" in o or (len(files) > 1 or recursive) and "h" not in o
    before, after = o.number("B", o.number("C")), o.number("A", o.number("C"))
    found = False
    for path in files:
        c.sh.step()
        try:
            text = read_input(c, path)
        except VFSError as problem:
            if "s" not in o:
                c.fail(f"{path}: {problem}")
            code = 2
            continue
        shown = "(standard input)" if path == "-" else path
        prefix = f"{shown}:" if named else ""
        binary = "\0" in text[:4096] and "a" not in o
        lines, hits, last = split_lines(text), 0, -1
        for index, line in enumerate(lines):
            if any(p.search(line[:8192]) for p in compiled) == ("v" in o):
                continue
            hits += 1
            found = True
            if "q" in o:
                return 0
            if any(k in o for k in "clL"):
                continue
            if binary:
                c.write(f"Binary file {shown} matches\n")
                break
            if "o" in o:
                for p in compiled:
                    for match in p.finditer(line[:8192]):
                        if match.group():
                            c.write(prefix + (f"{index + 1}:" if "n" in o else "") + match.group() + "\n")
            elif before or after:
                start, stop = max(last + 1, index - before), min(len(lines), index + after + 1)
                if last >= 0 and start > last + 1:
                    c.write("--\n")
                for k in range(start, stop):
                    is_hit = any(p.search(lines[k][:8192]) for p in compiled) != ("v" in o)
                    if k <= index or not is_hit:
                        mark = ":" if is_hit else "-"
                        c.write((shown + mark if named else "") + (f"{k + 1}{mark}" if "n" in o else "") + lines[k] + "\n")
                        last = k
                    else:
                        break
            else:
                c.write(prefix + (f"{index + 1}:" if "n" in o else "") + line + "\n")
            if "m" in o and hits >= o.number("m"):
                break
        if "c" in o:
            c.write(f"{prefix}{hits}\n")
        elif ("l" in o and hits) or ("L" in o and not hits):
            c.write(shown + "\n")
    return code or (0 if found else 1)


def walk_files(c: Call, path: str, node: VNode) -> List[str]:
    out = []
    try:
        for kid in c.vst.entries(node):
            c.sh.step()
            name = f"{path.rstrip('/')}/{kid.name}"
            if kid.kind == "dir" and node.program != "procfs":
                out += walk_files(c, name, kid)
            elif kid.kind == "file":
                out.append(name)
    except VFSError as problem:
        c.fail(f"{path}: {problem}")
    return out


# ---------------------------------------------------------------------- sed
def unescape_replacement(text: str, match: "re.Match[str]") -> str:
    out, i = "", 0
    while i < len(text):
        char = text[i]
        if char == "&":
            out += match.group()
        elif char == "\\" and i + 1 < len(text):
            i += 1
            following = text[i]
            if following.isdigit():
                out += (match.group(int(following)) or "") if int(following) <= (match.re.groups or 0) else ""
            else:
                out += {"n": "\n", "t": "\t"}.get(following, following)
        else:
            out += char
        i += 1
    return out


@utility("sed", "nErsuz", "efl", "quiet=n silent=n regexp-extended=E expression=e in-place=i separate=s")
def _sed_plain(c: Call, o: Opts, rest: List[str]) -> int:
    return sed(c, o, rest, None)


def sed(c: Call, o: Opts, rest: List[str], in_place: Optional[str]) -> int:
    script = "\n".join(str(e) for e in o.every.get("e", []))
    if "f" in o:
        script += "\n" + read_input(c, o["f"])
    if not script:
        if not rest:
            c.error("Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...\n")
            return 1
        script = rest.pop(0)
    extended = "E" in o or "r" in o
    commands = parse_sed(script, extended)
    in_place = in_place if in_place is not None else ("" if "i" in o else None)
    code = 0
    for path in rest or ["-"]:
        try:
            text = read_input(c, path)
        except VFSError as problem:
            code = c.fail(f"can't read {path}: {problem}" if str(problem) == "No such file or directory" else f"couldn't open file {path}: {problem}", 2)
            continue
        output = run_sed(c, commands, split_lines(text), "n" in o, text.endswith("\n") or not text)
        if in_place is None or path == "-":
            c.write(output)
        else:
            if in_place:
                c.vst.write_file(path + in_place, text)
            c.vst.write_file(path, output)
    return code


def parse_sed(script: str, extended: bool) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    i = 0

    def bad(why: str) -> None:
        raise VFSError(f"-e expression #1, char {i + 1}: {why}")

    def section(at: int, mark: str) -> Tuple[str, int]:
        text = ""
        while at < len(script) and script[at] != mark:
            if script[at] == "\\" and at + 1 < len(script):
                text += script[at + 1] if script[at + 1] == mark else script[at:at + 2]
                at += 2
                continue
            text += script[at]
            at += 1
        if at >= len(script):
            bad("unterminated `s' command" if mark != "/" else "unterminated address regex")
        return text, at + 1

    def address(at: int) -> Tuple[Any, int]:
        if script[at:at + 1].isdigit():
            m = re.match(r"\d+", script[at:])
            return int(m.group()), at + m.end()
        if script[at:at + 1] == "$":
            return "$", at + 1
        if script[at:at + 1] == "/":
            text, at = section(at + 1, "/")
            return safe_regex(text, basic=not extended), at
        return None, at
    while i < len(script):
        if script[i] in " \t\n;}":
            i += 1
            continue
        first, i = address(i)
        second = None
        if first is not None and script[i:i + 1] == ",":
            second, i = address(i + 1)
        while script[i:i + 1] in (" ", "\t"):
            i += 1
        negate = script[i:i + 1] == "!"
        i += 1 if negate else 0
        name = script[i:i + 1]
        if not name:
            bad("missing command")
        i += 1
        item: Dict[str, Any] = {"name": name, "first": first, "second": second, "negate": negate, "active": False}
        if name == "s" or name == "y":
            mark = script[i:i + 1]
            old, i = section(i + 1, mark)
            new, i = section(i, mark)
            flags = re.match(r"[gpiIme0-9]*", script[i:]).group()
            i += len(flags)
            item.update(old=safe_regex(old, basic=not extended, ignore_case="i" in flags.lower()) if name == "s" else old, new=new, flags=flags)
        elif name in "aic":
            end = script.find("\n", i)
            end = len(script) if end < 0 else end
            item["text"] = re.sub(r"^\s*\\?\n?\s*", "", script[i:end]).replace("\\n", "\n")
            i = end
        elif name in "rw":
            m = re.match(r"\s*([^\n;]*)", script[i:])
            item["text"] = m.group(1)
            i += m.end()
        elif name == "{" or name == "#":
            if name == "#":
                i = script.find("\n", i) if "\n" in script[i:] else len(script)
            continue
        elif name not in "dpqQ=gGhHxnNlPD":
            bad(f"unknown command: `{name}'")
        elif name in "qQ":
            m = re.match(r"\s*\d*", script[i:])
            i += m.end()
        out.append(item)
    return out


def run_sed(c: Call, commands: List[Dict[str, Any]], lines: List[str], quiet: bool, newline: bool) -> str:
    out: List[str] = []
    hold, index = "", 0
    for item in commands:
        item["active"] = False
    while index < len(lines):
        c.sh.step()
        line, number, last = lines[index], index + 1, index == len(lines) - 1
        appended: List[str] = []
        deleted = stop = False

        def hit(address: Any) -> bool:
            return number == address if isinstance(address, int) else last if address == "$" else address.search(line) is not None
        for item in commands:
            if item["first"] is None:
                selected = True
            elif item["second"] is None:
                selected = hit(item["first"])
            elif item["active"]:
                selected = True
                item["active"] = not (number >= item["second"] if isinstance(item["second"], int) else hit(item["second"]))
            else:
                selected = hit(item["first"])
                item["active"] = selected and not (isinstance(item["second"], int) and number >= item["second"])
            if selected == item["negate"]:
                continue
            name = item["name"]
            if name == "s":
                flags = item["flags"]
                nth = int(re.sub(r"\D", "", flags) or 1)
                seen = [0]

                def swap(match: "re.Match[str]") -> str:
                    seen[0] += 1
                    return unescape_replacement(item["new"], match) if seen[0] == nth or ("g" in flags and seen[0] >= nth) else match.group()
                new = item["old"].sub(swap, line[:65536], count=0 if "g" in flags or nth > 1 else 1)
                changed = seen[0] >= nth
                line = new
                if changed and "p" in flags:
                    out.append(line)
            elif name == "y":
                line = line.translate({ord(a): b for a, b in zip(item["old"], item["new"])})
            elif name == "d":
                deleted = True
                break
            elif name == "p":
                out.append(line)
            elif name in "qQ":
                stop = True
                deleted = name == "Q"
                break
            elif name == "=":
                out.append(str(number))
            elif name == "a":
                appended.append(item["text"])
            elif name == "i":
                out.append(item["text"])
            elif name == "c":
                out.append(item["text"])
                deleted = True
                break
            elif name in "hH":
                hold = line if name == "h" else hold + "\n" + line
            elif name in "gG":
                line = hold if name == "g" else line + "\n" + hold
            elif name == "x":
                line, hold = hold, line
            elif name in "nN" and not last:
                if name == "n" and not quiet:
                    out.append(line)
                index += 1
                line, number, last = lines[index] if name == "n" else line + "\n" + lines[index], index + 1, index == len(lines) - 1
        if not quiet and not deleted:
            out.append(line)
        out += appended
        if stop:
            break
        index += 1
    text = "\n".join(out)
    return text + ("\n" if text and newline or out and newline else "")


# sed -i takes its suffix glued to the letter, which the generic option parser cannot express
def _sed(c: Call) -> int:
    suffix: Optional[str] = None
    args = []
    for arg in c.args:
        glued = re.fullmatch(r"-([nErsz]*)i(.*)", arg)
        if glued and not arg.startswith("--"):
            suffix = glued.group(2)
            if glued.group(1):
                args.append("-" + glued.group(1))
        elif arg.startswith("--in-place"):
            suffix = arg.partition("=")[2]
        else:
            args.append(arg)
    if suffix is None:
        return SED(c)
    from .command_support import options
    o, rest = options(Call(c.sh, c.name, args, c.io), "nErsuz", "ef", {})
    return sed(c, o, rest, suffix)


from .shell_runtime import COMMANDS  # noqa: E402

SED = COMMANDS["sed"]
raw("sed")(_sed)


# ---------------------------------------------------------------------- awk
class Awk:
    """The part of awk used in one-liners: patterns, print, printf, variables, arrays, if, for, functions."""

    TOKEN = re.compile(r"\s*(?:(?P<num>0x[0-9a-fA-F]+|\d+\.?\d*(?:[eE][-+]?\d+)?|\.\d+)|(?P<str>\"(?:\\.|[^\"\\])*\")|(?P<name>[A-Za-z_]\w*)|(?P<op>\+\+|--|\*\*|&&|\|\||[-+*/%^=!<>]=|!~|[-+*/%^=!<>~?:,;(){}\[\]$|\n]))")

    def __init__(self, c: Call, program: str, separator: str, variables: Dict[str, str]):
        self.c = c
        self.vars: Dict[str, Any] = {"FS": separator, "OFS": " ", "ORS": "\n", "RS": "\n", "NR": 0, "NF": 0, "FNR": 0, "SUBSEP": "\x1c", "FILENAME": "", "ENVIRON": dict(c.vst.env), **variables}
        self.fields: List[str] = [""]
        self.tokens = self.tokenize(re.sub(r"\\\n", " ", program))
        self.at = 0
        self.rules = self.program()

    def tokenize(self, text: str) -> List[Tuple[str, Any]]:
        out: List[Tuple[str, Any]] = []
        i = 0
        while i < len(text):
            if text[i] in " \t\r":
                i += 1
                continue
            if text[i] == "#":
                while i < len(text) and text[i] != "\n":
                    i += 1
                continue
            if text[i] == "/" and (not out or (out[-1][0] == "op" and out[-1][1] not in (")", "]", "$", "++", "--"))):
                end = i + 1
                while end < len(text) and text[end] != "/":
                    end += 2 if text[end] == "\\" else 1
                out.append(("regex", safe_regex(text[i + 1:end].replace("\\/", "/"), basic=False)))
                i = end + 1
                continue
            match = self.TOKEN.match(text, i)
            if not match or match.end() == i:
                raise VFSError(f"1: unexpected character '{text[i]}'")
            kind = match.lastgroup or "op"
            value: Any = match.group(kind)
            out.append((kind, ansi_c(value[1:-1]) if kind == "str" else float(int(value, 16)) if kind == "num" and value.startswith("0x") else float(value) if kind == "num" else value))
            i = match.end()
        return out + [("end", "")]

    # parsing: every node is a closure
    def peek(self, *values: str) -> bool:
        return self.tokens[self.at][0] in ("op", "name") and self.tokens[self.at][1] in values

    def take(self, value: str = "") -> Any:
        kind, got = self.tokens[self.at]
        if value and got != value:
            raise VFSError(f"cmd. line:1: syntax error near '{got or 'end of program'}'")
        self.at += 1
        return got

    def skip(self) -> None:
        while self.peek(";", "\n"):
            self.at += 1

    def program(self) -> List[Tuple[str, Any, Any, Callable]]:
        rules = []
        self.skip()
        while self.tokens[self.at][0] != "end":
            kind, first, second = "main", None, None
            if self.peek("BEGIN", "END"):
                kind = self.take()
            elif not self.peek("{"):
                first = self.expression()
                if self.peek(","):
                    self.take()
                    second = self.expression()
            body = self.block() if self.peek("{") else (lambda: self.output(self.fields[0]))
            rules.append((kind, first, second, body))
            self.skip()
        return rules

    def block(self) -> Callable:
        if not self.peek("{"):
            statement = self.statement()
            return statement
        self.take("{")
        body = []
        self.skip()
        while not self.peek("}"):
            if self.tokens[self.at][0] == "end":
                raise VFSError("cmd. line:1: unexpected newline or end of string")
            body.append(self.statement())
            self.skip()
        self.take("}")

        def run() -> None:
            for step in body:
                self.c.sh.step()
                step()
        return run

    def statement(self) -> Callable:
        if self.peek("{"):
            return self.block()
        if self.peek("if"):
            self.take()
            self.take("(")
            test = self.expression()
            self.take(")")
            self.skip()
            yes = self.block()
            mark = self.at
            self.skip()
            no: Callable = lambda: None
            if self.peek("else"):
                self.take()
                self.skip()
                no = self.block()
            else:
                self.at = mark
            return lambda: yes() if self.true(test()) else no()
        if self.peek("while"):
            self.take()
            self.take("(")
            test = self.expression()
            self.take(")")
            body = self.block()

            def loop() -> None:
                while self.true(test()):
                    self.c.sh.step()
                    body()
            return loop
        if self.peek("for"):
            self.take()
            self.take("(")
            if self.tokens[self.at + 1][1] == "in":
                name = self.take()
                self.take("in")
                array = self.take()
                self.take(")")
                body = self.block()

                def each() -> None:
                    for key in list(self.vars.get(array, {}) if isinstance(self.vars.get(array), dict) else {}):
                        self.c.sh.step()
                        self.vars[name] = key
                        body()
                return each
            start = (lambda: None) if self.peek(";") else self.expression()
            self.take(";")
            test = (lambda: 1.0) if self.peek(";") else self.expression()
            self.take(";")
            after = (lambda: None) if self.peek(")") else self.expression()
            self.take(")")
            body = self.block()

            def count() -> None:
                start()
                while self.true(test()):
                    self.c.sh.step()
                    body()
                    after()
            return count
        if self.peek("print", "printf"):
            kind = self.take()
            args = []
            bracket = self.peek("(")
            while not self.peek(";", "\n", "}", ">", "|") and self.tokens[self.at][0] != "end":
                args.append(self.expression(no_gt=True))
                if not self.peek(","):
                    break
                self.take()
            if len(args) == 1 and bracket and hasattr(args[0], "items"):
                args = args[0].items
            target = None
            if self.peek(">"):
                self.take()
                if self.peek(">"):
                    self.take()
                target = self.primary()

            def show() -> None:
                values = [a() for a in args]
                if kind == "print":
                    text = self.text(self.vars["OFS"]).join(self.text(v) for v in values) if args else self.fields[0]
                    text += self.text(self.vars["ORS"])
                else:
                    text = self.format(self.text(values[0]), values[1:]) if values else ""
                if target is None:
                    self.c.write(text)
                else:
                    self.c.vst.write_file(self.text(target()), text, append=True)
            return show
        if self.peek("next", "exit"):
            word = self.take()
            if not self.peek(";", "\n", "}") and self.tokens[self.at][0] != "end":
                self.expression()

            def leave() -> None:
                raise StopIteration(word)
            return leave
        if self.peek("delete"):
            self.take()
            name = self.take()
            key = None
            if self.peek("["):
                self.take()
                key = self.expression()
                self.take("]")
            return lambda: (self.vars.pop(name, None) if key is None else self.vars.get(name, {}).pop(self.text(key()), None))
        return self.expression()

    def expression(self, no_gt: bool = False) -> Callable:
        saved = getattr(self, "no_gt", False)
        self.no_gt = no_gt
        try:
            return self.ternary()
        finally:
            self.no_gt = saved

    def ternary(self) -> Callable:
        left = self.logical("||")
        if self.peek("?"):
            self.take()
            yes = self.ternary()
            self.take(":")
            no = self.ternary()
            return lambda: yes() if self.true(left()) else no()
        if self.peek("=", "+=", "-=", "*=", "/=", "%=", "^=") and hasattr(left, "assign"):
            op = self.take()
            right = self.ternary()
            assign = left.assign
            if op == "=":
                return lambda: assign(right())
            return lambda: assign(self.math(op[0], left(), right()))
        return left

    def logical(self, op: str) -> Callable:
        left = self.logical("&&") if op == "||" else self.membership()
        while self.peek(op):
            self.take()
            self.skip()
            right = self.logical("&&") if op == "||" else self.membership()
            left = (lambda a=left, b=right: float(self.true(a()) or self.true(b()))) if op == "||" else (lambda a=left, b=right: float(self.true(a()) and self.true(b())))
        return left

    def membership(self) -> Callable:
        left = self.matching()
        while self.peek("in"):
            self.take()
            name = self.take()
            left = lambda a=left: float(self.text(a()) in self.vars.get(name, {}))
        return left

    def matching(self) -> Callable:
        left = self.comparison()
        while self.peek("~", "!~"):
            op = self.take()
            literal = self.tokens[self.at][1] if self.tokens[self.at][0] == "regex" else None
            right = (lambda: None) if literal else self.comparison()
            if literal:
                self.at += 1
            left = lambda a=left, b=right, p=literal, o=op: float((((p or safe_regex(self.text(b()), basic=False)).search(self.text(a())[:8192])) is not None) == (o == "~"))
        return left

    def comparison(self) -> Callable:
        left = self.concat()
        ops = ("<", "<=", "==", "!=", ">=") if getattr(self, "no_gt", False) else ("<", "<=", "==", "!=", ">", ">=")
        if self.peek(*ops):
            op = self.take()
            right = self.concat()

            def check() -> float:
                a, b = left(), right()
                if self.numeric(a) and self.numeric(b):
                    a, b = self.number(a), self.number(b)
                else:
                    a, b = self.text(a), self.text(b)
                return float({"<": a < b, "<=": a <= b, "==": a == b, "!=": a != b, ">": a > b, ">=": a >= b}[op])
            return check
        return left

    def concat(self) -> Callable:
        left = self.additive()
        while self.tokens[self.at][0] in ("num", "str") or self.peek("$", "(") or (self.tokens[self.at][0] == "name" and self.tokens[self.at][1] not in ("in", "else", "getline")):
            right = self.additive()
            left = lambda a=left, b=right: self.text(a()) + self.text(b())
        return left

    def additive(self) -> Callable:
        left = self.term()
        while self.peek("+", "-"):
            op = self.take()
            right = self.term()
            left = lambda a=left, b=right, o=op: self.math(o, a(), b())
        return left

    def term(self) -> Callable:
        left = self.unary()
        while self.peek("*", "/", "%", "^", "**"):
            op = self.take()
            right = self.unary()
            left = lambda a=left, b=right, o=op: self.math("^" if o == "**" else o, a(), b())
        return left

    def unary(self) -> Callable:
        if self.peek("!", "-", "+"):
            op = self.take()
            inner = self.unary()
            return (lambda: float(not self.true(inner()))) if op == "!" else (lambda: self.number(inner()) * (-1 if op == "-" else 1))
        if self.peek("++", "--"):
            op = self.take()
            inner = self.primary()
            return lambda: inner.assign(self.number(inner()) + (1 if op == "++" else -1))
        node = self.primary()
        if self.peek("++", "--") and hasattr(node, "assign"):
            op = self.take()

            def post() -> float:
                value = self.number(node())
                node.assign(value + (1 if op == "++" else -1))
                return value
            return post
        return node

    def primary(self) -> Callable:
        kind, value = self.tokens[self.at]
        self.at += 1
        if kind in ("num", "str"):
            return lambda: value
        if kind == "regex":
            return lambda: float(value.search(self.fields[0][:8192]) is not None)
        if value == "(":
            items = [self.ternary()]
            while self.peek(","):
                self.take()
                items.append(self.ternary())
            self.take(")")
            first = items[0]

            def group() -> Any:
                return first()
            group.items = items
            return group
        if value == "$":
            index = self.primary()

            def field() -> Any:
                n = int(self.number(index()))
                return self.fields[n] if 0 <= n < len(self.fields) else ""

            def store(new: Any) -> Any:
                n = int(self.number(index()))
                if n == 0:
                    self.split_record(self.text(new))
                elif n < 1000:
                    self.fields += [""] * (n + 1 - len(self.fields))
                    self.fields[n] = self.text(new)
                    self.vars["NF"] = len(self.fields) - 1
                    self.fields[0] = self.text(self.vars["OFS"]).join(self.fields[1:])
                return new
            field.assign = store
            return field
        if kind == "name":
            if self.peek("(") and value not in ("in",):
                return self.function(value)
            if self.peek("["):
                self.take()
                keys = [self.ternary()]
                while self.peek(","):
                    self.take()
                    keys.append(self.ternary())
                self.take("]")

                def key() -> str:
                    return self.text(self.vars["SUBSEP"]).join(self.text(k()) for k in keys)

                def item() -> Any:
                    store_ = self.vars.setdefault(value, {})
                    return store_.get(key(), "") if isinstance(store_, dict) else ""

                def set_item(new: Any) -> Any:
                    store_ = self.vars.setdefault(value, {})
                    if isinstance(store_, dict) and len(store_) < 20000:
                        store_[key()] = new
                    return new
                item.assign = set_item
                return item
            if value == "length":
                return lambda: float(len(self.fields[0]))

            def variable() -> Any:
                return self.vars.get(value, "")

            def set_variable(new: Any) -> Any:
                self.vars[value] = new
                return new
            variable.assign = set_variable
            return variable
        raise VFSError(f"cmd. line:1: syntax error near '{value or 'end of program'}'")

    def function(self, name: str) -> Callable:
        self.take("(")
        args = []
        while not self.peek(")"):
            args.append(self.ternary())
            if self.peek(","):
                self.take()
        self.take(")")

        def call() -> Any:
            if name in ("sub", "gsub"):
                literal = args[0]
                source = args[2] if len(args) > 2 else None
                text = self.text(source() if source else self.fields[0])
                pattern = next((t for t in [getattr(literal, "regex", None)] if t), None) or safe_regex(self.text(literal.raw() if hasattr(literal, "raw") else literal()), basic=False)
                new, count = pattern.subn(lambda m: self.text(args[1]()).replace("\\&", "\0").replace("&", m.group()).replace("\0", "&"), text, count=0 if name == "gsub" else 1)
                if count:
                    if source and hasattr(source, "assign"):
                        source.assign(new)
                    else:
                        self.split_record(new)
                return float(count)
            values = [a() for a in args]
            if name == "length":
                value = values[0] if values else self.fields[0]
                return float(len(value) if isinstance(value, dict) else len(self.text(value)))
            if name == "substr":
                text, start = self.text(values[0]), int(self.number(values[1]))
                stop = start + int(self.number(values[2])) if len(values) > 2 else len(text) + 1
                return text[max(start - 1, 0):max(stop - 1, 0)]
            if name == "index":
                return float(self.text(values[0]).find(self.text(values[1])) + 1)
            if name in ("tolower", "toupper"):
                return self.text(values[0]).lower() if name == "tolower" else self.text(values[0]).upper()
            if name == "int":
                return float(int(self.number(values[0])))
            if name == "sprintf":
                return self.format(self.text(values[0]), values[1:])
            if name == "systime":
                return float(int(self.c.vst.now()))
            if name == "strftime":
                return format_time(self.number(values[1]) if len(values) > 1 else self.c.vst.now(), self.text(values[0]) if values else "%c")
            if name == "rand":
                return 0.924046
            if name in ("sqrt", "exp", "log", "sin", "cos"):
                import math
                return float(getattr(math, name)(self.number(values[0])))
            return ""
        if name == "split" and len(args) > 1:
            def split() -> float:
                text = self.text(args[0]())
                mark = self.text(args[2]()) if len(args) > 2 else self.text(self.vars["FS"])
                parts = self.cut(text, mark)
                array = args[1]
                self.vars[self._array_name(array)] = {str(i + 1): p for i, p in enumerate(parts)}
                return float(len(parts))
            return split
        if name in ("sub", "gsub") and args:
            token = next((t for t in reversed(self.tokens[:self.at]) if t[0] == "regex"), None)
            if token:
                args[0].regex = token[1]
        if name == "system":
            return lambda: float(self.c.sh.run_script(self.text(args[0]()), self.c.io, "sh"))
        return call

    def _array_name(self, node: Callable) -> str:
        return next((cell.cell_contents for cell in (node.__closure__ or ()) if isinstance(cell.cell_contents, str)), "_")

    # values
    @staticmethod
    def text(value: Any) -> str:
        if isinstance(value, float):
            return str(int(value)) if value == int(value) and abs(value) < 1e16 else f"{value:.6g}"
        return value if isinstance(value, str) else str(value) if not isinstance(value, dict) else ""

    @staticmethod
    def number(value: Any) -> float:
        if isinstance(value, (int, float)):
            return float(value)
        match = re.match(r"\s*[-+]?(\d+\.?\d*([eE][-+]?\d+)?|\.\d+)", value) if isinstance(value, str) else None
        return float(match.group()) if match else 0.0

    @staticmethod
    def numeric(value: Any) -> bool:
        return isinstance(value, (int, float)) or value == "" or re.fullmatch(r"\s*[-+]?(\d+\.?\d*([eE][-+]?\d+)?|\.\d+)\s*", value) is not None

    def true(self, value: Any) -> bool:
        return value != 0 if isinstance(value, (int, float)) else (self.number(value) != 0 if self.numeric(value) and value != "" else value != "")

    def math(self, op: str, a: Any, b: Any) -> float:
        x, y = self.number(a), self.number(b)
        if op in "/%" and y == 0:
            raise VFSError("cmd. line:1: fatal: division by zero attempted")
        return {"+": lambda: x + y, "-": lambda: x - y, "*": lambda: x * y, "/": lambda: x / y, "%": lambda: x % y, "^": lambda: min(max(x, -1e6), 1e6) ** min(y, 50)}[op]()

    def format(self, layout: str, values: List[Any]) -> str:
        queue = list(values)

        def swap(match: "re.Match[str]") -> str:
            flags, kind = match.groups()
            if kind == "%":
                return "%"
            value = queue.pop(0) if queue else ""
            if kind in "di":
                return ("%" + flags + "d") % int(self.number(value))
            if kind in "feEgG":
                return ("%" + flags + kind) % self.number(value)
            if kind in "xXou":
                return ("%" + flags + kind.replace("u", "d")) % int(self.number(value))
            if kind == "c":
                return chr(int(value)) if isinstance(value, float) else self.text(value)[:1]
            return ("%" + flags + "s") % self.text(value)
        return re.sub(r"%([-+ #0]*\d{0,4}(?:\.\d{1,3})?)([diouxXfeEgGcs%])", swap, layout)

    @staticmethod
    def cut(text: str, separator: str) -> List[str]:
        if separator == " ":
            return text.split()
        if not text:
            return []
        if len(separator) == 1 and separator not in "|.*+?^$()[]{}\\":
            return text.split(separator)
        return re.split(re.escape(separator) if len(separator) == 1 else safe_regex(separator, basic=False).pattern, text)

    def split_record(self, line: str) -> None:
        self.fields = [line] + self.cut(line, self.text(self.vars["FS"]))
        self.vars["NF"] = len(self.fields) - 1

    def output(self, text: str) -> None:
        self.c.write(text + self.text(self.vars["ORS"]))

    def run(self, files: List[str]) -> int:
        code = 0
        active: Dict[int, bool] = {}
        try:
            for kind, _, _, body in self.rules:
                if kind == "BEGIN":
                    body()
            if any(k != "BEGIN" for k, *_ in self.rules):
                for path, text in inputs(self.c, files, "cannot open '{path}' ({error})"):
                    self.vars["FILENAME"], self.vars["FNR"] = "" if path == "-" else path, 0
                    for line in split_lines(text):
                        self.c.sh.step()
                        self.vars["NR"] += 1
                        self.vars["FNR"] += 1
                        self.split_record(line)
                        try:
                            for index, (kind, first, second, body) in enumerate(self.rules):
                                if kind != "main":
                                    continue
                                if second is not None:
                                    on = active.get(index, False) or self.true(first())
                                    active[index] = on and not self.true(second())
                                else:
                                    on = first is None or self.true(first())
                                if on:
                                    body()
                        except StopIteration as stop:
                            if str(stop) == "exit":
                                raise
                code = 2 if self.c.sh.status else 0
        except StopIteration:
            pass
        try:
            for kind, _, _, body in self.rules:
                if kind == "END":
                    body()
        except StopIteration:
            pass
        return code


@raw("awk gawk mawk nawk")
def _awk(c: Call) -> int:
    args, separator, variables, program = list(c.args), " ", {}, None
    while args and args[0].startswith("-") and args[0] != "-":
        arg = args.pop(0)
        if arg.startswith("-F"):
            separator = ansi_c(arg[2:] or args.pop(0))
        elif arg.startswith("-v"):
            name, _, value = (arg[2:] or args.pop(0)).partition("=")
            variables[name] = ansi_c(value)
        elif arg.startswith("-f"):
            program = read_input(c, arg[2:] or args.pop(0))
        elif arg == "--":
            break
    if program is None:
        if not args:
            c.error("Usage: mawk [Options] [Program] [file ...]\n")
            return 2
        program = args.pop(0)
    files = []
    for arg in args:
        name, equals, value = arg.partition("=")
        if equals and re.fullmatch(r"[A-Za-z_]\w*", name):
            variables[name] = value
        else:
            files.append(arg)
    try:
        return Awk(c, program, separator, variables).run(files)
    except (IndexError, TypeError, AttributeError, OverflowError, ValueError):
        c.error(f"{c.name}: line 1: syntax error at or near end of line\n")
        return 2


# ---------------------------------------------------------------------- order, count, cut
@utility("sort", "nrufhbdgiMRVsczm", "kto", "numeric-sort=n reverse=r unique=u key=k field-separator=t human-numeric-sort=h ignore-case=f version-sort=V output=o", 2)
def _sort(c: Call, o: Opts, files: List[str]) -> int:
    lines = [line for _, text in inputs(c, files, "cannot read: {path}: {error}") for line in split_lines(text)]
    keys = [str(k) for k in o.every.get("k", [])]

    def number(text: str) -> float:
        match = re.match(r"\s*(-?\d*\.?\d*)([KMGTP]?)", text)
        return float(match.group(1) or 0) * (1024 ** ("KMGTP".index(match.group(2)) + 1) if match.group(2) and ("h" in o or "h" in "".join(keys)) else 1) if match and match.group(1) not in ("", "-", ".", "-.") else 0.0

    def order(line: str) -> tuple:
        out: List[Any] = []
        for spec in keys or [""]:
            part, flags = line, "".join(k for k in o if len(k) == 1)
            match = re.match(r"(\d+)(?:\.\d+)?([a-zA-Z]*)(?:,(\d+)(?:\.\d+)?([a-zA-Z]*))?", spec)
            if match:
                pieces = line.split(o["t"]) if "t" in o else line.split()
                part = (o.get("t") or " ").join(pieces[int(match.group(1)) - 1:int(match.group(3)) if match.group(3) else None])
                flags += match.group(2) + (match.group(4) or "")
            if any(f in flags for f in "nhg"):
                out.append(number(part) * (-1 if "r" in (match.group(2) + (match.group(4) or "") if match else "") else 1))
            elif "V" in flags:
                out.append([(int(p), "") if p.isdigit() else (0, p) for p in re.split(r"(\d+)", part)])
            else:
                out.append(part.lower() if "f" in flags else part)
        return tuple(out)
    lines.sort(key=lambda line: (order(line), line), reverse="r" in o)
    if "u" in o:
        seen, unique = set(), []
        for line in lines:
            key = str(order(line)) if keys or "n" in o else line
            if key not in seen:
                seen.add(key)
                unique.append(line)
        lines = unique
    text = "".join(line + "\n" for line in lines)
    if "o" in o:
        c.vst.write_file(o["o"], text)
    else:
        c.write(text)
    return 2 if c.sh.status else 0


@utility("uniq", "cduiz", "fsw", "count=c repeated=d unique=u ignore-case=i")
def _uniq(c: Call, o: Opts, files: List[str]) -> int:
    groups: List[List[Any]] = []
    for line in split_lines(read_input(c, files[0] if files else "-")):
        key = line.lower() if "i" in o else line
        if groups and groups[-1][0] == key:
            groups[-1][2] += 1
        else:
            groups.append([key, line, 1])
    for _, line, count in groups:
        if ("d" in o and count < 2) or ("u" in o and count > 1):
            continue
        c.write((f"{count:>7} " if "c" in o else "") + line + "\n")
    return 0


@utility("wc", "lwcmL", "", "lines=l words=w bytes=c chars=m")
def _wc(c: Call, o: Opts, files: List[str]) -> int:
    kinds = [k for k in "lwmcL" if k in o] or ["l", "w", "c"]
    rows = []
    for path, text in inputs(c, files):
        full = getattr(text, "full_size", None)
        value = {"l": text.count("\n"), "w": len(text.split()), "m": len(text), "c": len(to_bytes(text)) if full is None else full, "L": max((len(x) for x in text.split("\n")), default=0)}
        rows.append([value[k] for k in kinds] + [path])
    if len(rows) > 1:
        rows.append([sum(r[i] for r in rows) for i in range(len(kinds))] + ["total"])
    width = 1 if len(kinds) == 1 and len(rows) == 1 else max((len(str(v)) for r in rows for v in r[:-1]), default=1)
    if rows and rows[0][-1] == "-" and len(kinds) > 1 and not c.io.stdin.is_file:
        width = 7
    for row in rows:
        c.write(" ".join(str(v).rjust(width) for v in row[:-1]) + ("" if row[-1] == "-" else f" {row[-1]}") + "\n")
    return c.sh.status


@utility("cut", "sz", "dfcbO", "delimiter=d fields=f characters=c bytes=b only-delimited=s output-delimiter=O")
def _cut(c: Call, o: Opts, files: List[str]) -> int:
    spec = o.get("f") or o.get("c") or o.get("b")
    if not spec:
        raise Usage("you must specify a list of bytes, characters, or fields\nTry 'cut --help' for more information.")
    wanted = []
    for part in str(spec).split(","):
        match = re.fullmatch(r"(\d*)(-?)(\d*)", part)
        if not match or part in ("", "-"):
            raise Usage("invalid field range")
        low = int(match.group(1) or 1)
        wanted.append((low, int(match.group(3)) if match.group(3) else (10 ** 9 if match.group(2) else low)))

    def pick(items: Any) -> List[Any]:
        return [item for i, item in enumerate(items, 1) if any(a <= i <= b for a, b in wanted)]
    mark = o.get("d", "\t")
    for _, text in inputs(c, files):
        for line in split_lines(text):
            if "f" in o:
                if mark not in line:
                    if "s" not in o:
                        c.write(line + "\n")
                    continue
                c.write(str(o.get("O", mark)).join(pick(line.split(mark))) + "\n")
            else:
                c.write("".join(pick(line)) + "\n")
    return c.sh.status


@utility("tr", "dsct", "", "delete=d squeeze-repeats=s complement=c")
def _tr(c: Call, o: Opts, sets: List[str]) -> int:
    if not sets:
        raise Usage("missing operand\nTry 'tr --help' for more information.")

    def expand(text: str) -> str:
        for name, chars in {"digit": "0123456789", "lower": "abcdefghijklmnopqrstuvwxyz", "upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "space": " \t\n\r\v\f", "blank": " \t", "punct": "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"}.items():
            text = text.replace(f"[:{name}:]", chars)
        text = text.replace("[:alpha:]", "A-Za-z").replace("[:alnum:]", "0-9A-Za-z").replace("[:xdigit:]", "0-9A-Fa-f")
        text = ansi_c(text)
        return re.sub(r"(.)-(.)", lambda m: "".join(chr(x) for x in range(ord(m.group(1)), min(ord(m.group(2)), 1114111) + 1)) if m.group(1) <= m.group(2) and ord(m.group(2)) - ord(m.group(1)) < 1000 else m.group(), text, flags=re.S)
    text = c.io.stdin.read()
    first = expand(sets[0])
    chosen = (lambda ch: ch not in first) if "c" in o else (lambda ch: ch in first)
    if "d" in o:
        text = "".join(ch for ch in text if not chosen(ch))
        first = expand(sets[1]) if len(sets) > 1 else ""
    elif len(sets) > 1:
        second = expand(sets[1])
        second += second[-1:] * (len(first) - len(second))
        table = {a: b for a, b in reversed(list(zip(first, second)))}
        text = "".join((second[-1:] if chosen(ch) else ch) for ch in text) if "c" in o else "".join(table.get(ch, ch) for ch in text)
        first = second
    if "s" in o:
        text = "".join(ch for i, ch in enumerate(text) if i == 0 or ch != text[i - 1] or ((ch in first) == ("c" in o and len(sets) < 2)))
    c.write(text)
    return 0


@utility("paste", "sz", "d", "serial=s delimiters=d")
@utility("rev fold column expand nl shuf iconv fmt", "strbdanexi", "wdnfsco", "lines=n head-count=n table=t")
def _lines(c: Call, o: Opts, files: List[str]) -> int:
    base = c.name.split("/")[-1]
    texts = [split_lines(t) for _, t in inputs(c, files)]
    if base == "paste":
        marks = re.findall(r"\\\\[nt0\\\\]|.", str(o.get("d", "\t")), re.S) or [""]
        marks = [{"\\n": "\n", "\\t": "\t", "\\0": "", "\\\\": "\\"}.get(m, m) for m in marks]

        def joined(cells: List[str]) -> str:
            return "".join(cell + (marks[i % len(marks)] if i < len(cells) - 1 else "") for i, cell in enumerate(cells)) + "\n"
        if "s" in o:
            c.write("".join(joined(t) for t in texts))
        else:
            c.write("".join(joined([t[i] if i < len(t) else "" for t in texts]) for i in range(max((len(t) for t in texts), default=0))))
        return 0
    lines = [line for t in texts for line in t]
    if base == "column" and "t" in o:
        from .command_support import table
        c.write(table([line.split(o["s"]) if "s" in o else line.split() for line in lines], gap="  "))
        return 0
    if base == "shuf":
        lines.sort(key=lambda line: hashlib.sha256(f"{line}{c.vst.now()}{c.sh.steps}".encode()).digest())
        lines = lines[:o.number("n", len(lines))]
    width = o.number("w", 80)
    for index, line in enumerate(lines, 1):
        if base == "rev":
            line = line[::-1]
        elif base == "nl":
            line = f"{index:>6}\t{line}"
        elif base == "expand":
            line = line.expandtabs()
        elif base == "fold" and width > 0:
            line = "\n".join(line[i:i + width] for i in range(0, len(line), width))
        c.write(line + "\n")
    return c.sh.status


@raw("seq")
def _seq(c: Call) -> int:
    args, separator, pad = list(c.args), "\n", False
    while args and re.match(r"-[sw]", args[0]):
        flag = args.pop(0)
        if flag.startswith("-s"):
            separator = flag[2:] or args.pop(0)
        else:
            pad = True
    try:
        values = [float(a) for a in args]
    except ValueError:
        return c.fail(f"invalid floating point argument: ‘{args[0]}’\nTry 'seq --help' for more information.")
    if not values:
        return c.fail("missing operand\nTry 'seq --help' for more information.")
    first, step, last = (values[0], values[1], values[2]) if len(values) == 3 else (values[0], 1.0, values[1]) if len(values) == 2 else (1.0, 1.0, values[0])
    if step == 0:
        return c.fail("invalid Zero increment value: ‘0’")
    count = int((last - first) / step + 1.0000001)
    if count > 200000:
        raise BudgetExceeded
    places = max(len(a.partition(".")[2]) for a in args[:2] if len(args) > 1) if len(args) > 1 else 0
    items = [f"{first + i * step:.{places}f}" for i in range(max(0, count))]
    width = max((len(i) for i in items), default=0)
    if items:
        c.write(separator.join(i.zfill(width) if pad else i for i in items) + "\n")
    return 0


@raw("yes")
def _yes(c: Call) -> int:
    line = (" ".join(c.args) or "y") + "\n"
    c.write(line * (65536 // len(line)))
    if c.io.out.chunks is c.sh.result.chunks:
        raise BudgetExceeded
    return 0


OPEN_QUOTE = {mark: f"unmatched {name} quote; by default quotes are special to xargs unless you use the -0 option" for mark, name in (("'", "single"), ('"', "double"))}


def xargs_words(text: str, lines: bool) -> Tuple[List[str], str]:
    """The items of xargs, divided by blanks, or by line ends only for -I. Also the quote that was left open."""
    items: List[str] = []
    word: Optional[str] = None
    quote, at = "", 0
    while at < len(text):
        letter, at = text[at], at + 1
        if quote:
            if letter == "\n":
                return items, quote
            quote, word = ("", word) if letter == quote else (quote, (word or "") + letter)
        elif letter in "'\"":
            quote, word = letter, word or ""
        elif letter == "\\":
            word, at = (word or "") + text[at:at + 1], at + 1
        elif letter == "\n" or (letter in " \t" and (word is None or not lines)):
            items += [word] if word is not None else []
            word = None
        else:
            word = (word or "") + letter
    return items + ([word] if word is not None and not quote else []), quote


@raw("xargs")
def _xargs(c: Call) -> int:
    args, per, replace, null, no_empty, separator = list(c.args), 0, "", False, False, ""
    while args and args[0].startswith("-") and len(args[0]) > 1:
        flag = args.pop(0)
        if flag.startswith(("-n", "-L")):
            per = int(flag[2:] or args.pop(0))
        elif flag.startswith("-I"):
            replace = flag[2:] or args.pop(0)
        elif flag == "-i":
            replace = "{}"
        elif flag in ("-0", "--null"):
            null = True
        elif flag in ("-r", "--no-run-if-empty"):
            no_empty = True
        elif flag.startswith("-d"):
            separator = ansi_c(flag[2:] or args.pop(0))
        elif flag.startswith(("-P", "-s", "-a")) and len(flag) == 2:
            args.pop(0)
    text, quote = c.io.stdin.read(), ""
    if null:
        items = text.removesuffix("\0").split("\0") if text else []
    elif separator:
        items = text.removesuffix(separator).split(separator) if text else []
    else:
        items, quote = xargs_words(text, bool(replace))
    command = args or ["echo"]
    if not items and (no_empty or replace or quote):
        return c.fail(OPEN_QUOTE[quote]) if quote else 0
    batches = [[i] for i in items] if replace else [items[i:i + per] for i in range(0, len(items), per)] if per else [items]
    code = 0
    for batch in batches:
        words = [w.replace(replace, batch[0]) for w in command] if replace else command + batch
        status = c.sh.invoke(words, IO(Stdin(""), c.io.out, c.io.err), functions=False)
        if status:
            code = 127 if status == 127 else 123
    return c.fail(OPEN_QUOTE[quote]) if quote else code


# ---------------------------------------------------------------------- encodings and checksums
@utility("base64 base32", "di", "w", "decode=d wrap=w ignore-garbage=i")
def _base64(c: Call, o: Opts, files: List[str]) -> int:
    codec = (base64.b64encode, base64.b64decode) if c.name.endswith("64") else (base64.b32encode, base64.b32decode)
    try:
        text = read_input(c, files[0] if files else "-")
    except VFSError as problem:
        return c.fail(f"{files[0]}: {problem}")
    if "d" in o:
        clean = re.sub(r"[^A-Za-z0-9+/=]" if "i" in o else r"\s", "", text)
        good = re.match(r"[A-Za-z0-9+/]*={0,2}", clean).group()
        body = good.rstrip("=")
        usable = body[:len(body) - 1] if len(body) % 4 == 1 and c.name.endswith("64") else body
        try:
            c.write(to_text(codec[1](usable + "=" * (-len(usable) % (4 if c.name.endswith("64") else 8)))))
        except ValueError:
            return c.fail("invalid input")
        return 0 if good == clean and len(clean) % 4 == 0 else c.fail("invalid input")
    data = codec[0](to_bytes(text)).decode()
    width = o.number("w", 76)
    c.write("".join(data[i:i + width] + "\n" for i in range(0, len(data), width)) if width else data)
    return 0


@utility("md5sum sha1sum sha224sum sha256sum sha384sum sha512sum b2sum cksum sum", "bctwz", "", "check=c quiet=w status=w tag=b")
def _checksum(c: Call, o: Opts, files: List[str]) -> int:
    base = c.name.split("/")[-1]
    code = 0

    def digest(path: str) -> str:
        text = read_input(c, path)
        full = getattr(text, "full_size", None)
        data = to_bytes(text if full is None else f"{text}|{full}")
        if base in ("cksum", "sum"):
            return f"{zlib.crc32(data)} {len(data)}"
        return hashlib.new({"b2sum": "blake2b"}.get(base, base[:-3]), data).hexdigest()
    for path in files or ["-"]:
        try:
            if "c" in o:
                bad = 0
                for line in split_lines(read_input(c, path)):
                    want, _, name = line.partition("  ")
                    good = c.vst.exists(name.strip("* ")) and digest(name.strip("* ")) == want
                    bad += not good
                    c.write(f"{name}: {'OK' if good else 'FAILED'}\n")
                if bad:
                    code = c.fail(f"WARNING: {bad} computed checksum{'' if bad == 1 else 's'} did NOT match")
                continue
            c.write(f"{digest(path)}{' ' if base in ('cksum', 'sum') else '  '}{path}\n")
        except VFSError as problem:
            code = c.fail(f"{path}: {problem}")
    return code


def dump(data: bytes, letters: bool, size: int, base: str) -> List[str]:
    """The columns of one row of od: letters (od -c), or numbers of size bytes in base x, o, d or u."""
    if letters:
        names = {0: "\\0", 7: "\\a", 8: "\\b", 9: "\\t", 10: "\\n", 11: "\\v", 12: "\\f", 13: "\\r"}
        return [names.get(b, chr(b) if 32 <= b < 127 else f"{b:03o}").rjust(3) for b in data]
    width = {"x": size * 2, "o": -(-size * 8 // 3), "d": len(str(256 ** size // 2)) + 1, "u": len(str(256 ** size))}[base]
    out = []
    for at in range(0, len(data), size):
        value = int.from_bytes(data[at:at + size], "little", signed=base == "d")
        out.append(f"{value:0{width}{base}}" if base in "xo" else str(value).rjust(width))
    return out


@raw("od")
def _od(c: Call) -> int:
    args, files, forms, start, limit, radix, every = list(c.args), [], [], 0, None, "o", False
    short = {"b": ("o", 1), "c": ("c", 1), "d": ("u", 2), "o": ("o", 2), "x": ("x", 2), "i": ("d", 4), "s": ("d", 2), "l": ("d", 8)}
    while args:
        arg = args.pop(0)
        if not arg.startswith("-") or arg == "-":
            files.append(arg)
            continue
        letters = arg[1:]
        while letters:
            letter, letters = letters[0], letters[1:]
            if letter in "tNjAwS":
                value, letters = letters or (args.pop(0) if args else ""), ""
                if letter == "t":
                    for kind, size in re.findall(r"([acdfoux])([1248CSIL]?)", value):
                        forms.append((kind if kind != "a" else "c", {"C": 1, "S": 2, "I": 4, "L": 8, "": 4 if kind in "douxf" else 1}.get(size) or int(size)))
                elif letter == "A":
                    radix = value[:1]
                elif letter in "Nj":
                    match = re.fullmatch(r"(0x[0-9a-fA-F]+|\d+)([bkm]?)", value)
                    if not match:
                        return c.fail(f"invalid -{letter} argument ‘{value}’")
                    number = int(match.group(1), 0 if match.group(1).startswith("0x") else 10) * {"": 1, "b": 512, "k": 1024, "m": 1024 ** 2}[match.group(2)]
                    start, limit = (number, limit) if letter == "j" else (start, number)
            elif letter == "v":
                every = True
            elif letter in short:
                forms.append(short[letter])
            else:
                return c.fail(f"invalid option -- '{letter}'\nTry 'od --help' for more information.")
    text = "".join(read_input(c, path, limit=start + (limit or 0)) for path in files or ["-"])
    data = to_bytes(text)[start:][:65536 if limit is None else min(limit, 65536)]
    forms = forms or [("o", 2)]
    place = {"n": lambda at: "", "d": lambda at: f"{at:07d}", "x": lambda at: f"{at:06x}"}.get(radix, lambda at: f"{at:07o}")
    before, hidden = b"", False
    for at in range(0, len(data), 16):
        row = data[at:at + 16]
        if row == before and not every and at + 16 < len(data):
            if not hidden:
                c.write("*\n")
            hidden = True
            continue
        before, hidden = row, False
        for index, (kind, size) in enumerate(forms):
            c.write((place(start + at) if not index else " " * len(place(0))) + "".join(" " + piece for piece in dump(row, kind == "c", size, kind if kind in "xodu" else "x")) + "\n")
    if radix != "n":
        c.write(place(start + len(data)) + "\n")
    return 0


@utility("xxd hexdump hd", "prCcbdoxAvui", "lsngtjNe", "")
def _xxd(c: Call, o: Opts, files: List[str]) -> int:
    base = c.name.split("/")[-1]
    limit = int(o.get("l") or o.get("n") or o.get("N") or 0)
    text = read_input(c, files[0] if files else "-", limit=limit)
    if "r" in o:
        digits = "".join(re.sub(r"^[0-9a-f]+: |  .*$", "", line) for line in split_lines(text)) if "p" not in o else text
        digits = re.sub(r"[^0-9a-fA-F]", "", digits)
        c.write(to_text(bytes.fromhex(digits[:len(digits) // 2 * 2])))
        return 0
    data = to_bytes(text)[:limit or 65536]
    if "p" in o:
        c.write("".join(data[i:i + 30].hex() + "\n" for i in range(0, len(data), 30)))
        return 0
    for i in range(0, len(data), 16):
        row = data[i:i + 16]
        shown = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        if base == "xxd":
            c.write(f"{i:08x}: {' '.join(row[k:k + 2].hex() for k in range(0, len(row), 2)):<39}  {shown}\n")
        elif base == "hexdump" and "C" not in o:
            c.write(f"{i:07x} " + " ".join(f"{int.from_bytes(row[k:k + 2], 'little'):04x}" for k in range(0, len(row), 2)) + "\n")
        else:
            left, right_ = " ".join(f"{b:02x}" for b in row[:8]), " ".join(f"{b:02x}" for b in row[8:])
            c.write(f"{i:08x}  {left:<23}  {right_:<23}  |{shown}|\n")
    if base != "xxd" and data:
        c.write(f"{len(data):08x}\n" if "C" in o or base == "hd" else f"{len(data):07x}\n")
    return 0


@utility("strings", "afo", "ntel", "bytes=n")
def _strings(c: Call, o: Opts, files: List[str]) -> int:
    for _, text in inputs(c, files, "'{path}': {error}"):
        c.write("".join(m + "\n" for m in re.findall(r"[ -~\t]{%d,}" % max(1, min(o.number("n", 4), 100)), text)))
    return c.sh.status


@utility("diff cmp comm", "uqrNbBwyis123lac", "UC", "brief=q unified=u recursive=r", 2)
def _diff(c: Call, o: Opts, files: List[str]) -> int:
    import difflib
    base = c.name.split("/")[-1]
    if len(files) < 2:
        raise Usage(f"missing operand after '{files[0] if files else base}'")
    try:
        left, right = read_input(c, files[0]), read_input(c, files[1])
    except VFSError as problem:
        return c.fail(f"{files[0] if not c.vst.exists(files[0]) else files[1]}: {problem}", 2)
    a, b = split_lines(left), split_lines(right)
    if base == "comm":
        for line in sorted(set(a) | set(b)):
            column = 3 if line in a and line in b else 1 if line in a else 2
            if str(column) not in o:
                c.write("\t" * sum(1 for k in range(1, column) if str(k) not in o) + line + "\n")
        return 0
    if left == right:
        return 0
    if base == "cmp":
        at = next((i for i, (x, y) in enumerate(zip(left, right)) if x != y), min(len(left), len(right)))
        c.write(f"{files[0]} {files[1]} differ: byte {at + 1}, line {left[:at].count(chr(10)) + 1}\n")
        return 1
    if "q" in o:
        c.write(f"Files {files[0]} and {files[1]} differ\n")
        return 1
    if len(a) + len(b) > 4000:
        raise BudgetExceeded
    if "u" in o or "U" in o:
        c.write("".join(line if line.endswith("\n") else line + "\n" for line in difflib.unified_diff(a, b, files[0], files[1], lineterm="")))
        return 1
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            continue

        def span(low: int, high: int) -> str:
            return f"{low + 1}" if high - low == 1 else f"{low}" if high == low else f"{low + 1},{high}"
        c.write(f"{span(i1, i2)}{ {'insert': 'a', 'delete': 'd', 'replace': 'c'}[tag]}{span(j1, j2)}\n" + "".join(f"< {x}\n" for x in a[i1:i2]) + ("---\n" if tag == "replace" else "") + "".join(f"> {x}\n" for x in b[j1:j2]))
    return 1


@utility("less more view zless", "NRSXFeinrsf", "pn", "")
def _less(c: Call, o: Opts, files: List[str]) -> int:
    for _, text in inputs(c, files):
        c.write(text)
    return c.sh.status


class Expr:
    """expr: | & comparisons + - * / % : and match, substr, index, length, as GNU expr reads them."""

    LEVELS = (("|",), ("&",), ("<", "<=", "=", "==", "!=", ">=", ">"), ("+", "-"), ("*", "/", "%"), (":",))

    def __init__(self, words: List[str]):
        self.words, self.at = words, 0

    def take(self) -> str:
        if self.at >= len(self.words):
            raise Usage(f"syntax error: missing argument after ‘{self.words[-1]}’")
        self.at += 1
        return self.words[self.at - 1]

    def level(self, depth: int = 0) -> str:
        if depth == len(self.LEVELS):
            return self.primary()
        left = self.level(depth + 1)
        while self.at < len(self.words) and self.words[self.at] in self.LEVELS[depth]:
            op = self.take()
            left = self.apply(op, left, self.level(depth + 1))
        return left

    def primary(self) -> str:
        word = self.take()
        if word == "(":
            value = self.level()
            if self.words[self.at:self.at + 1] != [")"]:
                raise Usage(f"syntax error: expecting ')' after ‘{self.words[self.at - 1]}’")
            self.at += 1
            return value
        if word == ")":
            raise Usage("syntax error: unexpected ')'")
        if word == "+":
            return self.take()
        if word == "length":
            return str(len(self.level(len(self.LEVELS))))
        if word in ("match", "index", "substr"):
            text, other = self.level(len(self.LEVELS)), self.level(len(self.LEVELS))
            if word == "match":
                return self.apply(":", text, other)
            if word == "index":
                return str(next((i for i, char in enumerate(text, 1) if char in other), 0))
            size = self.level(len(self.LEVELS))
            start, count = (int(n) if re.fullmatch(r"-?\d+", n) else 0 for n in (other, size))
            return text[start - 1:start - 1 + count] if start > 0 and count > 0 else ""
        return word

    def apply(self, op: str, a: str, b: str) -> str:
        numbers = all(re.fullmatch(r"-?\d+", x) for x in (a, b))
        if op == ":":
            match = safe_regex(b).match(a)
            return (match.group(1) or "" if match.re.groups else str(match.end())) if match else "" if "\\(" in b else "0"
        if op in ("|", "&"):
            filled = a.strip("-0") != "" if op == "|" else a.strip("-0") != "" and b.strip("-0") != ""
            return a if filled else (b or "0") if op == "|" else "0"
        if op in self.LEVELS[2]:
            x, y = (int(a), int(b)) if numbers else (a, b)
            return str(int({"<": x < y, "<=": x <= y, "=": x == y, "==": x == y, "!=": x != y, ">=": x >= y, ">": x > y}[op]))
        if not numbers:
            raise Usage("non-integer argument")
        x, y = int(a), int(b)
        if op in "/%" and not y:
            raise Usage("division by zero")
        quotient = abs(x) // abs(y) * (1 if (x < 0) == (y < 0) else -1) if op in "/%" else 0
        return str({"+": x + y, "-": x - y, "*": x * y, "/": quotient, "%": x - quotient * y}[op])


@raw("expr")
def _expr(c: Call) -> int:
    if not c.args:
        return c.fail("missing operand\nTry 'expr --help' for more information.", 2)
    reader = Expr(list(c.args))
    try:
        value = reader.level()
        if reader.at < len(reader.words):
            raise Usage(f"syntax error: unexpected argument ‘{reader.words[reader.at]}’")
    except Usage as problem:
        return c.fail(str(problem), 2)
    c.write(value + "\n")
    return 0 if value not in ("", "0") else 1


# ---------------------------------------------------------------------- bc
class Bc:
    """The part of bc that one-liners use: numbers, variables, + - * / % ^, comparisons, scale, sqrt()."""

    def __init__(self) -> None:
        self.names: Dict[str, Decimal] = {}
        self.scale = 0

    def tokens(self, line: str) -> List[str]:
        return re.findall(r"\d+\.?\d*|\.\d+|[A-Za-z_]\w*|[<>=!]=|[-+*/%^()<>=]", line)

    def run(self, line: str) -> Optional[Decimal]:
        self.rest = self.tokens(line)
        if len(self.rest) > 1 and self.rest[1] == "=" and self.rest[0].isidentifier():
            name = self.rest[0]
            self.rest = self.rest[2:]
            value = self.compare()
            self.names[name] = value
            if name == "scale":
                self.scale = max(0, min(int(value), 200))
            return None
        value = self.compare()
        if self.rest:
            raise ValueError("syntax error")
        return value

    def level(self, inner: Callable[[], Decimal], ops: Tuple[str, ...]) -> Decimal:
        value = inner()
        while self.rest and self.rest[0] in ops:
            op = self.rest.pop(0)
            value = self.apply(op, value, inner())
        return value

    def compare(self) -> Decimal:
        return self.level(lambda: self.level(lambda: self.level(self.power, ("*", "/", "%")), ("+", "-")), ("<", ">", "<=", ">=", "==", "!="))

    def power(self) -> Decimal:
        value = self.atom()
        if self.rest and self.rest[0] == "^":
            self.rest.pop(0)
            exponent = int(self.power())
            if abs(exponent) > 4000:
                raise BudgetExceeded
            return self.cut(value ** exponent) if exponent < 0 else value ** exponent
        return value

    def atom(self) -> Decimal:
        if not self.rest:
            raise ValueError("syntax error")
        token = self.rest.pop(0)
        if token == "-":
            return -self.power()
        if token == "(":
            value = self.compare()
            if not self.rest or self.rest.pop(0) != ")":
                raise ValueError("syntax error")
            return value
        if re.match(r"[\d.]", token):
            return Decimal(token)
        if token == "sqrt" and self.rest[:1] == ["("]:
            return self.cut(self.atom().sqrt())
        if token.isidentifier():
            return Decimal(self.scale) if token == "scale" else self.names.get(token, Decimal(0))
        raise ValueError("syntax error")

    def cut(self, value: Decimal) -> Decimal:
        return value.quantize(Decimal(1).scaleb(-self.scale), rounding=ROUND_DOWN)

    def apply(self, op: str, a: Decimal, b: Decimal) -> Decimal:
        if op in "+-*":
            return a + b if op == "+" else a - b if op == "-" else a * b
        if op in "/%":
            if not b:
                raise ZeroDivisionError
            quotient = self.cut(a / b)
            return quotient if op == "/" else a - quotient * b
        return Decimal(int({"<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b, "==": a == b, "!=": a != b}[op]))


@raw("bc")
def _bc(c: Call) -> int:
    if "--version" in c.args or "-v" in c.args:
        c.write("bc 1.07.1\nCopyright 1991-1994, 1997, 1998, 2000, 2004, 2006, 2008, 2012-2017 Free Software Foundation, Inc.\n")
        return 0
    files = [a for a in c.args if not a.startswith("-")]
    machine = Bc()
    if any(a.startswith("-") and "l" in a for a in c.args):
        machine.scale = 20
    with localcontext() as context:
        context.prec = 1400
        for number, line in enumerate(split_lines("".join(read_input(c, f) for f in files) if files else "" if c.io.stdin.is_tty else c.io.stdin.read()), 1):
            for part in line.split("#")[0].split(";"):
                if part.strip() in ("quit", "exit", ""):
                    continue
                try:
                    value = machine.run(part)
                except ZeroDivisionError:
                    c.error("Runtime error (func=(main), adr=5): Divide by zero\n")
                    continue
                except (ValueError, ArithmeticError):
                    c.error(f"(standard_in) {number}: syntax error\n")
                    continue
                if value is not None:
                    text = f"{value:f}"
                    c.write((re.sub(r"^(-?)0\.", r"\1.", text) if value else "0") + "\n")
    return 0
