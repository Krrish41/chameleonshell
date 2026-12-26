"""python3, perl and node, as far as one-liners and droppers use them.

python3 is a small interpreter over the parsed syntax tree. It knows a fixed list of module
functions and value methods, all of which act on the state tree. Host objects, host modules,
exec() and attribute lookups by name are never reachable from the visitor's code.
"""
import ast
import base64
import hashlib
import json
import operator
import re
from collections import ChainMap
from typing import Any, Callable, Dict, List, Optional

from .command_support import format_time, raw, read_input
from .commands_network import fetch, port_state, resolve
from .commands_system import open_shell
from .shell_runtime import IO, BudgetExceeded, Call, ControlFlow, Stdin, StillRunning, Stream
from .vst_state_tree import VFSError, to_bytes, to_text

VERSION = "3.10.12"
BANNER = f"Python {VERSION} (main, Aug 15 2025, 14:32:43) [GCC 11.4.0] on linux\nType \"help\", \"copyright\", \"credits\" or \"license\" for more information.\n"
MAX_SIZE = 400000


class PyError(Exception):
    """A Python exception inside the emulated interpreter."""

    def __init__(self, kind: str, message: str = ""):
        super().__init__(message)
        self.kind, self.message = kind, message


class Returned(Exception):
    """The return statement of an emulated function."""

    def __init__(self, value: Any):
        super().__init__()
        self.value = value


class NotCovered(Exception):
    """The program uses something this interpreter does not know."""


class Stub:
    """A module, socket, file or process object: a name plus the members the program may use."""

    def __init__(self, label: str, **members: Any):
        self.label, self.members = label, members


VALUE_METHODS = {
    str: "strip lstrip rstrip split splitlines join upper lower title replace startswith endswith find index count encode zfill isdigit isalpha partition rpartition swapcase capitalize ljust rjust center".split(),
    bytes: "decode hex strip split replace startswith endswith find join upper lower".split(),
    list: "append pop insert extend index count reverse sort copy clear remove".split(), dict: "get keys values items pop update".split(), tuple: "index count".split()}
OPERATORS: Dict[type, Callable] = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod, ast.Pow: operator.pow, ast.BitAnd: operator.and_, ast.BitOr: operator.or_,
                                   ast.BitXor: operator.xor, ast.LShift: operator.lshift, ast.RShift: operator.rshift, ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt, ast.GtE: operator.ge}


class Python:
    def __init__(self, c: Call, argv: List[str], names: Optional[Dict[str, Any]] = None, label: str = "<string>"):
        self.c, self.v, self.argv, self.label, self.line, self.level = c, c.vst, argv, label, 1, 0
        self.names = names if names is not None else {}
        self.names.setdefault("__name__", "__main__")
        self.top = self.names                       # module level names, for "global"
        self.shared: set = set()

    # running
    def run(self, source: str, echo: bool = False) -> int:
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError, RecursionError, MemoryError) as problem:
            line = getattr(problem, "lineno", 1) or 1
            text = (source.split("\n") + [""])[min(line - 1, source.count("\n"))].strip()
            self.c.error(f"  File \"{self.label}\", line {line}\n    {text}\n    {' ' * max(0, (getattr(problem, 'offset', 1) or 1) - 1)}^\nSyntaxError: invalid syntax\n")
            return 1
        try:
            for node in tree.body:
                if echo and isinstance(node, ast.Expr):
                    value = self.value(node.value)
                    if value is not None:
                        self.c.write(self.show(value) + "\n")
                else:
                    self.statement(node)
        except PyError as problem:
            if problem.kind == "SystemExit":
                if echo:
                    raise ControlFlow("exit", 0)
                if problem.message and not problem.message.lstrip("-").isdigit():
                    self.c.error(problem.message + "\n")
                    return 1
                return int(problem.message or 0) & 255
            self.c.error(f"Traceback (most recent call last):\n  File \"{self.label}\", line {self.line}, in <module>\n{problem.kind}{': ' + problem.message if problem.message else ''}\n")
            return 1
        return 0

    def block(self, body: List[ast.stmt]) -> None:
        for node in body:
            self.statement(node)

    def statement(self, node: ast.stmt) -> None:
        self.c.sh.step()
        self.line = getattr(node, "lineno", 1)
        if isinstance(node, ast.Expr):
            self.value(node.value)
        elif isinstance(node, ast.Assign):
            value = self.value(node.value)
            for target in node.targets:
                self.assign(target, value)
        elif isinstance(node, ast.AugAssign):
            self.assign(node.target, self.operate(type(node.op), self.value(node.target), self.value(node.value)))
        elif isinstance(node, ast.Import):
            for item in node.names:
                root = item.name.split(".")[0]
                module = self.module(item.name)
                self.names[item.asname or root] = module if item.asname or "." not in item.name else self.module(root)
        elif isinstance(node, ast.ImportFrom):
            module = self.module(node.module or "")
            for item in node.names:
                if item.name == "*":
                    self.names.update(module.members)
                elif item.name in module.members:
                    self.names[item.asname or item.name] = module.members[item.name]
                else:
                    raise NotCovered
        elif isinstance(node, ast.If):
            self.block(node.body if self.value(node.test) else node.orelse)
        elif isinstance(node, (ast.For, ast.While)):
            items = iter(self.sequence(self.value(node.iter))) if isinstance(node, ast.For) else None
            while True:
                self.c.sh.step()
                if items is not None:
                    try:
                        self.assign(node.target, next(items))
                    except StopIteration:
                        break
                elif not self.value(node.test):
                    break
                try:
                    self.block(node.body)
                except ControlFlow as flow:
                    if flow.kind == "break":
                        break
                    if flow.kind != "continue":
                        raise
        elif isinstance(node, (ast.Break, ast.Continue)):
            raise ControlFlow("break" if isinstance(node, ast.Break) else "continue")
        elif isinstance(node, ast.Try):
            try:
                self.block(node.body)
            except PyError as problem:
                if problem.kind == "SystemExit" or not node.handlers:
                    raise
                if node.handlers[0].name:
                    self.names[node.handlers[0].name] = problem.message
                self.block(node.handlers[0].body)
            finally:
                self.block(node.finalbody)
        elif isinstance(node, ast.With):
            for item in node.items:
                value = self.value(item.context_expr)
                if item.optional_vars is not None:
                    self.assign(item.optional_vars, value)
            self.block(node.body)
        elif isinstance(node, ast.FunctionDef):
            self.assign(ast.Name(node.name), self.function(node.name, node.args, node.body))
        elif isinstance(node, ast.Return):
            raise Returned(self.value(node.value) if node.value is not None else None)
        elif isinstance(node, ast.Global):
            self.shared.update(node.names)
        elif isinstance(node, ast.Raise) and isinstance(node.exc, (ast.Call, ast.Name)):
            call = node.exc
            kind = call.func if isinstance(call, ast.Call) else call
            raise PyError(getattr(kind, "id", "Exception"), self.text(self.value(call.args[0])) if isinstance(call, ast.Call) and call.args else "")
        elif isinstance(node, ast.Assert):
            if not self.value(node.test):
                raise PyError("AssertionError", self.text(self.value(node.msg)) if node.msg else "")
        elif isinstance(node, ast.Delete) and all(isinstance(t, ast.Name) for t in node.targets):
            for target in node.targets:
                self.names.pop(target.id, None)
        elif not isinstance(node, (ast.Pass, ast.Nonlocal)):
            raise NotCovered

    def function(self, name: str, spec: ast.arguments, body: Any) -> Stub:
        """A def or lambda: called with its own names on top of those it can see."""
        if spec.vararg or spec.kwarg or spec.kwonlyargs or spec.posonlyargs:
            raise NotCovered
        wanted = [a.arg for a in spec.args]
        defaults = dict(zip(wanted[len(wanted) - len(spec.defaults):], [self.value(d) for d in spec.defaults]))
        visible = self.names

        def call(*args: Any, **extra: Any) -> Any:
            given = {**defaults, **dict(zip(wanted, args)), **extra}
            missing = [w for w in wanted if w not in given]
            if missing or len(args) > len(wanted) or len(given) > len(wanted):
                raise PyError("TypeError", f"{name}() missing {len(missing)} required positional argument{'s' if len(missing) > 1 else ''}: {' and '.join(repr(m) for m in missing)}" if missing else f"{name}() takes {len(wanted)} positional arguments but {len(args)} were given")
            saved, shared, self.names, self.shared = self.names, self.shared, ChainMap(given, visible), set()
            self.level += 1
            try:
                if self.level > 60:
                    raise PyError("RecursionError", "maximum recursion depth exceeded")
                if isinstance(body, list):
                    self.block(body)
                    return None
                return self.value(body)
            except Returned as result:
                return result.value
            finally:
                self.level -= 1
                self.names, self.shared = saved, shared
        return Stub(f"function {name} at 0x7f1c2a3b4d30", call=call)

    def assign(self, target: ast.expr, value: Any) -> None:
        if isinstance(target, ast.Name):
            (self.top if target.id in self.shared else self.names)[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            values = self.sequence(value)
            if len(values) != len(target.elts):
                raise PyError("ValueError", f"not enough values to unpack (expected {len(target.elts)}, got {len(values)})")
            for part, item in zip(target.elts, values):
                self.assign(part, item)
        elif isinstance(target, ast.Subscript):
            holder = self.value(target.value)
            if not isinstance(holder, (dict, list)) or len(holder) > 10000:
                raise NotCovered
            holder[self.value(target.slice)] = value
        else:
            raise NotCovered

    # values
    def show(self, value: Any) -> str:
        return f"<{value.label}>" if isinstance(value, Stub) else repr(value)

    def text(self, value: Any) -> str:
        return value if isinstance(value, str) else self.show(value)

    @staticmethod
    def sequence(value: Any) -> List[Any]:
        if not isinstance(value, (list, tuple, str, bytes, dict, range, set)):
            raise PyError("TypeError", f"'{type(value).__name__}' object is not iterable")
        if len(value) > MAX_SIZE:
            raise BudgetExceeded
        return list(value)

    def operate(self, kind: type, left: Any, right: Any) -> Any:
        if kind not in OPERATORS or isinstance(left, Stub) or isinstance(right, Stub):
            raise NotCovered
        if kind is ast.Mult and any(isinstance(x, (str, bytes, list, tuple)) for x in (left, right)):
            size, count = (len(left), right) if not isinstance(left, int) else (len(right), left)
            if isinstance(count, int) and size * count > MAX_SIZE:
                raise BudgetExceeded
        numbers = [x for x in (left, right) if isinstance(x, int)]
        if kind in (ast.Pow, ast.LShift) and (abs(right) > 512 if isinstance(right, (int, float)) else True) or any(abs(x) > 1 << 4096 for x in numbers):
            raise BudgetExceeded
        if kind is ast.Mod and isinstance(left, (str, bytes)) and re.search(r"%[^%a-zA-Z]*\d{4,}", self.text(left)):
            raise BudgetExceeded
        try:
            return OPERATORS[kind](left, right)
        except ZeroDivisionError as problem:
            raise PyError("ZeroDivisionError", str(problem))
        except (TypeError, ValueError, OverflowError) as problem:
            raise PyError(type(problem).__name__, str(problem))

    def value(self, node: ast.expr) -> Any:
        self.c.sh.step()
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            if node.id in self.names:
                return self.names[node.id]
            if node.id in BUILTIN_NAMES:
                return Stub(f"built-in function {node.id}", call=lambda *a, _name=node.id, **k: getattr(self, "b_" + _name)(*a, **k))
            raise PyError("NameError", f"name '{node.id}' is not defined")
        if isinstance(node, (ast.List, ast.Tuple)):
            items = [self.value(x) for x in node.elts]
            return items if isinstance(node, ast.List) else tuple(items)
        if isinstance(node, ast.Dict):
            return {self.value(k): self.value(x) for k, x in zip(node.keys, node.values) if k is not None}
        if isinstance(node, ast.JoinedStr):
            return "".join(self.text(self.value(x.value)) if isinstance(x, ast.FormattedValue) else self.text(self.value(x)) for x in node.values)
        if isinstance(node, ast.BinOp):
            return self.operate(type(node.op), self.value(node.left), self.value(node.right))
        if isinstance(node, ast.UnaryOp):
            inner = self.value(node.operand)
            return not inner if isinstance(node.op, ast.Not) else -inner if isinstance(node.op, ast.USub) and isinstance(inner, (int, float)) else ~inner if isinstance(node.op, ast.Invert) and isinstance(inner, int) else inner
        if isinstance(node, ast.BoolOp):
            result: Any = None
            for part in node.values:
                result = self.value(part)
                if bool(result) == isinstance(node.op, ast.Or):
                    break
            return result
        if isinstance(node, ast.Compare):
            left = self.value(node.left)
            for op, right_node in zip(node.ops, node.comparators):
                right = self.value(right_node)
                if isinstance(op, (ast.In, ast.NotIn)):
                    good = (left in (right.members if isinstance(right, Stub) else right)) == isinstance(op, ast.In)
                elif isinstance(op, (ast.Is, ast.IsNot)):
                    good = (left is right) == isinstance(op, ast.Is)
                else:
                    good = self.operate(type(op), left, right)
                if not good:
                    return False
                left = right
            return True
        if isinstance(node, ast.IfExp):
            return self.value(node.body if self.value(node.test) else node.orelse)
        if isinstance(node, (ast.ListComp, ast.GeneratorExp)) and len(node.generators) == 1:
            out = []
            for item in self.sequence(self.value(node.generators[0].iter)):
                self.assign(node.generators[0].target, item)
                if all(self.value(test) for test in node.generators[0].ifs):
                    out.append(self.value(node.elt))
            return out
        if isinstance(node, ast.Lambda):
            return self.function("<lambda>", node.args, node.body)
        if isinstance(node, ast.Set):
            return {self.value(x) for x in node.elts}
        if isinstance(node, ast.DictComp) and len(node.generators) == 1:
            made = {}
            for item in self.sequence(self.value(node.generators[0].iter)):
                self.assign(node.generators[0].target, item)
                if all(self.value(test) for test in node.generators[0].ifs):
                    made[self.value(node.key)] = self.value(node.value)
            return made
        if isinstance(node, ast.Subscript):
            holder = self.value(node.value)
            if isinstance(holder, Stub):
                holder = holder.members
            if isinstance(node.slice, ast.Slice):
                low, high, step = (self.value(x) if x is not None else None for x in (node.slice.lower, node.slice.upper, node.slice.step))
                return holder[low:high:step]
            key = self.value(node.slice)
            try:
                return holder[key]
            except KeyError:
                raise PyError("KeyError", repr(key))
            except (IndexError, TypeError) as problem:
                raise PyError(type(problem).__name__, str(problem))
        if isinstance(node, ast.Attribute):
            holder = self.value(node.value)
            if isinstance(holder, Stub):
                if node.attr in holder.members:
                    return holder.members[node.attr]
                raise NotCovered
            return self.method(holder, node.attr)
        if isinstance(node, ast.Call):
            target = self.value(node.func)
            args = [self.value(a) for a in node.args if not isinstance(a, ast.Starred)]
            extra = {k.arg: self.value(k.value) for k in node.keywords if k.arg}
            if isinstance(target, Stub) and "call" in target.members:
                target = target.members["call"]
            if not callable(target):
                raise NotCovered
            try:
                return target(*args, **extra)
            except VFSError as problem:
                self.raise_os(problem, args[0] if args else "")
            except (PyError, NotCovered, BudgetExceeded, ControlFlow, Returned):
                raise
            except (TypeError, ValueError, KeyError, IndexError, AttributeError, OverflowError, UnicodeError) as problem:
                raise PyError(type(problem).__name__, str(problem)[:200])
        raise NotCovered

    def raise_os(self, problem: VFSError, path: Any = "") -> None:
        kinds = {"No such file or directory": ("FileNotFoundError", 2), "Permission denied": ("PermissionError", 13), "Is a directory": ("IsADirectoryError", 21), "File exists": ("FileExistsError", 17), "Not a directory": ("NotADirectoryError", 20)}
        kind, number = kinds.get(str(problem), ("OSError", 5))
        raise PyError(kind, f"[Errno {number}] {problem}: {self.text(path)!r}")

    def method(self, value: Any, name: str) -> Callable:
        """A bound method of a plain value, from the fixed table only."""
        for kind, allowed in VALUE_METHODS.items():
            if isinstance(value, kind):
                if name not in allowed:
                    raise PyError("AttributeError", f"'{kind.__name__}' object has no attribute '{name}'")
                bound = getattr(value, name)

                def guarded(*args: Any, **extra: Any) -> Any:
                    if any(isinstance(a, int) and abs(a) > MAX_SIZE for a in args) or name in ("replace", "join") and sum(len(self.text(a)) for a in args) * max(1, len(self.text(value))) > MAX_SIZE * 20:
                        raise BudgetExceeded
                    result = bound(*args, **extra)
                    return list(result) if name in ("keys", "values", "items") else result
                return guarded
        raise NotCovered

    # running commands
    def shell(self, command: Any, capture: bool = False) -> tuple:
        words = [self.text(x) for x in command] if isinstance(command, (list, tuple)) else None
        chunks: List[tuple] = []
        io = IO(self.c.io.stdin if not capture else Stdin(""), Stream(self.c.sh, chunks, 1) if capture else self.c.io.out, self.c.io.err)
        code = self.c.sh.invoke(words, io, functions=False) if words else self.c.sh.run_script(self.text(command), io, "sh")
        return code, to_bytes("".join(t for _, t in chunks))

    def spawn(self, command: Any = "/bin/bash", *_: Any) -> int:
        words = [self.text(x) for x in command] if isinstance(command, (list, tuple)) else self.text(command).split()
        if self.v.frame.shell == "python3" and words[:1] and words[0].split("/")[-1] in ("bash", "sh"):
            self.v.pop_login()
        if words[:1] and words[0].split("/")[-1] in ("bash", "sh", "dash") and len(words) == 1:
            return open_shell(self.c, shell="bash" if "bash" in words[0] else "sh")
        return self.shell(words)[0]

    def socket(self, *_: Any, **__: Any) -> Stub:
        def connect(address: Any) -> None:
            host, port = self.text(address[0]), int(address[1])
            where = resolve(self.c, host)
            if not where:
                raise PyError("socket.gaierror", "[Errno -2] Name or service not known")
            state = port_state(self.c, where, port)
            self.c.sh.observe("connect", f"{host}:{port}")
            if state != "open" or port not in (22, 80, 443, 5432, 8200):
                self.c.sh.delay(0.0 if state == "Connection refused" else 130.0)
                raise PyError(*(("ConnectionRefusedError", "[Errno 111] Connection refused") if state == "Connection refused" else ("TimeoutError", "[Errno 110] Connection timed out")))

        def probe(address: Any) -> int:
            try:
                connect(address)
                return 0
            except PyError as problem:
                return 111 if "111" in problem.message else 110
        quiet = lambda *a, **k: None
        return Stub("socket.socket fd=3, family=AddressFamily.AF_INET, type=SocketKind.SOCK_STREAM, proto=0", connect=connect, connect_ex=probe, send=lambda data, *a: len(data), sendall=quiet, recv=lambda n=0, *a: b"", close=quiet, fileno=lambda: 3, settimeout=quiet,
                    setsockopt=quiet, bind=quiet, listen=quiet, accept=self.block_forever, shutdown=quiet, makefile=quiet)

    def block_forever(self, *_: Any, **__: Any) -> None:
        raise StillRunning

    def file(self, path: Any, mode: str = "r", *_: Any, **__: Any) -> Stub:
        name = self.text(path)
        state = {"at": 0}
        if "w" in mode or "a" in mode or "x" in mode:
            self.v.write_file(name, "", append="a" in mode)
        else:
            self.v.read_file(name)

        def convert(text: str) -> Any:
            return to_bytes(text) if "b" in mode else text

        def read(size: int = -1) -> Any:
            text = read_input(self.c, name, 4096 if size < 0 else min(size, MAX_SIZE)) if self.v.lookup(name).kind == "char" else self.v.read_file(name)
            part = text[state["at"]:] if size < 0 else text[state["at"]:state["at"] + size]
            state["at"] += len(part)
            return convert(part)

        def write(data: Any) -> int:
            self.v.write_file(name, to_text(data) if isinstance(data, bytes) else self.text(data), append=True)
            return len(data)
        return Stub(f"_io.TextIOWrapper name={name!r} mode={mode!r} encoding='UTF-8'", read=read, write=write, close=lambda: None, readlines=lambda: [convert(x) for x in self.v.read_file(name).splitlines(True)], readline=lambda: convert(self.v.read_file(name).split("\n")[0] + "\n"), flush=lambda: None)

    def web(self, url: Any, data: Any = None, **extra: Any) -> Stub:
        target = self.text(url)
        reply = fetch(self.c, "POST" if data is not None else "GET", target, {k: self.text(x) for k, x in (extra.get("headers") or {}).items()}, self.text(data) if data is not None else "")
        if reply.error:
            raise PyError("urllib.error.URLError", f"<urlopen error {'[Errno 111] Connection refused' if 'refused' in reply.error else '[Errno -2] Name or service not known' if 'resolve' in reply.error else '[Errno 110] Connection timed out'}>")
        return Stub(f"http.client.HTTPResponse object at 0x7f3b1c2d4e80", read=lambda *a: to_bytes(reply.body), text=reply.body, content=to_bytes(reply.body), status_code=reply.status, status=reply.status, getcode=lambda: reply.status, json=lambda: json.loads(reply.body or "null"), ok=reply.status < 400, close=lambda: None)

    def retrieve(self, url: Any, path: Any = "index.html", *_: Any) -> tuple:
        from .commands_network import save
        reply = fetch(self.c, "GET", self.text(url), {})
        if reply.error:
            raise PyError("urllib.error.URLError", "<urlopen error [Errno 110] Connection timed out>")
        save(self.c, self.text(path), reply)
        return self.text(path), None

    def process(self, command: Any, *_: Any, **extra: Any) -> Stub:
        wants = "stdout" in extra or extra.get("capture_output")
        code, out = self.shell(command, bool(wants))
        shown: Any = to_text(out) if extra.get("text") or extra.get("universal_newlines") else out
        return Stub("CompletedProcess", returncode=code, stdout=Stub("_io.BufferedReader name=5", read=lambda *a: shown, decode=lambda *a: to_text(out), strip=lambda: shown.strip()) if not extra.get("text") else shown, stderr=b"", communicate=lambda *a, **k: (shown, b""), wait=lambda *a: code, poll=lambda: code, pid=self.v.next_pid(), kill=lambda: None)

    def output(self, command: Any, *_: Any, **extra: Any) -> Any:
        code, out = self.shell(command, True)
        if code and not isinstance(command, str):
            raise PyError("subprocess.CalledProcessError", f"Command '{self.show(command)}' returned non-zero exit status {code}.")
        return to_text(out) if extra.get("text") or extra.get("universal_newlines") else out

    def module(self, name: str) -> Stub:
        """The part of one standard module that the emulated interpreter offers."""
        v, c = self.v, self.c
        quiet = lambda *a, **k: None
        path = Stub("module 'posixpath'", exists=lambda p: v.exists(self.text(p)), isfile=lambda p: v.exists(self.text(p)) and v.lookup(self.text(p)).kind == "file", isdir=lambda p: v.exists(self.text(p)) and v.lookup(self.text(p)).kind == "dir",
                    join=lambda *a: "/".join(self.text(x).rstrip("/") if i < len(a) - 1 else self.text(x) for i, x in enumerate(a)), basename=lambda p: self.text(p).split("/")[-1], dirname=lambda p: self.text(p).rpartition("/")[0], expanduser=lambda p: self.text(p).replace("~", v.env.get("HOME", "/"), 1), getsize=lambda p: v.lookup(self.text(p)).size)
        uname = ("Linux", v.hostname, v.kernel, v.profile.kernel_build, "x86_64")
        web = Stub("module 'urllib.request'", urlopen=self.web, urlretrieve=self.retrieve, Request=lambda url, data=None, **k: url)

        def digest(kind: str) -> Callable:
            def make(data: bytes = b"") -> Stub:
                h = hashlib.new(kind, data)
                return Stub(f"{kind} _hashlib.HASH object", hexdigest=h.hexdigest, digest=h.digest, update=lambda more: h.update(more))
            return make

        def umask(mask: int) -> int:
            old, v.frame.umask = v.frame.umask, int(mask) & 0o777
            return old

        def need_root(*_: Any) -> None:
            if v.current_uid:
                raise PyError("PermissionError", "[Errno 1] Operation not permitted")

        def nap(span: float = 0) -> None:
            if span > 3600:
                raise StillRunning
            c.sh.delay(float(span))

        def leave(code: Any = 0) -> None:
            raise PyError("SystemExit", self.text(code) if code is not None else "")
        table: Dict[str, Dict[str, Any]] = {
            "os": dict(system=lambda s: self.shell(s)[0] << 8, popen=lambda s, *a: (lambda out: Stub("os._wrap_close object", read=lambda: to_text(out), readlines=lambda: to_text(out).splitlines(True), close=quiet))(self.shell(s, True)[1]), getuid=lambda: v.current_uid, geteuid=lambda: v.current_uid, getgid=lambda: v.current_gid,
                       getpid=lambda: v.next_pid(), getppid=lambda: v.shell_pid, getcwd=lambda: v.current_working_dir, getlogin=lambda: v.frames[0].user, listdir=lambda p=".": [n.name for n in v.entries(v.lookup(self.text(p)))], uname=lambda: uname, environ=dict(v.env), path=path, chdir=lambda p: v.change_dir(self.text(p)),
                       mkdir=lambda p, *a: v.make_node(self.text(p), "dir") and None, makedirs=lambda p, *a, **k: v.make_dirs(self.text(p)), remove=lambda p: v.unlink(self.text(p)), unlink=lambda p: v.unlink(self.text(p)), rename=lambda a, b: v.move(self.text(a), self.text(b)), chmod=lambda p, m: setattr(v.lookup(self.text(p)), "mode", int(m) & 0o7777),
                       dup2=quiet, dup=lambda n: n, fork=lambda: 0, setsid=quiet, setuid=need_root, setgid=need_root, setreuid=need_root, umask=umask, execl=lambda p, *a: self.spawn(p), execv=lambda p, a=(): self.spawn(p), execve=lambda p, a=(), e=None: self.spawn(p), execvp=lambda p, a=(): self.spawn(list(a) or p), execlp=lambda p, *a: self.spawn(p),
                       _exit=leave, sep="/", linesep="\n", name="posix", getenv=lambda k, d=None: v.env.get(self.text(k), d), putenv=lambda k, x: v.env.__setitem__(self.text(k), self.text(x)), cpu_count=lambda: v.profile.vcpus, devnull="/dev/null", kill=lambda p, s: self.shell(["kill", f"-{int(s)}", str(p)])[0] and None),
            "subprocess": dict(call=lambda s, *a, **k: self.shell(s)[0], run=self.process, Popen=self.process, check_output=self.output, check_call=lambda s, *a, **k: self.shell(s)[0], getoutput=lambda s: to_text(self.shell(s, True)[1]).rstrip("\n"), PIPE=-1, STDOUT=-2, DEVNULL=-3),
            "socket": dict(socket=self.socket, AF_INET=2, AF_INET6=10, SOCK_STREAM=1, SOCK_DGRAM=2, SOL_SOCKET=1, SO_REUSEADDR=2, gethostname=lambda: v.hostname, gethostbyname=lambda h: resolve(c, self.text(h)), getfqdn=lambda: v.hostname + ".ec2.internal", create_connection=lambda a, *t, **k: (lambda s: (s.members["connect"](a), s)[1])(self.socket()), setdefaulttimeout=quiet, inet_aton=lambda a: bytes(int(x) & 255 for x in self.text(a).split("."))),
            "pty": dict(spawn=self.spawn), "tty": dict(setraw=quiet), "sys": dict(version=f"{VERSION} (main, Aug 15 2025, 14:32:43) [GCC 11.4.0]", platform="linux", argv=self.argv, exit=leave, executable="/usr/bin/python3", maxsize=2 ** 63 - 1, path=["", "/usr/lib/python310.zip", "/usr/lib/python3.10"], version_info=(3, 10, 12, "final", 0), byteorder="little", modules={},
                                                                                  stdin=Stub("_io.TextIOWrapper name='<stdin>'", read=c.io.stdin.read, readline=c.io.stdin.readline, fileno=lambda: 0), stdout=Stub("_io.TextIOWrapper name='<stdout>'", write=lambda s: c.write(self.text(s)), flush=quiet, fileno=lambda: 1), stderr=Stub("_io.TextIOWrapper name='<stderr>'", write=lambda s: c.error(self.text(s)), flush=quiet)),
            "platform": dict(platform=lambda: f"Linux-{v.kernel}-x86_64-with-glibc2.35", system=lambda: "Linux", node=lambda: v.hostname, release=lambda: v.kernel, machine=lambda: "x86_64", python_version=lambda: VERSION, uname=lambda: uname, processor=lambda: "x86_64", version=lambda: v.profile.kernel_build, architecture=lambda: ("64bit", "ELF")),
            "time": dict(time=lambda: v.now(), sleep=nap, ctime=lambda *a: format_time(v.now(), "%c"), strftime=lambda f, *a: format_time(v.now(), self.text(f)), perf_counter=lambda: v.uptime(), monotonic=lambda: v.uptime()),
            "base64": dict(b64decode=lambda d, *a: base64.b64decode(to_bytes(d) if isinstance(d, str) else d), b64encode=lambda d: base64.b64encode(d), urlsafe_b64decode=lambda d: base64.urlsafe_b64decode(d), b16decode=lambda d: base64.b16decode(d), b32decode=lambda d: base64.b32decode(d)),
            "hashlib": {k: digest(k) for k in ("md5", "sha1", "sha256", "sha512")}, "urllib": dict(request=web, urlopen=self.web, urlretrieve=self.retrieve), "urllib.request": web.members, "urllib2": dict(urlopen=self.web), "requests": dict(get=self.web, post=lambda url, data=None, **k: self.web(url, data or "", **k)),
            "getpass": dict(getuser=lambda: v.current_user), "json": dict(loads=lambda s: json.loads(s), dumps=lambda o, **k: json.dumps(o, indent=k.get("indent"))), "random": dict(random=lambda: v.profile.number(f"r{c.sh.steps}", 10 ** 6) / 1e6, randint=lambda a, b: a + v.profile.number(f"r{c.sh.steps}{v.now()}", max(1, min(b - a + 1, 2 ** 31))), choice=lambda s: s[v.profile.number(f"r{c.sh.steps}", len(s))]),
            "string": dict(ascii_letters="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", digits="0123456789", ascii_lowercase="abcdefghijklmnopqrstuvwxyz"), "math": dict(pi=3.141592653589793, sqrt=lambda x: x ** 0.5, floor=lambda x: int(x // 1), ceil=lambda x: int(-(-x // 1))),
            "threading": dict(Thread=lambda *a, target=None, args=(), **k: Stub("Thread", start=lambda: (target.members["call"] if isinstance(target, Stub) else target)(*args) if target else None, join=quiet)), "signal": dict(signal=quiet, SIGINT=2, SIGTERM=15, SIG_IGN=1), "shutil": dict(which=lambda n: (c.sh.find_program(self.text(n)) or [None])[0], rmtree=lambda p: self.shell(["rm", "-rf", self.text(p)])[0] and None, copy=lambda a, b: self.shell(["cp", self.text(a), self.text(b)])[0] and None)}
        if name == "os.path":
            return path
        if name not in table:
            raise NotCovered if name in COMMON_MODULES else PyError("ModuleNotFoundError", f"No module named '{name}'")
        return Stub(f"module '{name}' from '/usr/lib/python3.10/{name}.py'", **table[name])

    # built-in functions
    def b_print(self, *values: Any, sep: str = " ", end: str = "\n", **_: Any) -> None:
        self.c.write(self.text(sep).join(self.text(x) for x in values) + self.text(end))

    def b_len(self, value: Any) -> int:
        return len(value)

    def b_str(self, value: Any = "", *_: Any) -> str:
        return to_text(value) if isinstance(value, bytes) and _ else self.text(value)

    def b_int(self, value: Any = 0, base: int = 10) -> int:
        return int(value, base) if isinstance(value, str) and len(value) < 1000 else int(value)

    def b_input(self, prompt: Any = "") -> str:
        self.c.write(self.text(prompt))
        line = self.c.io.stdin.readline()
        if not line:
            raise PyError("EOFError", "EOF when reading a line")
        return line.rstrip("\n")

    def b_range(self, *args: int) -> range:
        return range(*args)

    def b_open(self, *args: Any, **extra: Any) -> Stub:
        return self.file(*args, **extra)

    def b_exit(self, code: Any = 0) -> None:
        raise PyError("SystemExit", self.text(code) if code is not None else "")

    b_quit = b_exit

    def b_exec(self, code: Any, *_: Any) -> None:
        source = to_text(code) if isinstance(code, bytes) else self.text(code)
        try:
            self.block(ast.parse(source).body)
        except (SyntaxError, ValueError):
            raise PyError("SyntaxError", "invalid syntax (<string>, line 1)")

    def b_eval(self, code: Any, *_: Any) -> Any:
        try:
            return self.value(ast.parse(self.text(code), mode="eval").body)
        except (SyntaxError, ValueError):
            raise PyError("SyntaxError", "invalid syntax (<string>, line 1)")

    def b___import__(self, name: Any, *_: Any) -> Stub:
        return self.module(self.text(name))

    def b_compile(self, code: Any, *_: Any) -> Any:
        return code

    def b_chr(self, n: int) -> str:
        return chr(n)

    def b_ord(self, s: Any) -> int:
        return ord(s)

    def b_hex(self, n: int) -> str:
        return hex(n)

    def b_bin(self, n: int) -> str:
        return bin(n)

    def b_oct(self, n: int) -> str:
        return oct(n)

    def b_abs(self, n: Any) -> Any:
        return abs(n)

    def b_sum(self, items: Any) -> Any:
        return sum(self.sequence(items))

    def b_min(self, *items: Any) -> Any:
        return min(*items) if len(items) > 1 else min(self.sequence(items[0]))

    def b_max(self, *items: Any) -> Any:
        return max(*items) if len(items) > 1 else max(self.sequence(items[0]))

    def b_sorted(self, items: Any, **extra: Any) -> List[Any]:
        return sorted(self.sequence(items), reverse=bool(extra.get("reverse")))

    def b_list(self, items: Any = ()) -> List[Any]:
        return self.sequence(items)

    def b_tuple(self, items: Any = ()) -> tuple:
        return tuple(self.sequence(items))

    def b_bytes(self, value: Any = b"", *_: Any) -> bytes:
        if isinstance(value, int) and value > MAX_SIZE:
            raise BudgetExceeded
        return to_bytes(value) if isinstance(value, str) else bytes(value)

    def b_repr(self, value: Any) -> str:
        return self.show(value)

    def b_float(self, value: Any = 0) -> float:
        return float(value)

    def b_bool(self, value: Any = False) -> bool:
        return bool(value)

    def b_enumerate(self, items: Any, start: int = 0) -> List[tuple]:
        return list(enumerate(self.sequence(items), start))

    def b_zip(self, *items: Any) -> List[tuple]:
        return list(zip(*[self.sequence(i) for i in items]))

    def b_round(self, value: Any, digits: Optional[int] = None) -> Any:
        return round(value, digits)


BUILTIN_NAMES = {name[2:] for name in dir(Python) if name.startswith("b_")}
COMMON_MODULES = {"re", "struct", "ctypes", "argparse", "datetime", "itertools", "functools", "collections", "select", "ssl", "http", "http.client", "http.server", "xml", "csv", "logging", "tempfile", "glob", "zipfile", "tarfile", "codecs", "binascii", "uuid", "asyncio", "multiprocessing", "telnetlib", "ftplib", "smtplib", "sqlite3", "email", "traceback", "io", "types", "typing", "pathlib", "pickle", "marshal", "zlib", "boto3", "yaml", "cryptography", "jinja2"}


@raw("python3 python python3.10")
def _python(c: Call) -> int:
    args = list(c.args)
    if args[:1] == ["\0line"]:                                      # typed at the >>> prompt
        names = c.vst.extra.setdefault("python_names", {})
        try:
            return Python(c, [""], names, "<stdin>").run(args[1], echo=True)
        except NotCovered:
            return c.sh.generate(["python3", "-c", args[1]], c.io)
    while args and args[0].startswith("-") and args[0] not in ("-c", "-m", "-"):
        flag = args.pop(0)
        if flag in ("-V", "--version", "-VV"):
            c.write(f"Python {VERSION}\n")
            return 0
        if re.fullmatch(r"-[a-zA-Z]*c", flag):
            args.insert(0, "-c")
            break
    label, source, argv = "<string>", None, args[1:]
    if args[:1] == ["-c"]:
        if len(args) < 2:
            c.error("Argument expected for the -c option\nusage: python3 [option] ... [-c cmd | -m mod | file | -] [arg] ...\nTry `python -h' for more information.\n")
            return 2
        source, argv = args[1], ["-c"] + args[2:]
    elif args[:1] == ["-m"]:
        name = args[1] if len(args) > 1 else ""
        if name in ("http.server", "SimpleHTTPServer") and name != "SimpleHTTPServer":
            port = int(next((a for a in args[2:] if a.isdigit()), "8000"))
            c.write(f"Serving HTTP on 0.0.0.0 port {port} (http://0.0.0.0:{port}/) ...\n")
            if c.sh.background_pid:
                c.vst.sockets.append({"proto": "tcp", "local_addr": f"0.0.0.0:{port}", "remote_addr": "0.0.0.0:*", "state": "LISTEN", "pid": c.sh.background_pid, "program": "python3", "fd": 3})
            raise StillRunning
        if name == "json.tool":
            try:
                c.write(json.dumps(json.loads(c.io.stdin.read()), indent=4) + "\n")
                return 0
            except ValueError:
                c.error("Expecting value: line 1 column 1 (char 0)\n")
                return 1
        if name in ("pip", "venv"):
            return c.sh.invoke(["pip3"] + args[2:], c.io) if name == "pip" else 0
        c.error(f"/usr/bin/python3: No module named {name}\n")
        return 1
    elif args and args[0] != "-":
        try:
            source, label = c.vst.read_file(args[0]), args[0]
        except VFSError as problem:
            c.error(f"python3: can't open file '{c.vst.abspath(args[0])}': [Errno 2] {problem}\n")
            return 2
        argv = args
    elif not c.io.stdin.is_tty:
        source, label, argv = c.io.stdin.read(), "<stdin>", args or [""]
    elif c.sh.interactive and not c.sh.nested:
        c.write(BANNER)
        c.vst.extra["python_names"] = {}
        return open_shell(c, shell="python3")
    else:
        return 0
    try:
        return Python(c, argv, label=label).run(source)
    except NotCovered:
        return c.sh.generate(["python3"] + c.args, c.io)


@raw("perl")
def _perl(c: Call) -> int:
    if not c.args or c.args[0] in ("-v", "--version"):
        c.write("\nThis is perl 5, version 34, subversion 0 (v5.34.0) built for x86_64-linux-gnu-thread-multi\n(with 61 registered patches, see perl -V for more detail)\n\nCopyright 1987-2021, Larry Wall\n\n" if c.args else "")
        return 0
    code = next((c.args[i + 1] for i, a in enumerate(c.args[:-1]) if re.fullmatch(r"-\w*[eE]", a)), None)
    if code is None:
        path = next((a for a in c.args if not a.startswith("-")), "")
        if not c.vst.exists(path):
            c.error(f"Can't open perl script \"{path}\": No such file or directory\n")
            return 2
        code = c.vst.read_file(path)
    target = re.search(r"PeerAddr\W+[\"']?([\w.-]+):?(\d*)|\$i\s*=\s*[\"']([\w.-]+)[\"'].{0,40}?\$p\s*=\s*(\d+)", code, re.S)
    if target:
        host, port = target.group(1) or target.group(3), target.group(2) or target.group(4) or (re.search(r"PeerPort\W+(\d+)", code) or [None, "0"])[1]
        c.sh.observe("connect", f"{host}:{port}")
        c.sh.delay(130.0)
        return 110
    status, done = 0, False
    for match in re.finditer(r"\b(system|exec|print|sleep)\b\s*\(?\s*(?:\"((?:\\.|[^\"\\])*)\"|'([^']*)'|(\d+))", code):
        done = True
        text = match.group(2) if match.group(2) is not None else match.group(3) or ""
        if match.group(1) == "print":
            from .shell_runtime import ansi_c
            c.write(ansi_c(text) if match.group(2) is not None else text)
        elif match.group(1) == "sleep":
            c.sh.delay(float(match.group(4) or 0))
        elif text.split("/")[-1] in ("sh", "bash", "bash -i", "sh -i"):
            return open_shell(c, shell="bash" if "bash" in text else "sh")
        else:
            status = c.sh.run_script(text, c.io, "sh")
    return status if done else c.sh.generate(["perl"] + c.args, c.io)


@raw("node nodejs")
def _node(c: Call) -> int:
    if c.args[:1] in (["-v"], ["--version"]):
        c.write("v18.20.4\n")
        return 0
    code = next((c.args[i + 1] for i, a in enumerate(c.args[:-1]) if a in ("-e", "-p", "--eval")), None)
    if code is None:
        return c.sh.generate(["node"] + c.args, c.io)
    command = re.search(r"exec(?:Sync)?\(\s*(?:\"([^\"]*)\"|'([^']*)')", code)
    target = re.search(r"connect\(\s*(\d+)\s*,\s*[\"']([\w.-]+)", code)
    if target:
        c.sh.observe("connect", f"{target.group(2)}:{target.group(1)}")
        c.sh.delay(130.0)
        c.error("node:events:491\n      throw er; // Unhandled 'error' event\n      ^\n\nError: connect ETIMEDOUT " + f"{target.group(2)}:{target.group(1)}\n")
        return 1
    if command:
        return c.sh.run_script(command.group(1) or command.group(2) or "", c.io, "sh")
    plain = re.fullmatch(r"\s*(?:console\.log\()?\s*(?:\"([^\"]*)\"|'([^']*)'|([\d\s+*/()-]+))\s*\)?;?\s*", code)
    if plain:
        c.write((plain.group(1) or plain.group(2) or str(c.sh.arithmetic(plain.group(3)))) + "\n")
        return 0
    return c.sh.generate(["node"] + c.args, c.io)
