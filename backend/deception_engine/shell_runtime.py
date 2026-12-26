"""
Shell runtime: walks the AST from shell_parser.py and applies it to the Virtual State Tree.

Word expansion, arrays, redirections, pipelines, control flow, functions and options live here. The
builtins (cd, export, read, trap ...) are in shell_builtins.py, the utilities (ls, cat, ps, curl ...) in
the commands_*.py modules. Everything runs on data in memory. No host process, file or socket is ever
touched, whatever the visitor types.

Every line has a budget (steps, output bytes, CPU time), so loops, fork bombs and "yes" end.
"""
import codeop
import copy
import fnmatch
import re
import time
from functools import lru_cache
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .shell_parser import show_command
from .shell_parser import ASSIGNMENT, REDIRECT_OPS, SUBSCRIPT, AndOr, Compound, IncompleteInput, Pipeline, Redirect, ShellSyntaxError, Simple, parse, parse_script, skip_balanced, skip_quoted, tokenize
from .vst_state_tree import Pipe, VFSError, VNode, VSTStateTree, printable, to_bytes

MAX_STEPS = 20000
MAX_OUTPUT = 1024 * 1024
MAX_SECONDS = 1.0
MAX_CALL_DEPTH = 40
NAME = re.compile(r"[A-Za-z_]\w*")
ELEMENT = re.compile(rf"([A-Za-z_]\w*)(?:{SUBSCRIPT})?")                       # name or name[subscript]
PARAMETER = re.compile(rf"([#!]?)([A-Za-z_]\w*|\d+|[@*#?$!-])(?:{SUBSCRIPT})?")   # the inside of ${ } up to its operator
DESCRIPTOR = re.compile(r"/(?:dev|proc/self)/fd/(\d)")
DECLARATIONS = {"declare", "export", "local", "readonly", "typeset"}

# Options of "set -o" with their letters, in the order in which "$-" shows the letters.
LETTERS = {"a": "allexport", "b": "notify", "e": "errexit", "f": "noglob", "h": "hashall", "k": "keyword", "m": "monitor", "n": "noexec", "p": "privileged", "t": "onecmd",
           "u": "nounset", "v": "verbose", "x": "xtrace", "B": "braceexpand", "C": "noclobber", "E": "errtrace", "H": "histexpand", "P": "physical", "T": "functrace"}
SCRIPT_FLAGS = {"braceexpand", "hashall", "interactive-comments",
                "checkwinsize", "cmdhist", "complete_fullquote", "extquote", "force_fignore", "globasciiranges", "hostcomplete", "interactive_comments", "progcomp", "promptvars", "sourcepath"}
PROMPT_FLAGS = (SCRIPT_FLAGS - {"hostcomplete"}) | {"emacs", "histexpand", "history", "monitor", "expand_aliases", "extglob", "histappend", "login_shell"}
BASH_ONLY = {"source", "declare", "typeset", "let", "pushd", "popd", "dirs", "shopt", "mapfile", "readarray", "history", "bind", "complete", "compgen", "enable", "disown", "caller", "logout", "builtin", "help", "suspend"}
START_ARRAYS: Dict[str, Dict[Any, str]] = {"BASH_VERSINFO": {0: "5", 1: "1", 2: "16", 3: "1", 4: "release", 5: "x86_64-pc-linux-gnu"}}

# A raw word becomes a list of (text, quoted, subject to field splitting). These three texts are marks, not content.
Segment = Tuple[str, bool, bool]
BORDER: Segment = ("\0@", True, False)        # between the words of "$@"
GAP: Segment = ("\0|", False, False)          # between the words of $@
NOTHING: Segment = ("\0-", True, False)       # "$@" without any words


class BudgetExceeded(Exception):
    """The line used up its steps, output or time. A real shell would still be busy."""


class StillRunning(BudgetExceeded):
    """A server or a sleeper: it uses no CPU and simply does not end."""


class ControlFlow(Exception):
    """break, continue, return, exit and discard (drop the rest of the line) travel as exceptions."""

    def __init__(self, kind: str, value: int = 0):
        self.kind, self.value = kind, value


class Fatal(VFSError):
    """An expansion error that ends a script: ${x:?} and unset names under 'set -u'."""


class Stream:
    """Write end of a file descriptor: appends (descriptor, text) to a shared list."""

    __slots__ = ("shell", "chunks", "fd")

    def __init__(self, shell: "Shell", chunks: List[Tuple[int, str]], fd: int):
        self.shell, self.chunks, self.fd = shell, chunks, fd

    def write(self, text: str) -> None:
        if text:
            self.shell.output_used += len(text)
            if self.shell.output_used > MAX_OUTPUT:
                raise BudgetExceeded
            self.chunks.append((self.fd, text))


class FileStream(Stream):
    """A descriptor that exec opened: every write reaches the file at once."""

    __slots__ = ("path", "node")

    def __init__(self, shell: "Shell", path: str):
        super().__init__(shell, [], 1)
        self.path, self.node = path, shell.vst.pipes.get(path)

    def write(self, text: str) -> None:
        super().write(text)
        self.chunks.clear()
        if text and self.node is not None:
            self.node.sink(text)
        elif text:
            self.shell.vst.write_file(self.path, text, append=True)


class LateStream(Stream):
    """Output of a background job. What it writes after a pause is held back until that moment has come."""

    __slots__ = ("target", "skew", "terminal")

    def __init__(self, shell: "Shell", target: Stream):
        super().__init__(shell, target.chunks, target.fd)
        self.target, self.skew, self.terminal = target, shell.vst.skew, target.chunks is shell.result.chunks

    def write(self, text: str) -> None:
        shell = self.shell
        if shell.vst.skew <= self.skew:
            self.target.write(text)
        elif text:
            shell.schedule(shell.background_pid, lambda: (Stream(shell, shell.result.chunks, self.fd) if self.terminal else self.target).write(text))


class Stdin:
    """Read end of a descriptor. text None means the terminal: nothing to read without a person."""

    __slots__ = ("text", "at", "is_file")

    def __init__(self, text: Optional[str] = None, is_file: bool = False):
        self.text, self.at, self.is_file = text, 0, is_file

    @property
    def is_tty(self) -> bool:
        return self.text is None

    def read(self) -> str:
        text = self.text or ""
        rest = text[self.at:] if self.at else text      # the untouched text keeps its full size
        self.at = len(text)
        return rest

    def readline(self) -> str:
        line, found = self.until("\n")
        return line + "\n" if found else line

    def until(self, mark: str) -> Tuple[str, bool]:
        """The text up to the next mark, and whether the mark was there."""
        text = self.text or ""
        end = text.find(mark, self.at)
        piece = text[self.at:] if end < 0 else text[self.at:end]
        self.at = len(text) if end < 0 else end + len(mark)
        return piece, end >= 0

    def take(self, count: int) -> str:
        piece = (self.text or "")[self.at:self.at + count]
        self.at += len(piece)
        return piece


class IO:
    """Where a command reads and writes: descriptors 0, 1 and 2, and in more those from 3 on."""

    __slots__ = ("stdin", "out", "err", "more")

    def __init__(self, stdin: Stdin, out: Stream, err: Stream, more: Optional[Dict[int, Any]] = None):
        self.stdin, self.out, self.err, self.more = stdin, out, err, more or {}

    def copy(self) -> "IO":
        return IO(self.stdin, self.out, self.err, dict(self.more))

    def table(self) -> Dict[int, Any]:
        return {0: self.stdin, 1: self.out, 2: self.err, **self.more}

    def adopt(self, table: Dict[int, Any]) -> None:
        self.more = {fd: stream for fd, stream in table.items() if fd > 2}
        self.stdin, self.out, self.err = table[0], table[1], table[2]


class Call:
    """What a command implementation receives."""

    __slots__ = ("sh", "vst", "name", "args", "io")

    def __init__(self, sh: "Shell", name: str, args: List[str], io: IO):
        self.sh, self.vst, self.name, self.args, self.io = sh, sh.vst, name, args, io

    def write(self, text: str) -> None:
        self.io.out.write(text)

    def error(self, text: str) -> None:
        self.io.err.write(text)

    def fail(self, message: str, code: int = 1) -> int:
        self.io.err.write(f"{self.name}: {message}\n")
        return code

    def complain(self, message: str, code: int = 1) -> int:
        """An error of a builtin: the shell puts its own name, or the script and the line, before it."""
        self.sh.complain(self.io, message)
        return code

    def stop(self, message: str) -> int:
        """An error of a special builtin in dash: it ends the script."""
        self.sh.complain(self.io, message)
        raise ControlFlow("exit" if self.sh.script else "discard", 2)


class Job:
    """A command that was started with &. until: when it ends on the emulated clock, None if it does not."""

    __slots__ = ("number", "pid", "text", "line", "until", "code")

    def __init__(self, number: int, pid: int, text: str, line: int):
        self.number, self.pid, self.text, self.line = number, pid, text, line      # line: counts the inputs of the shell
        self.until: Optional[float] = None
        self.code = 0


class Result:
    """Outcome of one command line."""

    def __init__(self) -> None:
        self.chunks: List[Tuple[int, str]] = []
        self.exit_code = 0
        self.slow_path = False
        self.delay = 0.0            # seconds a real machine would have needed (sleep, downloads)
        self.ended = False          # the login shell exited
        self.incomplete = False     # more input needed
        self.interrupted = False    # budget used up: looks like a command that keeps running
        self.engine = "deterministic"
        self.indicators: List[Dict[str, str]] = []

    def text(self, fd: int) -> str:
        return printable("".join(t for f, t in self.chunks if f == fd))

    @property
    def stdout(self) -> str:
        return self.text(1)

    @property
    def stderr(self) -> str:
        return self.text(2)

    @property
    def terminal(self) -> str:
        return printable("".join(t for f, t in self.chunks if f))

    def timeline(self) -> List[Tuple[float, int, str]]:
        """(pause before it in seconds, descriptor, text): what a listener writes, and when."""
        out: List[Tuple[float, int, List[str]]] = []
        pause = 0.0
        for fd, text in self.chunks:
            if fd == 0:
                pause += float(text)
            elif text and out and not pause and out[-1][1] == fd:
                out[-1][2].append(printable(text))
            elif text:
                out.append((pause, fd, [printable(text)]))
                pause = 0.0
        return [(wait, fd, "".join(parts)) for wait, fd, parts in out] + ([(pause, 1, "")] if pause else [])


BUILTINS: Dict[str, Callable[[Call], int]] = {}
COMMANDS: Dict[str, Callable[[Call], int]] = {}


def builtin(*names: str) -> Callable:
    def register(fn: Callable[[Call], int]) -> Callable[[Call], int]:
        for name in names:
            BUILTINS[name] = fn
        return fn
    return register


def command(*names: str) -> Callable:
    def register(fn: Callable[[Call], int]) -> Callable[[Call], int]:
        for name in names:
            COMMANDS[name] = fn
        return fn
    return register


class Shell:
    """One bash-like shell bound to a state tree."""

    # What a subshell or a child shell may change without the parent noticing.
    OWN = ("functions", "passed", "aliases", "positional", "maps", "readonly", "integers", "flags", "folders", "traps", "consumers", "script", "source", "is_dash", "mode", "option_at", "last_background", "jobs")

    def __init__(self, vst: VSTStateTree, slow_path: Any = None, interactive: bool = True):
        self.vst = vst
        self.slow_path = slow_path
        self.interactive = interactive
        self.functions: Dict[str, Any] = {}
        self.passed: Set[str] = set()                    # functions that "export -f" hands to child shells
        self.aliases = {"ll": "ls -alF", "la": "ls -A", "l": "ls -CF"} if interactive else {}
        self.arrays: Dict[str, Dict[Any, str]] = copy.deepcopy(START_ARRAYS)
        self.maps: Set[str] = set()                      # arrays made with "declare -A"
        self.readonly: Set[str] = set()
        self.integers: Set[str] = set()
        self.locals: List[Tuple[str, Dict[str, tuple]]] = []   # per running function: its name, and what its local names hide
        self.positional = ["-bash" if interactive else "bash"]
        self.flags = set(PROMPT_FLAGS if interactive else SCRIPT_FLAGS)
        self.mode = "s" if interactive else "c"          # c: bash -c, s: commands from standard input
        self.script = "" if interactive else "bash"      # name before error messages; empty at the prompt
        self.source = ""                                 # file of the running script
        self.homes: Dict[str, str] = {}                  # file in which a function was defined
        self.layer = 0                                   # $BASH_SUBSHELL
        self.piped: Any = None                           # the part of a pipeline that runs now, unless it is the last
        self.forks: List[int] = []                       # per subshell around the current command: its process number, 0 until somebody asks
        self.died: Tuple[int, int] = (0, 0)              # process number and signal of a child shell that a signal has just ended
        self.sourcing = 0                                # above 0 while "source" reads a file
        self.is_dash = False                             # the script runs in dash, the 'sh' of this system
        self.line = 1
        self.status = 0
        self.last_background = ""
        self.last_word = ""                              # $_
        self.traps: Dict[str, str] = {}
        self.folders: List[str] = []                     # stack of pushd
        self.option_at = (0, 1)                          # getopts: argument and place inside it
        self.jobs: List[Job] = []
        self.later: List[Tuple[float, int, Callable[[], None]]] = []   # what background jobs do in the future: time, process, action
        self.inputs = 0                                  # how many lines were typed
        self.looping = 0                                 # loops around the current command
        self.captured = 0                                # exit code of the last command substitution
        self.result = Result()
        self.io = IO(Stdin(), Stream(self, self.result.chunks, 1), Stream(self, self.result.chunks, 2))
        self.standing: Dict[int, Any] = {}               # descriptors that exec changed at the prompt
        self.consumers: List[Tuple[List[AndOr], List[str], IO, bool]] = []   # >(command) that exec opened, what it has received, and whether it writes to the terminal
        self.steps = self.output_used = self.depth = 0
        self.nested = 0                       # above 0 inside pipelines, subshells and scripts
        self.level = 0                        # command substitutions around the current command, for "set -x"
        self.unchecked = 0                    # above 0 where a failure is expected: if, while, && and !
        self.background_pid = 0               # process entry of the job that is being started with &
        self.deadline = 0.0
        terminal = lambda text: Stream(self, self.result.chunks, 1).write(text)                       # noqa: E731
        for number, name, sink in ((0, "stdin", terminal), (1, "stdout", lambda text: self.io.out.write(text)), (2, "stderr", lambda text: self.io.err.write(text))):
            for path in (f"/dev/{name}", f"/dev/fd/{number}", f"/proc/self/fd/{number}"):
                vst.pipes[path] = Pipe(name, lambda: self.io.stdin.read(), sink)
        self.fixed_pipes = len(vst.pipes)

    # ------------------------------------------------------------------ entry points
    def prompt(self) -> str:
        v = self.vst
        home = v.env.get("HOME", "/")
        cwd = v.current_working_dir
        if v.frame.shell != "bash":
            return ">>> " if v.frame.shell == "python3" else "# " if v.current_uid == 0 else "$ "
        shown = "~" + cwd[len(home):] if home != "/" and (cwd == home or cwd.startswith(home + "/")) else cwd
        return f"{v.current_user}@{v.hostname}:{shown}{'#' if v.current_uid == 0 else '$'} "

    def run(self, line: str, record: bool = True, stdin: Optional[str] = None) -> Result:
        """Runs one complete input: a line, or several lines of a compound command."""
        self.result = result = Result()
        self.steps = self.output_used = self.depth = self.nested = self.level = self.unchecked = 0
        self.line, self.looping = 1, 0
        self.inputs += 1
        self.deadline = time.perf_counter() + MAX_SECONDS
        plain = {0: Stdin(stdin), 1: Stream(self, result.chunks, 1), 2: Stream(self, result.chunks, 2)}
        self.io = io = IO(plain[0], plain[1], plain[2])
        io.adopt({**plain, **self.standing})
        if self.vst.frame.shell == "python3":
            return self._python_line(line, io)
        problem: Optional[ShellSyntaxError] = None
        if self.interactive:
            try:
                program = parse(line, self.dash)
            except IncompleteInput:                     # the shell asks for the next line
                result.incomplete = True
                result.exit_code = self.status = 2
                return result
            except ShellSyntaxError as failure:
                if record:
                    self.vst.append_history(line)
                result.exit_code = self.status = 2
                if self.dash:
                    self.syntax_error(failure, line, io, "sh")
                else:
                    self.complain(io, str(failure))
                return result
        else:
            program, problem = parse_script(line)
        if record:
            self.vst.append_history(line)
        try:
            self.delay(0.0)                             # what background jobs have done in the meantime
            self.source_lines(program, io)
            for consumer in self.consumers if self.interactive else []:
                self.feed(*consumer)                    # at the prompt the output appears after every line
            if problem:
                self.syntax_error(problem, line, io)
            if not self.interactive:
                self.run_trap("EXIT", io)
                self.finish_consumers()
        except ControlFlow as flow:
            if flow.kind == "exit":
                self.status = flow.value & 255
                self._leave(io)
        except (BudgetExceeded, RecursionError):
            result.interrupted = True
            self.status = 130
        self.background_pid = 0
        self.report_jobs(io)
        self.standing = {fd: stream for fd, stream in io.table().items() if stream is not plain.get(fd) and getattr(stream, "chunks", None) is not result.chunks}
        result.exit_code = self.status
        return result

    def _python_line(self, line: str, io: IO) -> Result:
        """Input typed at the python3 prompt. A compound statement ends with an empty line."""
        try:
            if codeop.compile_command(line, "<stdin>", "single") is None:
                self.result.incomplete = True
                return self.result
        except (SyntaxError, ValueError, OverflowError):
            pass                                        # the interpreter below prints the message
        try:
            self.status = COMMANDS["python3"](Call(self, "python3", ["\0line", line], io))
        except ControlFlow:
            self.vst.pop_login()
            self.status = 0
        except (BudgetExceeded, RecursionError):
            self.result.interrupted = True
        self.result.exit_code = self.status
        return self.result

    def _leave(self, io: IO) -> None:
        """exit or logout typed at the prompt."""
        if self.result.ended:                       # reboot: the connection just drops
            return
        frame = self.vst.frame
        if self.interactive and frame.shell == "bash":
            io.err.chunks.append((2, "logout\n" if frame.login else "exit\n"))
        self.run_trap("EXIT", io)
        self.finish_consumers()
        if self.vst.pop_login():
            return
        self.result.ended = True

    def delay(self, seconds: float) -> None:
        """Time passes on the emulated clock. An interactive listener waits this long for real."""
        end = self.vst.now() + max(0.0, min(seconds, 86400.0))
        while self.later and self.later[0][0] <= end and not self.background_pid:
            due, _, action = self.later.pop(0)
            self._pass(due - self.vst.now())
            action()
        self._pass(end - self.vst.now() if self.later or seconds < 0.01 else seconds)

    def _pass(self, seconds: float) -> None:
        if seconds <= 0:
            return
        self.vst.advance(seconds)
        if self.background_pid:                                  # only the clock of the job moves
            return
        self.result.delay += seconds
        if seconds >= 0.01:
            self.result.chunks.append((0, f"{seconds:.3f}"))     # descriptor 0 marks a pause in the output

    def schedule(self, pid: int, action: Callable[[], None]) -> None:
        """action happens when the clock of the machine reaches the present moment of the background job."""
        self.later.append((self.vst.now(), pid, action))
        self.later.sort(key=lambda item: item[0])

    def finish_job(self, job: Job) -> int:
        """wait and fg: time passes until the job ends."""
        if job.until is None:
            raise StillRunning
        if self.vst.now() < job.until:
            self.delay(job.until - self.vst.now())
        return job.code

    def killed(self, pid: int, signal: int) -> None:
        """A background job was ended by a signal: what it would have done does not happen."""
        for job in self.jobs:
            if job.pid == pid:
                job.until, job.code = self.vst.now(), 128 + signal
        self.later = [item for item in self.later if item[1] != pid]

    def report_jobs(self, io: IO) -> None:
        """Finished background jobs are announced before the next prompt."""
        now = self.vst.now()
        for job in [j for j in self.jobs if j.until is not None and j.until <= now and (j.line < self.inputs or not self.interactive)]:
            if self.interactive and self.vst.frame.shell == "bash" and not self.result.ended:
                state = {0: "Done", 137: "Killed", 143: "Terminated", 129: "Hangup"}.get(job.code, f"Exit {job.code}")
                io.err.write(f"[{job.number}]{'+' if job is self.jobs[-1] else '-' if job is self.jobs[-2] else ' '}  {state:<24}{job.text}\n")
            self.jobs.remove(job)

    def observe(self, kind: str, value: str) -> None:
        """Records a network indicator (URL, address) that the visitor revealed."""
        entry = {"type": kind, "value": printable(value)[:500]}
        if entry not in self.result.indicators and len(self.result.indicators) < 50:
            self.result.indicators.append(entry)

    def step(self) -> None:
        self.steps += 1
        if self.steps > MAX_STEPS or time.perf_counter() > self.deadline:
            raise BudgetExceeded

    # ------------------------------------------------------------------ messages
    @property
    def dash(self) -> bool:
        """dash runs the commands: a script with #!/bin/sh, sh -c, or an sh that was opened at the prompt."""
        return self.is_dash if self.script else self.vst.frame.shell == "sh"

    def where(self) -> str:
        """What stands before an error: the name of the shell at the prompt (with a dash after a login), the file and the line in a script."""
        if not self.script:
            return f"sh: {max(1, len(self.vst.frame.history))}" if self.dash else "-bash" if self.vst.frame.login else "bash"
        return f"{self.script}: {self.line}" if self.dash else "environment" if self.source == "environment" else f"{self.source or self.script}: line {self.line}"

    @property
    def own_pid(self) -> int:
        """$BASHPID: a subshell is a process of its own."""
        if self.forks and not self.forks[-1]:
            self.forks[-1] = self.vst.next_pid()
        return self.forks[-1] if self.forks else self.vst.shell_pid

    def complain(self, io: IO, text: str) -> None:
        io.err.write(f"{self.where()}: {text}\n")

    def abandon(self, problem: VFSError, io: IO) -> None:
        """An expansion failed: the rest of the line is dropped, and ${x:?} or an unset name ends a script."""
        self.complain(io, str(problem))
        self.status = code = 2 if self.dash else 1
        raise ControlFlow("exit" if self.script and (self.dash or isinstance(problem, Fatal)) else "discard", code)

    def syntax_error(self, problem: ShellSyntaxError, text: str, io: IO, label: str = "") -> None:
        """The messages of bash, or of dash, for a script that does not parse."""
        label = label or self.script + (": -c" if self.mode == "c" and not self.dash else "")
        at, last = text.count("\n", 0, problem.at) + 1, text.count("\n") + (1 if text.endswith("\n") else 2 if self.mode == "c" else 1)
        self.status = 2
        if self.dash:
            found = "end of file" if isinstance(problem, IncompleteInput) else "redirection" if problem.token in REDIRECT_OPS else problem.token if problem.token in ("newline", "") else f'"{problem.token}"'
            text = "Unterminated quoted string" if "matching" in str(problem) else str(problem) if str(problem).startswith("Bad") else f"{found} unexpected" + (f' (expecting "{problem.wanted}")' if problem.wanted else "")
            io.err.write(f"{label}: {last if isinstance(problem, IncompleteInput) else at}: Syntax error: {text}\n")
        elif not isinstance(problem, IncompleteInput):
            source = text.split("\n")[at - 1]
            io.err.write(f"{label}: line {at}: {problem}\n" + (f"{label}: line {at}: `{source}'\n" if problem.token else ""))
        else:
            if "matching" in str(problem):
                io.err.write(f"{label}: line {at}: {problem}\n")
            io.err.write(f"{label}: line {last}: syntax error: unexpected end of file\n")

    def trace(self, io: IO, text: str) -> None:
        """One line of 'set -x'."""
        if "xtrace" in self.flags:
            mark = self.vst.env.get("PS4", "+ ") or "+ "
            io.err.write(mark[0] * self.level + mark + text + "\n")

    # ------------------------------------------------------------------ AST execution
    def source_lines(self, items: List[AndOr], io: IO) -> None:
        """The top level of a script or a prompt: after an expansion error it goes on with the next line."""
        skipping = False
        for item in items:
            if not skipping:
                try:
                    self.statements([item], io)
                except ControlFlow as flow:
                    if flow.kind != "discard":
                        raise
                    self.status, skipping = flow.value or 1, True
            if item.ends_line:
                skipping = False

    def statements(self, items: List[AndOr], io: IO) -> int:
        for item in items:
            if item.background:
                self._background(item, io)
                continue
            last = len(item.rest)
            self.pipeline(item.first, io, not last)
            for index, (op, node) in enumerate(item.rest, 1):
                if (op == "&&") == (self.status == 0):
                    self.pipeline(node, io, index == last)
        return self.status

    def condition(self, items: List[AndOr], io: IO) -> bool:
        """The test of if, while and until: a failure there does not trigger 'set -e'."""
        self.unchecked += 1
        try:
            return self.statements(items, io) == 0
        finally:
            self.unchecked -= 1

    def _background(self, item: AndOr, io: IO) -> None:
        try:
            proc = self.vst.spawn(item.text)
        except VFSError as problem:                         # the process table is full
            self.complain(io, f"fork: {problem}")
            self.status = 254
            return
        job = Job(max((j.number for j in self.jobs), default=0) + 1, proc.pid, item.text, self.inputs)
        self.jobs.append(job)
        self.last_background = str(proc.pid)
        if not self.script and not self.nested:
            io.err.write(f"[{job.number}] {proc.pid}\n")
        saved, outer, skew = self.snapshot(), (self.background_pid, self.looping), self.vst.skew      # nobody waits: the job gets its own clock
        self.background_pid, self.looping = proc.pid, 0
        own = IO(Stdin(""), LateStream(self, io.out), LateStream(self, io.err), dict(io.more))
        try:
            try:
                self.statements([AndOr(item.first, item.rest)], own)
            except ControlFlow as flow:
                self.status = flow.value & 255
            job.until, job.code = self.vst.now(), self.status
            if self.vst.skew > skew:
                self.schedule(proc.pid, lambda: self.vst.end_process(proc.pid))
            elif not re.search(r"nohup|setsid|\./|/tmp/|/dev/shm|/var/tmp", item.text):
                self.vst.end_process(proc.pid)
        except StillRunning:
            pass
        except BudgetExceeded:
            self.steps = self.output_used = 0        # a busy loop in the background keeps running
            self.deadline = time.perf_counter() + MAX_SECONDS / 4
            proc.cpu, proc.stat = 99.0, "R"
        self.restore(saved)
        self.background_pid, self.looping = outer
        self.vst.skew = skew
        self.status = 0

    def pipeline(self, node: Pipeline, io: IO, checked: bool = True) -> int:
        """checked: the exit code matters to 'set -e'. Not so before && and ||, and after '!'."""
        started = self.vst.now()
        silent = int(node.negate or not checked)
        self.unchecked += silent
        try:
            if len(node.commands) == 1:
                self.execute(node.commands[0], io)
                codes = [self.status]
            else:
                codes = self._connected(node.commands, io)
                if "pipefail" in self.flags:
                    self.status = next((code for code in reversed(codes) if code), 0)
        finally:
            self.unchecked -= silent
        self.arrays["PIPESTATUS"] = {at: str(code) for at, code in enumerate(codes)}
        if node.negate:
            self.status = 0 if self.status else 1
        if node.timed:
            spent = self.vst.now() - started
            io.err.write(f"\nreal\t{int(spent // 60)}m{spent % 60:.3f}s\nuser\t0m0.002s\nsys\t0m0.001s\n")
        if self.status and not silent and not self.unchecked:
            last = node.commands[-1]
            if len(codes) > 1 or isinstance(last, Simple) or last.kind in ("subshell", "test", "arith"):
                if "errtrace" in self.flags or not self.locals:
                    self.run_trap("ERR", io)
                if "errexit" in self.flags:
                    raise ControlFlow("exit", self.status)
        return self.status

    def _connected(self, commands: List[Any], io: IO) -> List[int]:
        """a | b | c: every part is a subshell of its own. Returns the exit codes."""
        codes: List[int] = []
        text: Optional[str] = None
        for index, part in enumerate(commands):
            chunks: List[Tuple[int, str]] = []
            own = IO(io.stdin if index == 0 else Stdin(text), io.out if index == len(commands) - 1 else Stream(self, chunks, 1), io.err, dict(io.more))
            self.piped = part if index < len(commands) - 1 else None
            counted = any(word in self.functions for word in part.words[:1]) if isinstance(part, Simple) else part.kind != "subshell"
            self.guarded_subshell(lambda: self.execute(part, own), own, int(counted))
            codes.append(self.status)
            text = chunks[0][1] if len(chunks) == 1 else "".join(t for _, t in chunks)
        return codes

    def snapshot(self) -> tuple:
        frame = self.vst.frame
        own = {name: copy.copy(getattr(self, name)) for name in self.OWN}
        own["arrays"] = {name: dict(table) for name, table in self.arrays.items()}
        own["locals"] = [(name, dict(kept)) for name, kept in self.locals]
        return len(self.vst.frames), frame, dict(frame.env), frame.cwd, frame.umask, set(frame.exported), own

    def restore(self, saved: tuple) -> None:
        count, frame, env, cwd, umask, exported, own = saved
        del self.vst.frames[count:]
        frame.env, frame.cwd, frame.umask, frame.exported = env, cwd, umask, exported
        for name, value in own.items():
            setattr(self, name, value)

    def subshell(self, action: Callable[[], Any], io: IO, level: int = 1) -> None:
        """Runs action in a copy of the shell. io belongs to the copy: exec may change it.

        level: 0 for a part of a pipeline that bash does not count in $BASH_SUBSHELL."""
        saved = self.snapshot()
        self.traps, self.consumers, self.jobs = {}, [], []
        forks, self.forks = self.forks, self.forks + [0]
        layer, self.layer = self.layer, self.layer + level
        self.nested += 1
        self.depth += 1
        try:
            if self.depth > MAX_CALL_DEPTH:
                raise VFSError("fork: retry: Resource temporarily unavailable")
            try:
                action()
            except ControlFlow as flow:
                self.status = flow.value & 255 if flow.kind in ("exit", "return", "discard") else self.status
            self.run_trap("EXIT", io)
            self.finish_consumers()
        finally:
            self.depth -= 1
            self.nested -= 1
            self.forks = forks
            self.layer = layer
            self.restore(saved)

    def guarded_subshell(self, action: Callable[[], Any], io: IO, level: int = 1) -> None:
        try:
            self.subshell(action, io, level)
        except VFSError as problem:
            self.complain(io, str(problem))
            self.status = 254

    def run_trap(self, name: str, io: IO) -> None:
        """Runs what 'trap' stored for a signal, EXIT or ERR. The exit code stays as it was."""
        text = self.traps.get(name)
        if not text:
            return
        if name == "EXIT":
            del self.traps[name]
        status = self.status
        self.unchecked += 1
        try:
            self.statements(parse(text, self.dash), io)
        except ShellSyntaxError as problem:
            self.syntax_error(problem, text, io, self.where() + ": trap")
        except ControlFlow as flow:
            if name != "EXIT":
                raise
            status = flow.value & 255 if flow.kind == "exit" else status
        finally:
            self.unchecked -= 1
        self.status = status

    def signal(self, name: str, number: int, io: IO) -> None:
        """A script that signals itself: the trap runs, or the script ends."""
        if name in self.traps:
            self.run_trap(name, io)
        elif self.script:
            self.died = (self.vst.shell_pid, number)
            raise ControlFlow("exit", 128 + number)

    def execute(self, node: Any, io: IO) -> int:
        self.step()
        held, outer, self.io, self.line = len(self.vst.pipes), self.io, io, node.line
        try:
            if isinstance(node, Simple):
                self.simple(node, io)
            else:
                opened = self.open_redirects(node.redirects, io)
                if opened is not None:
                    self.io, finish = opened
                    try:
                        self.compound(node, self.io)
                    except VFSError as problem:
                        self.abandon(problem, self.io)
                    finally:
                        finish()
            while len(self.vst.pipes) > held:
                _, pipe = self.vst.pipes.popitem()
                if pipe.reader:
                    self.feed(*pipe.reader, io)
        finally:
            self.io = outer
            while len(self.vst.pipes) > held:
                self.vst.pipes.popitem()
        return self.status

    def feed(self, program: List[AndOr], received: List[str], io: IO, terminal: bool = False) -> None:
        """Runs the command of >(command) on what was written to it since the last time."""
        text = "".join(received)
        received.clear()
        if not text and self.interactive and terminal:
            return
        status, own = self.status, IO(Stdin(text), Stream(self, self.result.chunks, 1) if terminal else io.out, io.err, dict(io.more))
        self.guarded_subshell(lambda: self.statements(program, own), own)
        self.status = status

    def finish_consumers(self) -> None:
        while self.consumers:
            self.feed(*self.consumers.pop(0))

    def compound(self, node: Compound, io: IO) -> None:
        kind, parts = node.kind, node.parts
        if kind == "group":
            self.statements(parts[0], io)
        elif kind == "subshell":
            own = io.copy()
            self.guarded_subshell(lambda: self.statements(parts[0], own), own)
        elif kind == "if":
            branches, otherwise = parts
            for condition, body in branches:
                if self.condition(condition, io):
                    self.statements(body, io)
                    return
            self.status = 0
            if otherwise is not None:
                self.statements(otherwise, io)
        elif kind == "for":
            name, words, body = parts
            values = self.positional[1:] if words is None else self.expand_words(words)
            self.status = 0
            for value in values:
                self.step()
                if "xtrace" in self.flags:
                    self.trace(io, f"for {name} in {' '.join(words) if words is not None else ' '.join(map(quote_word, values))}")
                self.put(name, None, value)
                if self._loop_body(body, io):
                    break
        elif kind == "cfor":
            header, body = parts
            start, condition, after = (header.split(";") + ["", ""])[:3]
            self.status = 0
            if start.strip():
                self.arithmetic(start)
            while not condition.strip() or self.arithmetic(condition):
                self.step()
                if self._loop_body(body, io):
                    break
                if after.strip():
                    self.arithmetic(after)
        elif kind in ("while", "until"):
            condition, body = parts
            code = 0
            while self.condition(condition, io) == (kind == "while"):
                self.step()
                stop = self._loop_body(body, io)
                code = self.status
                if stop:
                    break
            self.status = code
        elif kind == "case":
            self._case(parts[0], parts[1], io)
        elif kind == "function":
            self.functions[parts[0]] = parts[1]
            self.homes[parts[0]] = self.source
            self.status = 0
        elif self.dash:                                  # dash has neither [[ ]] nor (( ))
            name = "[[" if kind == "test" else (parts[0].split() or ["("])[0]
            io.err.write(f"{self.where()}: {name}: not found\n")
            self.status = 127
        elif kind == "test":
            self.status = 0 if self.conditional(parts[0], io) else 1
        elif kind == "arith":
            self.trace(io, f"(( {parts[0]} ))")
            try:
                self.status = 0 if self.arithmetic(parts[0]) else 1
            except Fatal:
                raise
            except VFSError as problem:
                self.complain(io, f"((: {problem}")
                self.status = 1

    def _case(self, subject: str, items: List[tuple], io: IO) -> None:
        value = self.expand_single(subject)
        self.trace(io, f"case {quote_word(value)} in")
        self.status, falling = 0, False
        for patterns, body, ending in items:
            if falling or any(self.pattern_match(value, p) for p in patterns):
                self.statements(body, io)
                if ending == ";;":
                    break
                falling = ending == ";&"

    def _loop_body(self, body: List[AndOr], io: IO) -> bool:
        """Runs a loop body once. True when the loop must stop."""
        self.looping += 1
        try:
            self.statements(body, io)
        except ControlFlow as flow:
            if flow.kind not in ("break", "continue"):
                raise
            if flow.value > 1:
                raise ControlFlow(flow.kind, flow.value - 1)
            return flow.kind == "break"
        finally:
            self.looping -= 1
        return False

    def simple(self, node: Simple, io: IO) -> None:
        words = node.words
        if words and words[0] in self.aliases and not self.nested:
            text = self.aliases[words[0]]
            words = text.split() + words[1:]
        self.captured = 0
        frame = self.vst.frame
        hidden: Dict[str, Tuple[Optional[str], bool]] = {}         # X=1 command: what X was before
        finish: Callable[[], None] = lambda: None
        try:
            try:                                                     # everything is expanded before the first redirection
                argv = self.expand_declaration(words) if words and words[0] in DECLARATIONS else self.expand_words(words)
                if not argv:
                    self.status = self.captured                      # $(false) without output is a command of its own
                for assignment in node.assignments:
                    name = ASSIGNMENT.match(assignment).group(1)
                    if argv:
                        hidden.setdefault(name, (frame.env.get(name), name in frame.exported))
                    self.assign(assignment, io)
                    if argv:
                        frame.exported.add(name)
            except VFSError as problem:
                self.abandon(problem, io)
            keeping = argv == ["exec"]
            opened = self.open_redirects(node.redirects, io, lasting=keeping, name=argv[0] if argv else "")
            if opened is None:
                if self.script and (keeping or self.dash and argv and argv[0] in DASH_FATAL):
                    raise ControlFlow("exit", self.status)
                return
            inner, finish = opened
            self.io = inner
            if not argv:
                return
            self.trace(io, " ".join(quote_word(a.replace("\0", "")) for a in argv))
            job = self.vst.procs.get(self.background_pid) if self.background_pid and self.jobs else None
            if job is not None and job.cmd == self.jobs[-1].text:     # ps shows the expanded words
                job.cmd = " ".join(argv[1:] if argv[0] in ("nohup", "setsid") and len(argv) > 1 else argv)
            if keeping:
                self._keep(io, inner)
            else:
                try:
                    self.status = self.invoke(argv, inner)
                    if self.died[0]:
                        (pid, signal), self.died = self.died, (0, 0)
                        self.report_death(pid, signal, node, io)
                except Fatal as problem:
                    self.abandon(problem, inner)
                except VFSError as problem:
                    self.complain(inner, f"{argv[0]}: {problem}")
                    self.status = 1
                self.last_word = argv[-1]
        finally:
            for name, (value, exported) in hidden.items():
                if value is None:
                    frame.env.pop(name, None)
                else:
                    frame.env[name] = value
                (frame.exported.add if exported else frame.exported.discard)(name)
            finish()

    def report_death(self, pid: int, signal: int, node: Simple, io: IO) -> None:
        """What a shell says when a signal ended the program it was waiting for."""
        text = DEATHS.get(signal, "") if node is not self.piped else ""      # bash reports the last part of a pipeline only
        self.line = node.line or self.line                           # the ended program may have been a shell with lines of its own
        if self.dash or not self.script or signal == 15:             # Ubuntu's bash is built without the long form for SIGTERM
            io.err.write(text + "\n" if text else "")
        elif text and signal != 13:
            self.complain(io, f"{pid:>5} {text:<24}{show_command(node)}")

    def _keep(self, io: IO, inner: IO) -> None:
        """exec without a command: its redirections stay for the rest of the shell."""
        for path in [p for p, pipe in self.vst.pipes.items() if pipe.reader]:
            self.consumers.append((*self.vst.pipes.pop(path).reader, io.copy(), io.out.chunks is self.result.chunks))
        io.adopt(inner.table())
        open_now = [stream.node.reader[1] for stream in io.table().values() if isinstance(stream, FileStream) and stream.node is not None and stream.node.reader]
        closed = [consumer for consumer in self.consumers if not any(consumer[1] is received for received in open_now)]
        self.consumers = [consumer for consumer in self.consumers if not any(consumer is other for other in closed)]
        for consumer in closed:                                      # its last writer is gone: it reads the end of the input
            self.feed(*consumer)
        self.status = 0

    # ------------------------------------------------------------------ variables and arrays
    def expand_declaration(self, words: List[str]) -> List[str]:
        """export, local ...: what follows '=' is one word, and name=( ) goes on unexpanded behind a mark."""
        out: List[str] = []
        for word in words:
            match = ASSIGNMENT.match(word)
            if not match:
                out += self.expand_words([word])
            elif word[match.end():].startswith("(") and word.endswith(")"):
                out.append(word[:match.end()] + "\0" + word[match.end():])
            else:
                out.append(word[:match.end()] + self.expand_single(word[match.end():]))
        return out

    def assign(self, text: str, io: IO) -> None:
        match = ASSIGNMENT.match(text)
        name, index, plus = match.groups()
        raw = text[match.end():]
        if raw.startswith("(") and raw.endswith(")") and index is None:
            self.assign_array(name, raw[1:-1], bool(plus))
            self.trace(io, text)
            return
        value = self.expand_single(raw)
        self.put(name, index, value, bool(plus))
        if "xtrace" in self.flags:
            self.trace(io, text[:match.end()] + (quote_word(value) if value else ""))

    def assign_array(self, name: str, body: str, append: bool = False) -> None:
        """name=(...), with plain words and with [key]=value."""
        if name in self.readonly:
            raise VFSError(f"{name}: {'is read only' if self.dash else 'readonly variable'}")
        env, words = self.vst.env, [t.value for t in tokenize(body) if t.kind in ("word", "io")]
        table: Dict[Any, str] = dict(self.arrays.get(name) or ({0: env[name]} if name in env and name not in self.maps else {})) if append else {}
        if name in self.maps and words and not re.match(rf"{SUBSCRIPT}\+?=", words[0]):
            plain = self.expand_words(words)                    # key value key value
            table.update(zip(plain[::2], plain[1::2] + [""]))
            words = []
        at = max(table, default=-1) + 1 if name not in self.maps else 0
        for word in words:                                  # the old elements stay readable: a=("${a[@]}" more)
            keyed = re.match(rf"{SUBSCRIPT}(\+?)=", word)
            if keyed:
                key, value = self.subscript(name, keyed.group(1)), self.expand_single(word[keyed.end():])
                table[key] = table.get(key, "") + value if keyed.group(2) else value
                at = key + 1 if isinstance(key, int) else at
                continue
            for value in self.expand_words([word]):
                table[at] = value
                at += 1
        self.arrays[name] = table
        first = table.get("0" if name in self.maps else 0)
        if first is None:
            env.pop(name, None)
        else:
            env[name] = first

    def put(self, name: str, index: Optional[str], value: str, append: bool = False) -> None:
        """Assigns a variable or one element of an array."""
        if name in self.readonly:
            raise VFSError(f"{name}: {'is read only' if self.dash else 'readonly variable'}")
        env = self.vst.env
        if name in self.integers:
            value = str(self.arithmetic(f"({self.element(name, index) or 0})+({value})" if append else value))
            append = False
        if "allexport" in self.flags:
            self.vst.frame.exported.add(name)
        if index is None and name not in self.arrays:
            env[name] = env.get(name, "") + value if append else value
            return
        key = self.subscript(name, index) if index is not None else "0" if name in self.maps else 0
        table = self.arrays.setdefault(name, {0: env[name]} if name in env else {})
        table[key] = table.get(key, "") + value if append else value
        if key in (0, "0"):
            env[name] = table[key]

    def store(self, target: str, value: str) -> None:
        """Assigns for read, printf -v and getopts: target is a name or name[subscript]."""
        match = ELEMENT.fullmatch(target)
        if not match:
            raise VFSError(f"`{target}': not a valid identifier")
        self.put(match.group(1), match.group(2), value)

    def subscript(self, name: str, raw: str) -> Any:
        """The key between [ ]: text for a map, otherwise a number; negative ones count from the end."""
        if name in self.maps:
            return self.expand_single(raw)
        key = self.arithmetic(raw)
        if key < 0:
            key += max(self.arrays.get(name) or {-1: ""}) + 1
            if key < 0:
                raise VFSError(f"{name}[{raw}]: bad array subscript")
        return key

    def table(self, name: str) -> Dict[Any, str]:
        """The elements of an array. A plain variable is an array with one element."""
        found = self.arrays.get(name)
        return found if found is not None else {0: self.variable(name)} if self.is_set(name) else {}

    def keys(self, name: str) -> List[Any]:
        return sorted(self.table(name), key=bucket if name in self.maps else None)

    def element(self, name: str, index: Optional[str] = None) -> Optional[str]:
        """Value of a variable or of an array element. None when it is not set."""
        if index is None:
            return self.variable(name) if self.is_set(name) else None
        return self.table(name).get(self.subscript(name, index))

    def remember(self, name: str) -> None:
        """local: keeps the outer variable until the function returns."""
        kept, frame = self.locals[-1][1], self.vst.frame
        if name in kept:
            return
        groups = (frame.exported, self.maps, self.integers, self.readonly)
        kept[name] = (frame.env.pop(name, None), self.arrays.pop(name, None), [name in group for group in groups])
        for group in groups[1:]:
            group.discard(name)

    def forget(self, kept: Dict[str, tuple]) -> None:
        """The function returns: its local names give way to the outer ones."""
        frame = self.vst.frame
        for name, (value, table, member) in kept.items():
            for store, old in ((frame.env, value), (self.arrays, table)):
                if old is None:
                    store.pop(name, None)
                else:
                    store[name] = old
            for group, inside in zip((frame.exported, self.maps, self.integers, self.readonly), member):
                (group.add if inside else group.discard)(name)

    @property
    def letters(self) -> str:
        """$-"""
        if self.dash:
            return "".join(letter for letter in "eimnsxvCabu" if (letter == "s" and self.mode == "s") or (letter == "i" and not self.script) or LETTERS.get(letter) in self.flags)
        order = "abefhikmnptuvxBCEHPT"
        return "".join(letter for letter in order if LETTERS.get(letter) in self.flags or (letter == "i" and not self.script)) + self.mode

    # ------------------------------------------------------------------ redirections
    def open_redirects(self, redirects: List[Redirect], io: IO, lasting: bool = False, name: str = "") -> Optional[Tuple[IO, Callable[[], None]]]:
        """The IO after all redirections, and a function that flushes files. None when one failed.

        lasting: for exec, whose files stay open: every write goes to the file at once."""
        if not redirects:
            return io, lambda: None
        table = io.table()
        files: List[Tuple[str, List[Tuple[int, str]]]] = []

        def writer(path: str, append: bool) -> Stream:
            special = DESCRIPTOR.fullmatch(path)
            number = int(special.group(1)) if special else {"/dev/stdout": 1, "/dev/stderr": 2}.get(path, -1)
            if number >= 0:
                return duplicate(number, str(number))
            if path in ("/dev/tty", "/dev/pts/0"):
                if not self.interactive:
                    raise VFSError("No such device or address")
                return Stream(self, self.result.chunks, 1)
            if path == "/dev/full":
                files.append((path, []))
                return Stream(self, files[-1][1], 1)
            if path.startswith(("/dev/tcp/", "/dev/udp/")):
                target = path.split("/")
                host, port = (target + ["", ""])[3:5]
                self.observe("connect", f"{host}:{port}")
                self.delay(3.1)
                raise VFSError(f"connect: Connection timed out\n{self.where()}: {path}: Connection timed out")
            node = self.vst.write_file(path, "", append=append)
            if lasting or isinstance(node, Pipe):
                return FileStream(self, path)
            sink: List[Tuple[int, str]] = []
            files.append((path, sink))
            return Stream(self, sink, 1)

        def reader(path: str, create: bool) -> Stdin:
            special = DESCRIPTOR.fullmatch(path)
            if path == "/dev/stdin" or special:
                return duplicate(int(special.group(1)) if special else 0, path)
            if path in ("/dev/tty", "/dev/pts/0"):
                return Stdin(None if self.interactive else "")
            if path.startswith(("/dev/tcp/", "/dev/udp/")):
                writer(path, False)
            if create and not self.vst.exists(path):
                self.vst.write_file(path, "")
            return Stdin(self.vst.read_file(path), is_file=True)

        def duplicate(number: int, label: str) -> Any:
            if number not in table:
                raise VFSError("Bad file descriptor")
            return table[number]

        def one_word(raw: str) -> str:
            if self.dash:
                return self.expand_single(raw)
            words = self.expand_words([raw])
            if len(words) != 1:
                raise VFSError("ambiguous redirect")
            return words[0]

        for item in redirects:
            target, op = item.target, item.op
            try:
                if op == "<<":
                    if item.warning and not self.dash:
                        io.err.write(f"{self.script or 'bash'}: {item.warning}\n")
                    table[item.fd or 0] = Stdin(self.expand_heredoc(item.body or "") if item.expand_body else item.body or "")
                elif op == "<<<":
                    table[item.fd or 0] = Stdin(self.expand_single(target) + "\n")
                elif op in (">&", "<&"):
                    target = one_word(target)
                    fd = item.fd if item.fd is not None else 1 if op == ">&" else 0
                    if target == "-":
                        if fd > 2:
                            table.pop(fd, None)
                        else:
                            table[fd] = Stream(self, [], 1) if fd else Stdin("")
                    elif re.fullmatch(r"\d+", target):
                        table[fd] = duplicate(int(target), target)
                    elif op == ">&":
                        table[1] = table[2] = writer(target, False)
                    else:
                        raise VFSError("ambiguous redirect")
                else:
                    target = one_word(target)
                    if op in ("<", "<>"):
                        table[item.fd or 0] = reader(target, op == "<>")
                    elif op in ("&>", "&>>"):
                        table[1] = table[2] = writer(target, op == "&>>")
                    else:
                        if op == ">" and "noclobber" in self.flags and self.vst.exists(target) and self.vst.lookup(target).kind == "file":
                            raise VFSError("cannot overwrite existing file")
                        table[1 if item.fd is None else item.fd] = writer(target, op == ">>")
            except Fatal:
                raise
            except VFSError as problem:
                text = str(problem)
                if self.dash and "file descriptor" not in text:
                    making = op not in ("<", "<<", "<<<", "<&")
                    text = {"No such file or directory": "Directory nonexistent" if making else "No such file", "Not a directory": "Directory nonexistent" if making else "No such file",
                            "cannot overwrite existing file": "File exists"}.get(text, text)
                    target = f"cannot {'create' if making else 'open'} {target}"
                self.complain(io, text if "\n" in text else f"{target}: {text}")
                self.status = 2 if self.dash else 1
                return None
        if not isinstance(table[0], Stdin):                      # 0>&1: a terminal can be read through any descriptor
            table[0] = Stdin(None if self.interactive and table[0].chunks is self.result.chunks else "")
        for fd in (1, 2):
            if isinstance(table[fd], Stdin):
                table[fd] = Stream(self, self.result.chunks if table[fd].is_tty else [], fd)

        def finish() -> None:
            for path, sink in files:
                if sink and path == "/dev/full":
                    message, self.status = FULL_DISK.get(name.split("/")[-1], ("{n}: write error: No space left on device", 1))
                    message = message.replace("{n}", name)
                    if name in BUILTINS:
                        self.complain(io, message)
                    else:
                        io.err.write(message + "\n")
                elif sink:
                    try:
                        self.vst.write_file(path, "".join(t for _, t in sink), append=True)
                    except VFSError as problem:
                        self.complain(io, f"{path}: {problem}")
                        self.status = 1
        out = io.copy()
        out.adopt(table)
        return out, finish

    # ------------------------------------------------------------------ command dispatch
    def invoke(self, argv: List[str], io: IO, functions: bool = True) -> int:
        """Runs one command that is already expanded. Order: function, builtin, $PATH."""
        self.step()
        name, args = argv[0], argv[1:]
        if functions and name in self.functions:
            return self._call_function(name, args, io)
        if name in BUILTINS and not (self.dash and name in BASH_ONLY):
            return BUILTINS[name](Call(self, name, args, io))
        return self.run_program(name, args, io)

    def _call_function(self, name: str, args: List[str], io: IO) -> int:
        saved, self.positional = self.positional, [self.positional[0]] + args
        looping, self.looping = self.looping, 0
        source, self.source = self.source, self.homes.get(name, self.source)
        self.depth += 1
        self.locals.append((name, {}))
        try:
            if self.depth > MAX_CALL_DEPTH:
                self.complain(io, "fork: retry: Resource temporarily unavailable")
                raise BudgetExceeded
            self.execute(self.functions[name], io)
        except ControlFlow as flow:
            if flow.kind != "return":
                raise
            self.status = flow.value & 255
        finally:
            self.depth -= 1
            self.positional, self.looping, self.source = saved, looping, source
            self.forget(self.locals.pop()[1])
        return self.status

    def find_program(self, name: str) -> Optional[Tuple[str, VNode]]:
        for folder in self.vst.env.get("PATH", "").split(":"):
            path = f"{folder or '.'}/{name}"
            try:
                node = self.vst.lookup(path)
            except VFSError:
                continue
            if node.kind == "file" and self.vst.may(node, 1):
                return path, node
        return None

    def run_program(self, name: str, args: List[str], io: IO) -> int:
        if "/" in name:
            try:
                node = self.vst.lookup(name)
                if node.kind == "dir":
                    raise VFSError("Is a directory" if not self.dash else "Permission denied")
                if not self.vst.may(node, 1):
                    raise VFSError("Permission denied")
            except VFSError as problem:
                missing = str(problem) in ("No such file or directory", "Not a directory")
                self.complain(io, f"{name}: {'not found' if self.dash and missing else problem}")
                return 127 if missing else 126
            return self.run_node(name, node, args, io)
        found = self.find_program(name)
        if found:
            return self.run_node(found[0], found[1], args, io)
        hint = COMMAND_HINTS.get(name)
        if not self.vst.env.get("PATH") and not self.dash:                  # without a $PATH bash looks in the current folder only
            self.complain(io, f"{name}: No such file or directory")
        elif self.script or self.dash:
            self.complain(io, f"{name}: not found" if self.dash else f"{quote_word(name) if re.search(r'[^ -~]', name) else name}: command not found")
        elif name == "python":
            io.err.write("Command 'python' not found, did you mean:\n  command 'python3' from deb python3\n  command 'python' from deb python-is-python3\n")
        elif hint:
            io.err.write(f"Command '{name}' not found, but can be installed with:\n{'' if self.vst.current_uid == 0 else 'sudo '}apt install {hint}\n")
        else:
            io.err.write(f"{name}: command not found\n")
        return 127

    def run_node(self, path: str, node: VNode, args: List[str], io: IO) -> int:
        """Runs a file of the virtual disk: a known program, a script, or a dropped payload."""
        program = node.program
        if program == "busybox" and path.split("/")[-1] != "busybox" and path.split("/")[-1] in COMMANDS:
            program = path.split("/")[-1]
        if program:
            handler = COMMANDS.get(program) or BUILTINS.get(program)
            shown = path if "/" in path and not path.startswith(("/usr/", "/bin/", "/sbin/")) else path.split("/")[-1]
            if handler:
                return handler(Call(self, shown, args, io))
            return self.generate([program] + args, io)
        content = node.content
        if content.startswith("\x7fELF") or node.fixed_size is not None:
            self.observe("payload", node.sha256)
            printed = re.search(r"\0\.rodata\0(.*?)\0\.eh_frame\0", content, re.S)
            if printed:                             # compiled here from a source that only prints text
                io.out.write(printed.group(1))
                return 0
            line = " ".join([path] + args)
            miner = re.search(r"xmr|stratum\+?\w*://|--donate-level|--algo\b|--coin\b", line)
            self.vst.spawn(line, stat="Sl", cpu=780.0 if miner else 0.3, exe=self.vst.abspath(path))
            return self.generate(["xmrig"] + args, io) if miner else 0
        first = content.split("\n", 1)[0]
        if "\0" in first[:80]:
            self.complain(io, f"{path}: cannot execute binary file: Exec format error")
            return 126
        words = [word for word in re.split(r"[ \t]+", first[2:]) if word] if first.startswith("#!") else []
        if words and not self.vst.exists(words[0]):                        # also when the line ends the Windows way
            if self.dash:
                self.complain(io, f"{path}: not found")
                return 127
            io.err.write(f"{self.source or self.script or self.where()}: {path}: {words[0].replace(chr(13), '^M')}: bad interpreter: No such file or directory\n")
            return 126
        if words and words[0].endswith("/env"):
            split = words[1:2] == ["-S"]
            words = words[2:] if split else words[1:]
            wanted = words[0] if split and words else " ".join(words)
            if not self.find_program(wanted) and "/" not in wanted:
                io.err.write(f"/usr/bin/env: ‘{wanted.replace(chr(13), chr(92) + 'r')}’: No such file or directory\n" + ("/usr/bin/env: use -[v]S to pass options in shebang lines\n" if " " in wanted else ""))
                return 127
        interpreter = words[0].split("/")[-1] if words else "bash"
        if not re.search(r"sh$|busybox$", interpreter):
            handler = COMMANDS.get(interpreter)
            return handler(Call(self, interpreter, words[1:] + [path] + args, io)) if handler else self.generate([interpreter, path] + args, io)
        flags = {LETTERS[letter] for word in words[1:] if word.startswith("-") for letter in word[1:] if letter in LETTERS}
        return self.run_script(content, io, path, args, shell="sh" if interpreter in ("sh", "dash", "busybox") else "bash", flags=flags)

    def run_script(self, text: str, io: IO, name: str = "bash", args: Optional[List[str]] = None, shell: str = "", flags: Optional[Set[str]] = None, mode: str = "") -> int:
        """Runs shell text in a child shell. It inherits the exported variables, nothing else."""
        shell = shell or ("sh" if name in ("sh", "dash", "ash") else "bash")
        dash = shell in ("sh", "dash", "ash")
        program, problem = parse_script(text, dash)
        own, parent = io.copy(), self.vst.shell_pid

        def body() -> None:
            frame = self.vst.frame
            frame.env = {key: value for key, value in frame.env.items() if key in frame.exported}
            self.arrays = copy.deepcopy(START_ARRAYS) if not dash else {}
            self.maps, self.readonly, self.integers, self.locals, self.folders = set(), set(), set(), [], []
            self.functions = {key: value for key, value in self.functions.items() if key in self.passed}
            self.homes = {key: "environment" for key in self.functions}
            self.forks, self.layer = [], 0
            self.positional = [name] + list(args or [])
            self.script, self.is_dash, self.mode, self.sourcing = name, dash, mode, 0
            self.source = name if not mode else ""
            self.flags = (set() if dash else set(SCRIPT_FLAGS)) | (flags or set())
            self.option_at = (0, 1)
            self.status = 0
            self.vst.shell_pid = self.vst.spawn(" ".join([shell] + (["-c", text] if mode == "c" else [name] if not mode else []) + list(args or []))[:4000]).pid
            if "noexec" not in self.flags:
                self.source_lines(program, own)
            if problem:
                self.line = 1
                self.syntax_error(problem, text, own)
        try:
            self.subshell(body, own)
        except VFSError as failure:
            self.complain(io, str(failure))
            return 254
        finally:
            if self.vst.shell_pid != parent:
                self.vst.end_process(self.vst.shell_pid)
                self.vst.shell_pid = parent
        return self.status

    def generate(self, argv: List[str], io: IO) -> int:
        """Slow path: cloud, container and compiler tools, and programs nobody implemented."""
        self.result.slow_path = True
        if self.slow_path is None:
            io.err.write(f"{argv[0]}: command not found\n")
            return 127
        return self.slow_path.run(Call(self, argv[0], argv[1:], io)) & 255

    def capture(self, text: str, whole: bool = False) -> str:
        """Command substitution. whole keeps the last newlines and NUL bytes, for <( )."""
        chunks: List[Tuple[int, str]] = []
        own = IO(self.io.stdin, Stream(self, chunks, 1), self.io.err, dict(self.io.more))
        try:
            program = parse(text, self.dash)
        except ShellSyntaxError as problem:
            raise VFSError(f"command substitution: {problem}")
        only = program[0].first.commands[0] if len(program) == 1 and not program[0].rest and len(program[0].first.commands) == 1 else None
        self.level += 1
        try:
            if isinstance(only, Simple) and not only.words and not only.assignments and [r.op for r in only.redirects] == ["<"]:
                opened = self.open_redirects(only.redirects, own)           # $(< file)
                self.status = 1 if opened is None else 0
                chunks = [(1, opened[0].stdin.read())] if opened else []
            else:
                def body() -> None:
                    self.flags.discard("errexit")
                    self.statements(program, own)
                self.subshell(body, own)
            self.captured = self.status
        finally:
            self.level -= 1
        found = "".join(t for _, t in chunks)
        return found if whole else found.replace("\0", "").rstrip("\n")

    def process_substitution(self, kind: str, text: str) -> str:
        """<(command) and >(command): a path that stands for the output or the input of the command."""
        status, received = self.status, []
        try:
            program = parse(text)
        except ShellSyntaxError as problem:
            raise VFSError(str(problem))
        content = self.capture(text, whole=True) if kind == "<" else ""
        self.status = status
        path = f"/dev/fd/{63 - len(self.vst.pipes) + self.fixed_pipes}"
        self.vst.pipes[path] = Pipe(path.split("/")[-1], lambda: content, received.append, None if kind == "<" else (program, received))
        return path

    # ------------------------------------------------------------------ expansion
    def expand_words(self, words: List[str]) -> List[str]:
        out: List[str] = []
        for raw in words:
            for piece in brace_expand(raw) if "braceexpand" in self.flags else [raw]:
                out.extend(self.expand_fields(piece))
        return out

    def expand_single(self, raw: str) -> str:
        """Expansion without field splitting or globbing: assignments and redirect targets."""
        return flat(self.segments(self.tilde(raw)))

    def expand_heredoc(self, body: str) -> str:
        return flat(self.segments(body.replace('\\"', '\\\\"'), in_quotes=True))

    def tilde(self, raw: str) -> str:
        match = re.match(r"^~([A-Za-z_][\w-]*)?(?=/|$)", raw)
        if not match:
            return raw
        if match.group(1):
            entry = self.vst.user_entry(match.group(1))
            return entry["home"] + raw[match.end():] if entry else raw
        return self.vst.env.get("HOME", "/") + raw[match.end():]

    def expand_fields(self, raw: str) -> List[str]:
        out: List[str] = []
        field: List[Tuple[str, bool]] = []
        solid = False                      # the field exists even when it is empty ("" or '')
        blank = False                      # a blank has just ended a field: a separator after it belongs to that blank

        def close() -> None:
            nonlocal field, solid
            if field or solid:
                out.extend(self.finish_field(field))
            field, solid = [], False

        separators = self.vst.env.get("IFS", " \t\n")
        for segment in self.segments(self.tilde(raw)):
            if segment is NOTHING:
                continue
            if segment is BORDER or segment is GAP:
                close()
                solid = segment is BORDER
                continue
            text, quoted, split = segment
            solid = solid or quoted
            if not split:
                if text:
                    field.append((text, quoted))
                    blank = False
                continue
            part = ""
            for char in text:
                if char not in separators:
                    part += char
                    blank = False
                    continue
                if part:
                    field.append((part, False))
                    part = ""
                if field or solid:
                    close()
                    blank = char in " \t\n"
                elif char not in " \t\n":
                    if not blank:
                        out.append("")
                    blank = False
            if part:
                field.append((part, False))
        close()
        return out

    def finish_field(self, parts: List[Tuple[str, bool]]) -> List[str]:
        plain = "".join(t for t, _ in parts)
        if "noglob" in self.flags or not any(not quoted and re.search(r"[*?\[]", t) for t, quoted in parts):
            return [plain]
        pattern = "".join(re.sub(r"([*?\[\]])", r"[\1]", t) if quoted else t for t, quoted in parts)
        return self.glob(pattern) or ([] if "nullglob" in self.flags else [plain])

    def glob(self, pattern: str) -> List[str]:
        parts = pattern.split("/")
        found = ["/"] if pattern.startswith("/") else [""]
        for part in [p for p in parts if p]:
            matches: List[str] = []
            rule = re.compile(glob_regex(part), re.S) if re.search(r"[*?\[]", part) else None
            for base in found:
                self.step()
                if rule is None:
                    candidate = base + part
                    if self.vst.exists(candidate):
                        matches.append(candidate + "/")
                    continue
                try:
                    folder = self.vst.lookup(base or ".")
                    names = [n.name for n in self.vst.entries(folder)] if folder.kind == "dir" else []
                except VFSError:
                    continue
                hidden = part.startswith(".")
                for name in ([".", ".."] if hidden else []) + names:
                    if (hidden or not name.startswith(".") or "dotglob" in self.flags) and rule.fullmatch(name):
                        matches.append(base + name + "/")
            found = matches
        return sorted(f[:-1] if f != "/" else f for f in found)

    def segments(self, raw: str, in_quotes: bool = False) -> List[Segment]:
        """Splits a raw word into (text, quoted, subject to field splitting)."""
        out: List[Segment] = []
        i, size = 0, len(raw)
        literal = ""

        def flush() -> None:
            nonlocal literal
            if literal:
                out.append((literal, in_quotes, False))
                literal = ""

        while i < size:
            char = raw[i]
            if char == "\\":
                following = raw[i + 1:i + 2]
                if in_quotes and following not in ("$", "`", '"', "\\", "\n"):
                    literal += char
                    i += 1
                    continue
                flush()
                if following != "\n":
                    out.append((following or "\\", True, False))
                i += 2
            elif char == "'" and not in_quotes:
                flush()
                end = raw.index("'", i + 1)
                out.append((raw[i + 1:end], True, False))
                i = end + 1
            elif char == '"' and not in_quotes:
                flush()
                end = skip_quoted(raw, i)
                out.extend(self.segments(raw[i + 1:end - 1], in_quotes=True) or [("", True, False)])
                i = end
            elif char in "$`":
                flush()
                parts, i = self.dollar(raw, i, in_quotes)
                out.extend(parts)
            elif char in "<>" and raw[i + 1:i + 2] == "(" and not in_quotes:
                flush()
                end = skip_balanced(raw, i + 1)
                out.append((self.process_substitution(char, raw[i + 2:end - 1]), True, False))
                i = end
            else:
                literal += char
                i += 1
        flush()
        return out

    def spread(self, values: List[str], in_quotes: bool, star: bool = False) -> List[Segment]:
        """The segments of a list: a field for each value, or one field for all of them in "$*"."""
        if in_quotes and star:
            values = [self.vst.env.get("IFS", " ")[:1].join(values)]
        elif in_quotes and not values:
            return [NOTHING]
        out: List[Segment] = []
        for at, value in enumerate(values):
            if at:
                out.append(BORDER if in_quotes else GAP)
            out.append((value, in_quotes, not in_quotes))
        return out

    def dollar(self, raw: str, i: int, in_quotes: bool) -> Tuple[List[Segment], int]:
        """The expansion that starts at i, and the index after it."""
        if raw[i] == "`":
            end = skip_quoted(raw, i)
            return self.spread([self.capture(re.sub(r"\\([`\\$])", r"\1", raw[i + 1:end - 1]))], in_quotes), end
        following = raw[i + 1:i + 2]
        if following == "(":
            end = skip_balanced(raw, i + 1)
            inner = raw[i + 2:end - 1]
            if inner.startswith("(") and inner.endswith(")") and skip_balanced(inner, 0) == len(inner):
                return self.spread([str(self.arithmetic(inner[1:-1]))], in_quotes), end
            return self.spread([self.capture(inner)], in_quotes), end
        if following == "{":
            end = skip_balanced(raw, i + 1)
            return self.parameter(raw[i + 2:end - 1], in_quotes), end
        if following == "'" and not in_quotes and not self.dash:
            end = skip_quoted(raw, i)
            return [(ansi_c(raw[i + 2:end - 1]), True, False)], end
        if following == '"' and not in_quotes and not self.dash:
            return [], i + 1
        match = NAME.match(raw, i + 1)
        name = match.group() if match else following if following and following in "0123456789?$!#@*-" else ""
        if not name:
            return [("$", in_quotes, False)], i + 1
        end = i + 1 + len(name)
        if name in ("@", "*"):
            return self.spread(self.positional[1:], in_quotes, name == "*"), end
        return self.spread([self.needed(name)], in_quotes), end

    def variable(self, name: str) -> str:
        if name == "0" and len(self.vst.frames) > 1 and self.positional[0] == "-bash" and not self.vst.frame.login:
            return self.vst.frame.shell
        if name.isdigit():
            index = int(name)
            return self.positional[index] if index < len(self.positional) else ""
        env = self.vst.env
        if name in env:
            return env[name]
        if name in self.arrays:
            return self.arrays[name].get("0" if name in self.maps else 0, "")
        if name in SPECIAL and not (self.dash and name not in DASH_SPECIAL):
            return SPECIAL[name](self)
        return ""

    def is_set(self, name: str) -> bool:
        if name.isdigit():
            return int(name) < len(self.positional)
        if name in self.arrays and name not in self.vst.env:
            return ("0" if name in self.maps else 0) in self.arrays[name]
        return name in self.vst.env or (name in SPECIAL and self.variable(name) != "")

    def needed(self, name: str, index: Optional[str] = None) -> str:
        """The value of $name. Under 'set -u' an unset name is an error."""
        value = self.element(name, index)
        if value is None and "nounset" in self.flags and name not in ("@", "*", "#", "-", "$", "?"):
            raise Fatal(f"{name}: parameter not set" if self.dash else f"{'$' if name.isdigit() else ''}{name}{f'[{index}]' if index else ''}: unbound variable")
        return value or ""

    def parameter(self, body: str, in_quotes: bool) -> List[Segment]:
        """${...}"""
        match = PARAMETER.match(body)
        if not match or self.dash and (match.group(1) == "!" or match.group(3) is not None or not re.match(r"$|:?[-=+?]|[%#]", body[match.end():])):
            raise Fatal("Bad substitution") if self.dash else VFSError(f"${{{body}}}: bad substitution")
        flag, name, index = match.groups()
        rest = body[match.end():]
        if flag == "!":
            if index in ("@", "*") and not rest:
                return self.spread([str(key) for key in self.keys(name)], in_quotes, index == "*")
            if rest in ("@", "*") and index is None and NAME.fullmatch(name):
                return self.spread(sorted(n for n in {*self.vst.env, *self.arrays, *OWN_NAMES} if n.startswith(name)), in_quotes, rest == "*")
            target = self.element(name, index)
            match = PARAMETER.fullmatch(target or "")
            if not match or match.group(1):
                raise VFSError(f"{target}: invalid variable name" if target else f"{name}: invalid indirect expansion")
            _, name, index = match.groups()
        star = name == "*" or index == "*"
        listed = star or name == "@" or index == "@"
        found = None if listed else self.element(name, index)
        values = (self.positional[1:] if name in "@*" else [self.table(name)[key] for key in self.keys(name)]) if listed else [found or ""]

        test = re.match(r"(:?)([-=+?])", rest) if flag != "#" else None
        if test:
            word, colon = rest[test.end():], bool(test.group(1))
            unset = not values if listed else found is None
            unset = unset or (colon and not "".join(values))
            if unset == (test.group(2) == "+"):
                return self.spread([""] if unset else values, in_quotes, star)
            replaced = self.segments(drop_quotes(word), in_quotes=True) if in_quotes else [s if s[1] or s[0][:1] == "\0" else (s[0], False, True) for s in self.segments(self.tilde(word))]
            if test.group(2) in "=?":
                text = flat(replaced)
                if test.group(2) == "?":
                    raise Fatal(f"{name}: {text or ('parameter null or not set' if colon else 'parameter not set')}")
                self.put(name, index, text)
            return replaced or ([("", True, False)] if in_quotes else [])

        if not listed:
            values = [self.needed(name, index)]
        if flag == "#":
            if rest:
                raise VFSError(f"${{{body}}}: bad substitution")
            return self.spread([str(len(values) if listed else len(values[0]))], in_quotes)
        if rest.startswith(":"):
            offset, _, length = cut(rest[1:], ":")
            start = self.arithmetic(offset) if offset.strip() else 0
            count = self.arithmetic(length) if length.strip() else None
            if listed:
                values = self._slice(name, start, count)
            else:
                value = values[0]
                start = max(0, len(value) + start) if start < 0 else start
                values = [value[start:] if count is None else value[start:count] if count < 0 else value[start:start + count]]
        elif rest:
            values = [self._modify(value, rest, body) for value in values]
        return self.spread(values, in_quotes, star)

    def _slice(self, name: str, start: int, count: Optional[int]) -> List[str]:
        """${@:2:3} and ${array[@]:1:2}. For the arguments, number 0 is the name of the script."""
        if count is not None and count < 0:
            raise VFSError(f"{count}: substring expression < 0")
        table = dict(enumerate(self.positional)) if name in "@*" else dict(enumerate(self.table(name)[key] for key in self.keys(name))) if name in self.maps else self.table(name)
        if start < 0:
            start += max(table, default=-1) + 1
            if start < 0:
                return []
        chosen = [table[key] for key in sorted(table) if key >= start]
        return chosen if count is None else chosen[:count]

    def _modify(self, value: str, rest: str, body: str) -> str:
        """The operators that change one value: # ## % %% / // ^ ^^ , ,, and @."""
        head, twice = rest[0], rest[1:2] == rest[0]
        text = rest[2 if twice else 1:]
        if head in "#%":
            return trim(value, glob_regex(self.expand_pattern(text)), head == "#", twice)
        if head == "/":
            anchor = text[:1] if text[:1] in ("#", "%") and not twice else ""
            old, _, new = cut(text[len(anchor):], "/")
            if not old and not anchor:
                return value
            pattern, replacement = glob_regex(self.expand_pattern(old)), flat(self.segments(new))
            pattern = rf"\A(?:{pattern})" if anchor == "#" else rf"(?:{pattern})\Z" if anchor == "%" else pattern
            return re.sub(pattern, lambda _: replacement, value, count=0 if twice else 1, flags=re.S)
        if head in "^,":
            rule, change = re.compile(glob_regex(self.expand_pattern(text)) if text else ".", re.S), str.upper if head == "^" else str.lower
            return "".join(change(char) if (twice or not at) and rule.fullmatch(char) else char for at, char in enumerate(value))
        if head == "@" and text in ("Q", "U", "L", "u", "E"):
            return {"Q": lambda: "'" + value.replace("'", "'\\''") + "'", "U": value.upper, "L": value.lower, "u": lambda: value[:1].upper() + value[1:], "E": lambda: ansi_c(value)}[text]()
        raise VFSError(f"${{{body}}}: bad substitution")

    def expand_pattern(self, raw: str) -> str:
        return "".join(re.sub(r"([*?\[\]])", r"[\1]", t) if quoted else t for t, quoted, _ in self.segments(raw) if not t.startswith("\0"))

    def pattern_match(self, value: str, raw: str) -> bool:
        return re.fullmatch(glob_regex(self.expand_pattern(raw)), value, re.S | (re.I if "nocasematch" in self.flags else 0)) is not None

    # ------------------------------------------------------------------ [[ ]] and (( ))
    def conditional(self, words: List[str], io: IO) -> bool:
        """[[ ... ]]. The side that && or || skips is read, but not expanded."""
        tokens = list(words)
        idle = 0

        def either() -> bool:
            nonlocal idle
            value = both()
            while tokens and tokens[0] == "||":
                tokens.pop(0)
                idle += value
                right = both()
                idle -= value
                value = value or right
            return value

        def both() -> bool:
            nonlocal idle
            value = single()
            while tokens and tokens[0] == "&&":
                tokens.pop(0)
                idle += not value
                right = single()
                idle -= not value
                value = value and right
            return value

        def single() -> bool:
            if not tokens:
                return False
            head = tokens.pop(0)
            if head == "!":
                return not single()
            if head == "(":
                value = either()
                if tokens:
                    tokens.pop(0)
                return value
            if re.fullmatch(r"-[a-zA-Z]", head) and tokens and tokens[0] not in ("&&", "||", ")"):
                raw = tokens.pop(0)
                if idle:
                    return False
                operand = self.expand_single(raw)
                self.trace(io, f"[[ {head} {quote_word(operand)} ]]")
                return file_test(self, head, operand)
            op = tokens.pop(0) if tokens and tokens[0] not in ("&&", "||", ")") else ""
            raw = tokens.pop(0) if op and tokens else ""
            while op == "=~" and tokens and tokens[0] not in ("&&", "||"):
                raw += tokens.pop(0)
            if idle:
                return False
            left = self.expand_single(head)
            if "xtrace" in self.flags:
                self.trace(io, f"[[ {quote_word(left)} {op} {quote_word(self.expand_single(raw))} ]]" if op else f"[[ -n {quote_word(left)} ]]")
            if not op:
                return bool(left)
            if op in ("==", "=", "!="):
                return self.pattern_match(left, raw) == (op != "!=")
            if op == "=~":
                return self._rematch(left, raw)
            right = self.expand_single(raw)
            if op in ("-eq", "-ne", "-lt", "-le", "-gt", "-ge"):
                left, right = str(self.arithmetic(left)), str(self.arithmetic(right))
            return compare(self, left, op, right)
        return either()

    def _rematch(self, left: str, raw: str) -> bool:
        """[[ text =~ expression ]]: quoted parts are plain text, the groups land in BASH_REMATCH."""
        from .command_support import safe_regex
        try:
            found = safe_regex("".join(re.escape(t) if quoted else t for t, quoted, _ in self.segments(raw)), basic=False).search(left[:65536])
        except VFSError:
            found = None
        self.arrays["BASH_REMATCH"] = {at: part or "" for at, part in enumerate((found.group(), *found.groups()))} if found else {}
        return found is not None

    def arithmetic(self, text: str) -> int:
        text = flat(self.segments(text, in_quotes=True)) if re.search(r"[$`\\]", text) else text
        try:
            return Arithmetic(self, text).value()
        except Fatal:
            raise
        except VFSError as problem:
            if not self.dash:
                raise
            why = "division by zero" if "division" in str(problem) else "expecting EOF" if "in expression" in str(problem) else "expecting primary"
            raise Fatal(f'arithmetic expression: {why}: "{text}"')


def flat(segments: List[Segment]) -> str:
    """The text of a word that is not split into fields. "$@" is joined with blanks."""
    return "".join(" " if segment is BORDER or segment is GAP else "" if segment is NOTHING else segment[0] for segment in segments)


def cut(text: str, mark: str) -> Tuple[str, str, str]:
    """str.partition that passes over quotes, escapes and $ constructs."""
    i = 0
    while i < len(text):
        if text[i] == mark:
            return text[:i], mark, text[i + 1:]
        i = skip_quoted(text, i) if text[i] in "\\'\"`$" else i + 1
    return text, "", ""


def drop_quotes(text: str) -> str:
    """The word of "${x:-word}": double quotes inside double quotes only group."""
    out, i = "", 0
    while i < len(text):
        end = skip_quoted(text, i) if text[i] in "\\`$" else i + 1
        out += "" if text[i] == '"' else text[i:end]
        i = end
    return out


def trim(value: str, pattern: str, front: bool, longest: bool) -> str:
    """${x#pattern} and its relatives. pattern is a regular expression made by glob_regex."""
    if front:
        found = re.match(pattern if longest else re.sub(r"\.\*(?!\?)", ".*?", pattern), value, re.S)
        return value[found.end():] if found else value
    rule = re.compile(rf"(?:{pattern})\Z", re.S)
    if longest:
        found = rule.search(value)
        return value[:found.start()] if found else value
    return next((value[:at] for at in range(len(value), -1, -1) if rule.match(value, at)), value)


def bucket(key: str) -> int:
    """Place of a key in the hash table of bash (FNV-1, 1024 slots): it decides the order of "${!map[@]}"."""
    value = 2166136261
    for byte in to_bytes(key):
        value = (value * 16777619 & 0xFFFFFFFF) ^ byte
    return value & 1023


def quote_word(text: str) -> str:
    """A word as 'set -x' prints it."""
    if re.search(r"[\x00-\x1f\x7f]", text):
        return "$'" + "".join({"\n": "\\n", "\t": "\\t", "\r": "\\r", "'": "\\'", "\\": "\\\\", "\x1b": "\\E"}.get(char, char if char >= " " else f"\\{ord(char):03o}") for char in text) + "'"
    if not text or re.search(r"[\s'\"\\|&;()<>!{}*\[?\]^$`]|^[~#]", text):
        return "'" + text.replace("'", "'\\''") + "'"
    return text


GLOB_CLASSES = {"alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "upper": "A-Z", "lower": "a-z", "space": " \t\n\r\f\v", "blank": " \t", "punct": "#-/:-@!\"[-`{-~", "xdigit": "0-9a-fA-F", "cntrl": "\x01-\x1f\x7f", "word": "a-zA-Z0-9_"}


@lru_cache(maxsize=1024)
def glob_regex(pattern: str) -> str:
    """A file name pattern as a regular expression."""
    for name, chars in GLOB_CLASSES.items():
        pattern = pattern.replace(f"[:{name}:]", chars)
    return re.sub(r"^\(\?s:(.*)\)(\\Z|\\z)$", r"\1", fnmatch.translate(pattern.replace("[^", "[!")), flags=re.S)


def brace_expand(raw: str, limit: int = 1000) -> List[str]:
    """{a,b} and {1..5}. Quoted text, ${...} and <(...) are left alone."""
    i = 0
    while i < len(raw):
        char = raw[i]
        if char in "\\'\"`" or (char == "$" and raw[i + 1:i + 2] in ("(", "{", "'")):
            i = skip_quoted(raw, i)
            continue
        if char in "<>" and raw[i + 1:i + 2] == "(":
            i = skip_balanced(raw, i + 1)
            continue
        if char == "{":
            try:
                end = skip_balanced(raw, i)
            except ShellSyntaxError:
                return [raw]
            body = raw[i + 1:end - 1]
            choices: List[str] = []
            sequence = re.fullmatch(r"(-?\d+|[A-Za-z])\.\.(-?\d+|[A-Za-z])(?:\.\.(-?\d+))?", body)
            if sequence:
                a, b, by = sequence.groups()
                if a.lstrip("-").isdigit() and b.lstrip("-").isdigit():
                    step = abs(int(by or 1)) or 1
                    width = max(len(a), len(b)) if a.startswith("0") or b.startswith("0") else 0
                    values = range(int(a), int(b) + 1, step) if int(a) <= int(b) else range(int(a), int(b) - 1, -step)
                    choices = [str(n).zfill(width) for n in list(values[:limit])]
                elif a.isalpha() and b.isalpha():
                    values = range(ord(a), ord(b) + 1) if a <= b else range(ord(a), ord(b) - 1, -1)
                    choices = [chr(n) for n in values]
            else:
                start, k = 0, 0
                while k < len(body):
                    if body[k] in "\\'\"`$":
                        k = skip_quoted(body, k)
                        continue
                    if body[k] == "{":
                        k = skip_balanced(body, k)
                        continue
                    if body[k] == ",":
                        choices.append(body[start:k])
                        start = k + 1
                    k += 1
                if choices:
                    choices.append(body[start:])
            if choices:
                tails = brace_expand(raw[end:], limit)
                out = [raw[:i] + piece + tail for choice in choices for piece in brace_expand(choice, limit) for tail in tails]
                return out[:limit]
            i = end
            continue
        i += 1
    return [raw]


def ansi_c(text: str) -> str:
    """$'...' and the escapes of echo -e and printf."""
    table = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b", "E": "\x1b", "\\": "\\", "'": "'", '"': '"', "?": "?"}

    def swap(match: "re.Match[str]") -> str:
        code = match.group(1)
        if code[0] == "x" and len(code) > 1:
            return bytes([int(code[1:], 16)]).decode("utf-8", "surrogateescape")
        if code[0] in "uU" and len(code) > 1:
            return chr(min(int(code[1:], 16), 0x10FFFF))
        if code[0] in "01234567":
            return bytes([int(code, 8) & 255]).decode("utf-8", "surrogateescape")
        return table.get(code, "\\" + code)
    joined = re.sub(r"\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|[0-7]{1,3}|.)", swap, text, flags=re.S)
    return joined.encode("utf-8", "surrogateescape").decode("utf-8", "surrogateescape")


class Arithmetic:
    """64 bit integer arithmetic of $(( )), by precedence climbing."""

    LEVELS = [["||"], ["&&"], ["|"], ["^"], ["&"], ["==", "!="], ["<=", ">=", "<", ">"], ["<<", ">>"], ["+", "-"], ["*", "/", "%"], ["**"]]
    TOKENS = re.compile(rf"\d+#\w+|0[xX][0-9a-fA-F]+|\d+|[A-Za-z_]\w*(?:{SUBSCRIPT.replace('((', '(?:(', 1)})?|\+\+|--|\*\*|<<=|>>=|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%&|^]=|[-+*/%<>=!~&|^?:(),]")

    def __init__(self, shell: Shell, text: str):
        self.shell, self.text = shell, text
        self.tokens = self.TOKENS.findall(text)
        self.at = 0
        self.idle = 0                       # above 0 in a branch that is not taken: nothing is assigned there

    def value(self) -> int:
        if not self.tokens:
            return 0
        result = self.comma()
        if self.at < len(self.tokens):
            raise VFSError(f"{self.text}: syntax error in expression (error token is \"{self.tokens[self.at]}\")")
        return result

    def peek(self) -> str:
        return self.tokens[self.at] if self.at < len(self.tokens) else ""

    def take(self) -> str:
        self.at += 1
        return self.tokens[self.at - 1] if self.at <= len(self.tokens) else ""

    @staticmethod
    def wrap(value: int) -> int:
        return (value + 2 ** 63) % 2 ** 64 - 2 ** 63

    def comma(self) -> int:
        value = self.assignment()
        while self.peek() == ",":
            self.take()
            value = self.assignment()
        return value

    def set(self, target: str, value: int) -> int:
        if not self.idle:
            self.shell.store(target, str(value))
        return value

    def assignment(self) -> int:
        name = self.peek()
        op = self.tokens[self.at + 1] if self.at + 1 < len(self.tokens) else ""
        if ELEMENT.fullmatch(name) and (op == "=" or (len(op) >= 2 and op.endswith("=") and op not in ("==", "!=", "<=", ">="))):
            self.at += 2
            right = self.assignment()
            return self.set(name, right if op == "=" else self.apply(op[:-1], self.number(name), right))
        value = self.binary(0)
        if self.peek() == "?":
            self.take()
            self.idle += not value
            yes = self.assignment()
            self.idle -= not value
            if self.take() != ":":
                raise VFSError(f"{self.text}: `:' expected for conditional expression (error token is \"{self.text.split('?')[-1].strip()}\")")
            self.idle += bool(value)
            no = self.assignment()
            self.idle -= bool(value)
            return yes if value else no
        return value

    def binary(self, level: int) -> int:
        if level == len(self.LEVELS):
            return self.unary()
        value = self.binary(level + 1)
        while self.peek() in self.LEVELS[level]:
            op = self.take()
            skipped = op == "&&" and not value or op == "||" and bool(value)
            self.idle += skipped
            right = self.binary(level if op == "**" else level + 1)
            self.idle -= skipped
            value = self.apply(op, value, right)
        return value

    def apply(self, op: str, a: int, b: int) -> int:
        if op in ("/", "%"):
            if b == 0:
                if self.idle:
                    return 0
                raise VFSError(f"{self.text}: division by 0 (error token is \"{self.text.split(op)[-1].strip()}\")")
            quotient = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
            return self.wrap(quotient if op == "/" else a - quotient * b)
        if op == "**":
            return self.wrap(pow(a, min(max(b, 0), 4096), 2 ** 64))
        table: Dict[str, Callable[[], int]] = {
            "+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b, "<<": lambda: a << (b & 63), ">>": lambda: a >> (b & 63), "&": lambda: a & b, "|": lambda: a | b, "^": lambda: a ^ b,
            "&&": lambda: int(bool(a and b)), "||": lambda: int(bool(a or b)), "==": lambda: int(a == b), "!=": lambda: int(a != b),
            "<": lambda: int(a < b), ">": lambda: int(a > b), "<=": lambda: int(a <= b), ">=": lambda: int(a >= b)}
        return self.wrap(table[op]())

    def unary(self) -> int:
        token = self.take()
        if token in ("-", "+", "!", "~"):
            value = self.unary()
            return {"-": -value, "+": value, "!": int(not value), "~": ~value}[token]
        if token in ("++", "--"):
            name = self.take()
            return self.set(name, self.number(name) + (1 if token == "++" else -1))
        if token == "(":
            value = self.comma()
            if self.take() != ")":
                raise VFSError(f"{self.text}: missing `)' (error token is \"{self.text.split()[-1] if self.text.split() else ''}\")")
            return value
        if not token:
            raise VFSError(f"{self.text}: syntax error: operand expected (error token is \"{self.tokens[-1]}\")")
        value = self.number(token)
        if self.peek() in ("++", "--") and ELEMENT.fullmatch(token):
            self.set(token, value + (1 if self.take() == "++" else -1))
        return value

    def number(self, token: str, depth: int = 0) -> int:
        name = ELEMENT.fullmatch(token)
        if name:
            text = self.shell.needed(name.group(1), name.group(2)).strip() if not self.idle else ""
            if not text or depth > 10:
                return 0
            return self.number(text, depth + 1) if re.fullmatch(r"\w+(#\w+)?", text) else Arithmetic(self.shell, text).value()
        try:
            if "#" in token:
                base, digits = token.split("#")
                return int(digits, int(base))
            if token.lower().startswith("0x"):
                return int(token, 16)
            if token.startswith("0") and len(token) > 1:
                return int(token, 8)
            return int(token)
        except ValueError:
            if token[:1] == "0" and token.isdigit():
                raise VFSError(f"{token}: value too great for base (error token is \"{token}\")")
            raise VFSError(f"{self.text}: syntax error: operand expected (error token is \"{token}\")")


def file_test(shell: Shell, op: str, value: str) -> bool:
    if op in ("-z", "-n"):
        return (value == "") == (op == "-z")
    if op == "-v":
        match = ELEMENT.fullmatch(value)
        return bool(match) and shell.element(match.group(1), match.group(2)) is not None
    if op == "-t":
        stream = shell.io.table().get(int(value) if value.isdigit() else -1)
        return shell.interactive and (stream.is_tty if isinstance(stream, Stdin) else getattr(stream, "chunks", None) is shell.result.chunks)
    if op == "-o":
        return value in shell.flags
    try:
        node = shell.vst.lookup(value, follow=op not in ("-L", "-h"))
    except VFSError:
        return False
    checks: Dict[str, Callable[[], bool]] = {
        "-e": lambda: True, "-a": lambda: True, "-f": lambda: node.kind == "file", "-d": lambda: node.kind == "dir", "-L": lambda: node.kind == "link", "-h": lambda: node.kind == "link",
        "-S": lambda: node.kind == "sock", "-p": lambda: node.kind == "fifo", "-c": lambda: node.kind == "char", "-b": lambda: node.kind == "block",
        "-s": lambda: node.size > 0 or node.kind == "dir", "-r": lambda: shell.vst.may(node, 4), "-w": lambda: shell.vst.may(node, 2) and not node.generator, "-x": lambda: shell.vst.may(node, 1),
        "-u": lambda: bool(node.mode & 0o4000), "-g": lambda: bool(node.mode & 0o2000), "-k": lambda: bool(node.mode & 0o1000),
        "-O": lambda: node.uid == shell.vst.current_uid, "-G": lambda: node.gid == shell.vst.current_gid, "-N": lambda: False}
    return checks.get(op, lambda: False)()


def compare(shell: Shell, left: str, op: str, right: str) -> bool:
    if op in ("=", "=="):
        return left == right
    if op == "!=":
        return left != right
    if op == "<":
        return left < right
    if op == ">":
        return left > right
    if op in ("-nt", "-ot", "-ef"):
        try:
            a, b = shell.vst.lookup(left), shell.vst.lookup(right)
        except VFSError:
            return False
        return a is b if op == "-ef" else a.mtime > b.mtime if op == "-nt" else a.mtime < b.mtime
    for text in (left, right):
        if not re.fullmatch(r"\s*[-+]?\d+\s*", text):
            raise VFSError(f"{text}: integer expression expected" if not shell.dash else f"Illegal number: {text}")
    a_num, b_num = int(left), int(right)
    return {"-eq": a_num == b_num, "-ne": a_num != b_num, "-lt": a_num < b_num, "-le": a_num <= b_num, "-gt": a_num > b_num, "-ge": a_num >= b_num}.get(op, False)


# Variables that the shell computes. dash knows only a few of them.
SPECIAL: Dict[str, Callable[[Shell], str]] = {
    "?": lambda s: str(s.status), "$": lambda s: str(s.vst.shell_pid), "!": lambda s: s.last_background, "#": lambda s: str(len(s.positional) - 1), "-": lambda s: s.letters,
    "@": lambda s: " ".join(s.positional[1:]), "*": lambda s: " ".join(s.positional[1:]),
    "UID": lambda s: str(s.vst.current_uid), "EUID": lambda s: str(s.vst.current_uid),
    "PPID": lambda s: str(s.vst.procs[s.vst.shell_pid].ppid if s.vst.shell_pid in s.vst.procs else s.vst.shell_pid - 1),
    "RANDOM": lambda s: str(int((s.vst.now() * 1000 + s.steps * 7919) * 1103515245 + 12345) >> 8 & 32767),
    "SECONDS": lambda s: str(int(s.vst.now() - s.vst.procs[s.vst.shell_pid].start)) if s.vst.shell_pid in s.vst.procs else "0",
    "HOSTNAME": lambda s: s.vst.hostname, "BASH_VERSION": lambda s: "5.1.16(1)-release", "BASH": lambda s: "/bin/bash", "OSTYPE": lambda s: "linux-gnu",
    "HOSTTYPE": lambda s: "x86_64", "MACHTYPE": lambda s: "x86_64-pc-linux-gnu", "LINENO": lambda s: str(s.line), "EPOCHSECONDS": lambda s: str(int(s.vst.now())), "EPOCHREALTIME": lambda s: f"{s.vst.now():.6f}",
    "OPTIND": lambda s: "1", "OPTERR": lambda s: "1", "IFS": lambda s: " \t\n", "PS4": lambda s: "+ ", "PS2": lambda s: "> ",
    "FUNCNAME": lambda s: s.locals[-1][0] if s.locals else "", "BASH_SOURCE": lambda s: s.source, "BASHPID": lambda s: str(s.own_pid), "BASH_SUBSHELL": lambda s: str(s.layer), "_": lambda s: s.last_word,
    "SHELLOPTS": lambda s: ":".join(sorted(f for f in s.flags if f in LETTERS.values() or f in ("emacs", "history", "interactive-comments", "pipefail", "posix", "vi"))),
    "HISTFILE": lambda s: "" if "HISTFILE_UNSET" in s.vst.frame.exported or s.script else s.vst.env.get("HOME", "/") + "/.bash_history",
    "HISTSIZE": lambda s: "" if s.script else "1000", "HISTFILESIZE": lambda s: "" if s.script else "2000", "COLUMNS": lambda s: "" if s.script else "80", "LINES": lambda s: "" if s.script else "24"}
OWN_NAMES = ("BASH BASHOPTS BASHPID BASH_ALIASES BASH_ARGC BASH_ARGV BASH_ARGV0 BASH_CMDS BASH_COMMAND BASH_LINENO BASH_SOURCE BASH_SUBSHELL BASH_VERSINFO BASH_VERSION DIRSTACK EPOCHREALTIME EPOCHSECONDS "
             "EUID GROUPS HISTCMD HOSTNAME HOSTTYPE IFS LINENO MACHTYPE OPTERR OPTIND OSTYPE PIPESTATUS PPID PS4 RANDOM SECONDS SHELLOPTS SRANDOM UID _").split()       # ${!B*} lists them
DASH_FATAL = {":", ".", "break", "continue", "eval", "exec", "exit", "export", "readonly", "return", "set", "shift", "times", "trap", "unset"}       # a failed redirection of these ends a script
# what programs say when their output does not fit on the disk, and their exit code
FULL_DISK = {**{n: ("{n}: write error: No space left on device", 2) for n in ("ls", "dir", "vdir", "grep", "egrep", "fgrep", "diff", "cmp", "awk", "gawk")}, "wc": ("{n}: write error", 1),
             "sort": ("{n}: fflush failed: 'standard output': No space left on device\n{n}: write error", 2), "sed": ("{n}: couldn't flush stdout: No space left on device", 4)}
DEATHS = {1: "Hangup", 3: "Quit", 4: "Illegal instruction", 6: "Aborted", 8: "Floating point exception", 9: "Killed", 10: "User defined signal 1", 11: "Segmentation fault",
          12: "User defined signal 2", 14: "Alarm clock", 15: "Terminated"}
DASH_SPECIAL = {"?", "$", "!", "#", "-", "@", "*", "PPID", "LINENO", "OPTIND", "IFS", "PS4", "PS2"}

COMMAND_HINTS = {"nmap": "nmap", "masscan": "masscan", "hydra": "hydra", "john": "john", "hashcat": "hashcat", "tree": "tree", "htop": "htop", "ifstat": "ifstat", "socat": "socat",
                 "mysql": "mysql-client-core-8.0", "ruby": "ruby", "php": "php8.1-cli", "java": "default-jre", "go": "golang-go", "g++": "g++", "clang": "clang", "gdb": "gdb",
                 "strace": "strace", "sshpass": "sshpass", "zmap": "zmap", "sqlmap": "sqlmap", "ansible": "ansible", "jq": "jq", "proxychains": "proxychains4", "tshark": "tshark"}

from . import shell_builtins  # noqa: E402,F401  (it registers cd, export, read, trap and the others)
