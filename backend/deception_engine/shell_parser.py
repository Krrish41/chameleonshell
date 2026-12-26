"""
Shell parser: turns a command line into an abstract syntax tree (AST).

Covers the part of the POSIX shell grammar, plus common bash additions, that interactive users
and automated intruders use: lists (; && || &), pipelines, redirections and here-documents,
quoting, assignments, arrays, functions, subshells, groups, if, for, while, until, case, [[ ]],
(( )) and process substitution.

Words stay raw (quotes and $ intact) because expansion depends on the state at run time;
shell_runtime.py expands them. The parser never executes anything. With dash=True it follows the
grammar of dash, the 'sh' of this system, which has no arrays, no <( ), no <<< and no 'function'.
"""
import re
from bisect import bisect_left
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

MAX_SOURCE = 64 * 1024
MAX_NESTING = 60


class ShellSyntaxError(Exception):
    """The text after 'bash: ' of a syntax error. at: its place in the source. token, wanted: what stood there, what was missing."""

    def __init__(self, text: str, at: int = 0, token: str = "", wanted: str = ""):
        super().__init__(text)
        self.at, self.token, self.wanted = at, token, wanted


class IncompleteInput(ShellSyntaxError):
    """More input could complete the command. An interactive shell answers with the '> ' prompt."""


@dataclass
class Redirect:
    fd: Optional[int]
    op: str
    target: str
    body: Optional[str] = None       # here-document text
    expand_body: bool = True
    warning: str = ""                # a here-document that the end of the script cut off


@dataclass
class Simple:
    assignments: List[str] = field(default_factory=list)
    words: List[str] = field(default_factory=list)
    redirects: List[Redirect] = field(default_factory=list)
    line: int = 1


@dataclass
class Compound:
    """kind: group, subshell, if, for, while, until, case, function, test, arith"""
    kind: str
    parts: tuple
    redirects: List[Redirect] = field(default_factory=list)
    line: int = 1


@dataclass
class Pipeline:
    commands: list
    negate: bool = False
    timed: bool = False


@dataclass
class AndOr:
    first: Pipeline
    rest: List[Tuple[str, Pipeline]] = field(default_factory=list)
    background: bool = False
    text: str = ""
    ends_line: bool = False


@dataclass
class Token:
    kind: str            # word, op, io, arith, end
    value: str
    start: int
    end: int
    warning: str = ""


OPERATORS = ("<<<", "<<-", "&>>", ";;&", ";;", ";&", "&&", "||", "|&", "&>", "<<", ">>", ">&", "<&", "<>", ">|", "&", ";", "|", "<", ">", "(", ")", "\n")
DASH_OPERATORS = tuple(op for op in OPERATORS if op not in ("<<<", "&>>", "&>", "|&", ";;&", ";&"))
REDIRECT_OPS = {"<<<", "<<-", "&>>", "&>", "<<", ">>", ">&", "<&", "<>", ">|", "<", ">"}
META = " \t\n;&|<>()"
CASE = re.compile(r"case\s")
SUBSTITUTION = ("<(", ">(")
SUBSCRIPT = r"\[((?:[^\[\]]|\[[^\[\]]*\])*)\]"
ASSIGNMENT = re.compile(rf"([A-Za-z_]\w*)(?:{SUBSCRIPT})?(\+?)=")          # name, subscript, "+"
KEYWORDS_AFTER_WHICH_A_COMMAND_STARTS = {"if", "then", "elif", "else", "while", "until", "do", "!", "{", "time"}


def skip_quoted(text: str, i: int) -> int:
    """Index just after the quoted or bracketed construct that starts at i."""
    char, start = text[i], i
    if char == "\\":
        if i + 1 >= len(text):
            raise IncompleteInput("syntax error: unexpected end of file", start)
        return i + 2
    if char == "'":
        end = text.find("'", i + 1)
        if end < 0:
            raise IncompleteInput("unexpected EOF while looking for matching `''", start)
        return end + 1
    if char == "`":
        i += 1
        while i < len(text):
            if text[i] == "\\":
                i += 2
            elif text[i] == "`":
                return i + 1
            else:
                i += 1
        raise IncompleteInput("unexpected EOF while looking for matching ``'", start)
    if char == '"':
        i += 1
        while i < len(text):
            if text[i] == '"':
                return i + 1
            if text[i] == "\\":
                i += 2
            elif text[i] == "`" or (text[i] == "$" and text[i + 1:i + 2] in ("(", "{")):
                i = skip_quoted(text, i)
            else:
                i += 1
        raise IncompleteInput("unexpected EOF while looking for matching `\"'", start)
    if char == "$":
        following = text[i + 1:i + 2]
        if following == "'":
            i += 2
            while i < len(text):
                if text[i] == "\\":
                    i += 2
                elif text[i] == "'":
                    return i + 1
                else:
                    i += 1
            raise IncompleteInput("unexpected EOF while looking for matching `''", start)
        if following in ("(", "{"):
            return skip_balanced(text, i + 1)
        return i + 1
    return i + 1


def skip_balanced(text: str, i: int) -> int:
    """Index just after the bracket that closes the '(' or '{' at i, honouring quotes, comments and case patterns."""
    opener, closer, start = text[i], {"(": ")", "{": "}"}[text[i]], i
    depth = 0
    cases: List[int] = []            # depths at which a case ... esac is open: its patterns end with a single ')'
    while i < len(text):
        char = text[i]
        if char in "\\'\"`" or (char == "$" and text[i + 1:i + 2] in ("(", "{", "'")):
            i = skip_quoted(text, i)
            continue
        if opener == "(" and i > start and text[i - 1] in " \t\n;(":
            if char == "#" and text[i - 1] != "(":
                end = text.find("\n", i)
                i = len(text) if end < 0 else end
                continue
            if CASE.match(text, i) and re.search(r"(?:[;(|&\n]|\b(?:then|do|else))\s*$", text[start:i]):
                cases.append(depth)
            elif cases and text.startswith("esac", i):
                cases.pop()
        if char == opener:
            depth += 1
            if depth > MAX_NESTING:
                raise ShellSyntaxError("maximum nesting level exceeded", start)
        elif char == closer and not (cases and cases[-1] == depth):
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    raise IncompleteInput(f"unexpected EOF while looking for matching `{closer}'", start)


def tokenize(text: str, lenient: bool = False, dash: bool = False) -> List[Token]:
    """lenient: the end of the text ends an open here-document, as in a script."""
    if len(text) > MAX_SOURCE:
        raise ShellSyntaxError("command line too long")
    operators, substitution = (DASH_OPERATORS, ()) if dash else (OPERATORS, SUBSTITUTION)
    tokens: List[Token] = []
    heredocs: List[Token] = []
    i, size = 0, len(text)

    def command_position() -> bool:
        if not tokens:
            return True
        last = tokens[-1]
        return (last.kind == "op" and last.value not in REDIRECT_OPS and last.value != ")") or (last.kind == "word" and last.value in KEYWORDS_AFTER_WHICH_A_COMMAND_STARTS)

    while i < size:
        char = text[i]
        if char in " \t\r":
            i += 1
            continue
        if char == "\\" and text[i + 1:i + 2] == "\n":
            i += 2
            continue
        if char == "#":
            while i < size and text[i] != "\n":
                i += 1
            continue
        if text.startswith("((", i) and (command_position() or (tokens and tokens[-1].value == "for")):
            end = skip_balanced(text, i)
            if text[end - 2:end] == "))" and skip_balanced(text, i + 1) == end - 1:
                tokens.append(Token("arith", text[i + 2:end - 2], i, end))
                i = end
                continue
        op = None if text[i:i + 2] in substitution else next((o for o in operators if text.startswith(o, i)), None)
        if op:
            tokens.append(Token("op", op, i, i + len(op)))
            i += len(op)
            if op == "\n":
                for mark in heredocs:
                    i = _read_heredoc(text, i, mark, lenient)
                heredocs = []
            continue
        start = i
        while i < size and (text[i] not in META or text[i:i + 2] in substitution):
            if text[i] in "<>":
                i = skip_balanced(text, i + 1)
            elif dash and text.startswith("$'", i):
                i += 1
            elif text[i] in "\\'\"`$":
                i = skip_quoted(text, i)
            else:
                i += 1
            if not dash and i < size and text[i] == "(" and re.fullmatch(r"[A-Za-z_]\w*\+?=", text[start:i]):
                i = skip_balanced(text, i)
        word = text[start:i]
        if word.isdigit() and i < size and text[i] in "<>":
            tokens.append(Token("io", word, start, i))
            continue
        token = Token("word", word if "'" in word else word.replace("\\\n", ""), start, i)
        if tokens and tokens[-1].kind == "op" and tokens[-1].value in ("<<", "<<-"):
            heredocs.append(token)
            token.kind = "heredoc"
            token.value = f"{tokens[-1].value}\0{word}\0"
        tokens.append(token)
    if heredocs and not lenient:
        raise IncompleteInput("here-document delimited by end-of-file", size)
    tokens.append(Token("end", "", size, size))
    return tokens


def _read_heredoc(text: str, i: int, mark: Token, lenient: bool) -> int:
    op, word, _ = mark.value.split("\0")
    delimiter = re.sub(r"['\"\\]", "", word)
    lines = []
    while True:
        if i >= len(text):
            if lenient:
                mark.warning = f"line {len(text.splitlines())}: warning: here-document at line {text.count(chr(10), 0, mark.start) + 1} delimited by end-of-file (wanted `{delimiter}')"
                break
            raise IncompleteInput("here-document delimited by end-of-file", mark.start)
        end = text.find("\n", i)
        line = text[i:] if end < 0 else text[i:end]
        i = len(text) if end < 0 else end + 1
        if op == "<<-":
            line = line.lstrip("\t")
        if line == delimiter:
            break
        lines.append(line + "\n")
    mark.value = f"{op}\0{word}\0" + "".join(lines)
    return i


class Parser:
    """Recursive descent over the token list."""

    def __init__(self, text: str, lenient: bool = False, dash: bool = False):
        self.text = text
        self.dash = dash
        self.tokens = tokenize(text, lenient, dash)
        self.at = 0
        self.depth = 0
        self.breaks = [i for i, char in enumerate(text) if char == "\n"]
        self.items: List[AndOr] = []         # the top level so far
        self.whole = 0                       # how many of its items end with a complete line

    @property
    def token(self) -> Token:
        return self.tokens[self.at]

    def is_op(self, *values: str) -> bool:
        return self.token.kind == "op" and self.token.value in values

    def is_word(self, *values: str) -> bool:
        return self.token.kind == "word" and self.token.value in values

    def advance(self) -> Token:
        token = self.token
        self.at += 1
        return token

    def fail(self, wanted: str = "") -> None:
        if self.token.kind == "end":
            raise IncompleteInput("syntax error: unexpected end of file", len(self.text), "", wanted)
        name = "newline" if self.token.value == "\n" else self.token.value.split("\0")[0]
        raise ShellSyntaxError(f"syntax error near unexpected token `{name}'", self.token.start, name, wanted)

    def expect(self, value: str) -> None:
        if not (self.is_op(value) or self.is_word(value)):
            self.fail(value)
        self.advance()

    def newlines(self) -> None:
        while self.is_op("\n"):
            self.advance()

    def program(self) -> List[AndOr]:
        items = self.statements(())
        if self.token.kind != "end":
            self.fail()
        return items

    def statements(self, stop: Tuple[str, ...]) -> List[AndOr]:
        self.depth += 1
        if self.depth > MAX_NESTING:
            raise ShellSyntaxError("maximum nesting level exceeded", self.token.start)
        items: List[AndOr] = [] if stop else self.items
        self.newlines()
        while self.token.kind != "end" and not (self.token.kind in ("op", "word") and self.token.value in stop):
            start = self.token.start
            node = self.and_or()
            node.text = self.text[start:self.tokens[self.at - 1].end]
            if self.is_op("&"):
                node.background = True
                self.advance()
            elif self.is_op(";"):
                self.advance()
            elif self.token.kind != "end" and not self.is_op("\n") and self.token.value not in stop:
                self.fail()
            items.append(node)
            node.ends_line = self.is_op("\n") or self.token.kind == "end"
            self.newlines()
            if not stop and node.ends_line:
                self.whole = len(items)
        if stop and self.token.kind == "end":
            self.fail(stop[-1])
        if stop and not items and ")" not in stop and ";;" not in stop:
            self.fail()
        self.depth -= 1
        return items

    def and_or(self) -> AndOr:
        node = AndOr(self.pipeline())
        while self.is_op("&&", "||"):
            op = self.advance().value
            self.newlines()
            node.rest.append((op, self.pipeline()))
        return node

    def pipeline(self) -> Pipeline:
        node = Pipeline([])
        while self.is_word("!", "" if self.dash else "time"):
            if self.advance().value == "!":
                node.negate = not node.negate
            else:
                node.timed = True
        node.commands.append(self.command())
        while self.is_op("|", "|&"):
            if self.advance().value == "|&":
                node.commands[-1].redirects.append(Redirect(2, ">&", "1"))
            self.newlines()
            node.commands.append(self.command())
        return node

    def command(self):
        line = bisect_left(self.breaks, self.token.start) + 1
        node = self.one_command()
        node.line = line
        return node

    def one_command(self):
        token = self.token
        if token.kind == "arith":
            self.advance()
            return self.with_redirects(Compound("arith", (token.value,)))
        if self.is_op("("):
            self.advance()
            body = self.statements((")",))
            self.expect(")")
            return self.with_redirects(Compound("subshell", (body,)))
        if token.kind == "word":
            handler = {"{": self.group, "if": self.if_clause, "for": self.for_clause, "select": self.for_clause, "while": self.loop, "until": self.loop,
                       "case": self.case_clause, "function": self.function, "[[": self.conditional}.get(token.value)
            if handler and not (self.dash and token.value in ("select", "function", "[[")):
                self.advance()
                return handler(token.value)
            if token.value in ("then", "else", "elif", "fi", "do", "done", "esac", "}"):
                self.fail()
            following = self.tokens[self.at + 1:self.at + 3]
            if len(following) == 2 and following[0].value == "(" and following[1].value == ")" and following[0].kind == "op":
                self.at += 3
                return self.function_body(token.value)
        elif token.kind not in ("io",) and not (token.kind == "op" and token.value in REDIRECT_OPS):
            self.fail()
        return self.simple()

    def simple(self) -> Simple:
        node = Simple()
        while True:
            redirect = self.redirect()
            if redirect:
                node.redirects.append(redirect)
            elif self.token.kind == "word":
                word = self.advance().value
                if not node.words and ASSIGNMENT.match(word):
                    node.assignments.append(word)
                else:
                    node.words.append(word)
            else:
                break
        if self.is_op("("):
            self.fail()
        return node

    def redirect(self) -> Optional[Redirect]:
        fd = None
        if self.token.kind == "io":
            fd = int(self.advance().value)
        if not (self.token.kind == "op" and self.token.value in REDIRECT_OPS):
            return None
        op = self.advance().value
        target = self.token
        if target.kind == "heredoc":
            self.advance()
            _, word, body = target.value.split("\0", 2)
            return Redirect(fd, "<<", word, body, not re.search(r"['\"\\]", word), target.warning)
        if target.kind not in ("word", "io"):
            self.fail()
        self.advance()
        return Redirect(fd, op, target.value)

    def with_redirects(self, node: Compound) -> Compound:
        while True:
            redirect = self.redirect()
            if not redirect:
                return node
            node.redirects.append(redirect)

    def group(self, _word: str) -> Compound:
        body = self.statements(("}",))
        self.expect("}")
        return self.with_redirects(Compound("group", (body,)))

    def if_clause(self, _word: str) -> Compound:
        branches = []
        condition = self.statements(("then",))
        self.expect("then")
        branches.append((condition, self.statements(("elif", "else", "fi"))))
        otherwise = None
        while self.is_word("elif"):
            self.advance()
            condition = self.statements(("then",))
            self.expect("then")
            branches.append((condition, self.statements(("elif", "else", "fi"))))
        if self.is_word("else"):
            self.advance()
            otherwise = self.statements(("fi",))
        self.expect("fi")
        return self.with_redirects(Compound("if", (branches, otherwise)))

    def for_clause(self, _word: str) -> Compound:
        if self.token.kind == "arith":
            if self.dash:
                raise ShellSyntaxError("Bad for loop variable", self.token.start)
            header = self.advance().value
            if self.is_op(";"):
                self.advance()
            self.newlines()
            return self.with_redirects(Compound("cfor", (header, self.loop_body())))
        if self.token.kind != "word":
            self.fail()
        name = self.advance().value
        words: Optional[List[str]] = None
        self.newlines()
        if self.is_word("in"):
            self.advance()
            words = []
            while self.token.kind == "word":
                words.append(self.advance().value)
        if self.is_op(";", "\n"):
            self.advance()
        self.newlines()
        return self.with_redirects(Compound("for", (name, words, self.loop_body())))

    def loop_body(self) -> List[AndOr]:
        """do ... done, or the { ... } that bash accepts as well."""
        opener, closer = ("{", "}") if self.is_word("{") else ("do", "done")
        self.expect(opener)
        body = self.statements((closer,))
        self.expect(closer)
        return body

    def loop(self, word: str) -> Compound:
        condition = self.statements(("do",))
        self.expect("do")
        body = self.statements(("done",))
        self.expect("done")
        return self.with_redirects(Compound(word, (condition, body)))

    def case_clause(self, _word: str) -> Compound:
        if self.token.kind != "word":
            self.fail()
        subject = self.advance().value
        self.newlines()
        self.expect("in")
        self.newlines()
        items = []
        while not self.is_word("esac"):
            if self.is_op("("):
                self.advance()
            patterns = []
            while self.token.kind == "word":
                patterns.append(self.advance().value)
                if self.is_op("|"):
                    self.advance()
            self.expect(")")
            body = self.statements((";;", ";;&", ";&", "esac"))
            items.append((patterns, body, self.advance().value if self.is_op(";;", ";;&", ";&") else ";;"))
            self.newlines()
        self.expect("esac")
        return self.with_redirects(Compound("case", (subject, items)))

    def function(self, _word: str) -> Compound:
        if self.token.kind != "word":
            self.fail()
        name = self.advance().value
        if self.is_op("("):
            self.advance()
            self.expect(")")
        return self.function_body(name)

    def function_body(self, name: str) -> Compound:
        self.newlines()
        return Compound("function", (name, self.command()))

    def conditional(self, _word: str) -> Compound:
        words: List[str] = []
        while not self.is_word("]]"):
            if self.token.kind == "end":
                self.fail()
            token = self.advance()
            if token.value != "\n":
                words.append(token.value)
        self.advance()
        return self.with_redirects(Compound("test", (words,)))


def parse(text: str, dash: bool = False) -> List[AndOr]:
    """The AST of a script. Raises ShellSyntaxError, or IncompleteInput when it needs more lines."""
    return Parser(text, dash=dash).program()


def parse_script(text: str, dash: bool = False) -> Tuple[List[AndOr], Optional[ShellSyntaxError]]:
    """What a shell runs of a script file, and the syntax error that stops it: the lines before the error still run."""
    try:
        parser = Parser(text, lenient=True, dash=dash)
    except ShellSyntaxError as problem:                 # an open quote or bracket
        before = text[:text.rfind("\n", 0, problem.at) + 1]
        items, earlier = parse_script(before, dash) if before else ([], None)
        return items, earlier if earlier and not isinstance(earlier, IncompleteInput) else problem
    try:
        return parser.program(), None
    except ShellSyntaxError as problem:
        return parser.items[:parser.whole], problem


class Printer:
    """Writes a parsed function the way 'type' and 'declare -f' of bash do."""

    def __init__(self) -> None:
        self.out = ""
        self.pad = ""
        self.waiting: List[Redirect] = []       # here-documents: their text follows the line they are named in
        self.after_document = False             # bash leaves out the next semicolon then

    def function(self, name: str, body, head: str = "{0} () ") -> str:
        pad = self.pad
        self.out += f"{head.format(name)}\n{pad}{{ \n"
        group = body.kind == "group"
        self.block(body.parts[0] if group else [AndOr(Pipeline([body]))])
        self.out += f"\n{pad}}}"
        if group:
            self.redirects(body.redirects)
        return self.out

    def documents(self, mark: str = "") -> bool:
        """The mark between two commands, and the here-documents that are due there."""
        due, self.waiting = self.waiting, []
        self.out += mark + ("\n" if due else "")
        for item in due:
            self.out += item.body + re.sub(r"['\"\\]", "", item.target) + "\n"
        self.out += " " if due and mark else ""
        self.after_document = bool(due) or self.after_document
        return bool(due)

    def semicolon(self) -> None:
        """Ends the last command of a list."""
        self.documents()
        if self.out[-1:] not in ("&", "\n"):
            self.out += ";"

    def block(self, items, ended: bool = False) -> None:
        """Commands one step further to the right. ended: a semicolon follows the last one as well."""
        outer, self.pad = self.pad, self.pad + "    "
        self.out += self.pad
        self.items(items)
        if ended:
            self.semicolon()
        else:
            self.documents()
        self.pad = outer

    def items(self, items) -> None:
        for at, item in enumerate(items):
            self.pipeline(item.first)
            for op, node in item.rest:
                self.documents(f" {op} ")
                self.pipeline(node)
            if item.background:
                self.documents(" &")
            if at < len(items) - 1:
                if item.background:
                    self.out += " "
                    continue
                if not self.documents():
                    self.out += "" if self.after_document else ";"
                    self.after_document = False
                self.out += "\n" + self.pad

    def pipeline(self, node: Pipeline) -> None:
        self.out += ("time " if node.timed else "") + ("! " if node.negate else "")
        for at, part in enumerate(node.commands):
            if at:
                self.documents(" |")
                self.out += " "
            self.command(part)

    def command(self, node) -> None:
        if isinstance(node, Simple):
            self.out += " ".join(node.assignments + node.words)
        else:
            getattr(self, "show_" + {"while": "loop", "until": "loop"}.get(node.kind, node.kind))(node)
        if not isinstance(node, Simple) or node.words or node.assignments:
            self.redirects(node.redirects)
        else:
            self.redirects(node.redirects, "")

    def redirects(self, items: List[Redirect], gap: str = " ") -> None:
        for item in items:
            self.after_document = False
            number = "" if item.fd is None else str(item.fd)
            if item.op == "<<":
                self.waiting.append(item)
                self.out += f"{gap}{number}<<{item.target}"
            else:
                self.out += f"{gap}{number or ('1' if item.op == '>&' and item.target.isdigit() else '')}{item.op}{'' if item.op in ('>&', '<&') else ' '}{item.target}"
            gap = " "

    def show_group(self, node: Compound) -> None:
        self.out += "{ \n"
        self.block(node.parts[0])
        self.out += f"\n{self.pad}}}"

    def show_subshell(self, node: Compound) -> None:
        self.out += "( "
        self.items(node.parts[0])
        self.documents()
        self.out += " )"

    def show_if(self, node: Compound) -> None:
        branches, otherwise = node.parts
        self.out += "if "
        self.items(branches[0][0])
        self.semicolon()
        self.out += " then\n"
        self.block(branches[0][1], ended=True)
        if len(branches) > 1:
            self.out += f"\n{self.pad}else\n"
            self.block([AndOr(Pipeline([Compound("if", (branches[1:], otherwise))]))], ended=True)
        elif otherwise:
            self.out += f"\n{self.pad}else\n"
            self.block(otherwise, ended=True)
        self.out += f"\n{self.pad}fi"

    def show_loop(self, node: Compound) -> None:
        self.out += node.kind + " "
        self.items(node.parts[0])
        self.semicolon()
        self.out += " do\n"
        self.block(node.parts[1], ended=True)
        self.out += f"\n{self.pad}done"

    def show_for(self, node: Compound) -> None:
        name, words, body = node.parts
        self.out += f"for {name} in {' '.join(words) if words is not None else chr(34) + '$@' + chr(34)};\n{self.pad}do\n"
        self.block(body, ended=True)
        self.out += f"\n{self.pad}done"

    def show_cfor(self, node: Compound) -> None:
        header, body = node.parts
        self.out += f"for (({'; '.join(part.strip() or '1' for part in header.split(';'))}))\n{self.pad}do\n"
        self.block(body, ended=True)
        self.out += f"\n{self.pad}done"

    def show_case(self, node: Compound) -> None:
        subject, items = node.parts
        outer = self.pad
        self.out += f"case {subject} in "
        for patterns, body, ending in items:
            self.pad = outer + "    "
            self.out += f"\n{self.pad}{' | '.join(patterns)})\n"
            self.block(body)
            self.out += f"\n{self.pad}{ending}"
        self.pad = outer
        self.out += f"\n{outer}esac"

    def show_arith(self, node: Compound) -> None:
        self.out += f"(({node.parts[0]}))"

    def show_test(self, node: Compound) -> None:
        self.out += f"[[ {' '.join(node.parts[0])} ]]"

    def show_function(self, node: Compound) -> None:
        self.function(node.parts[0], node.parts[1], "function {0} () ")


def show_command(node) -> str:
    """One command as bash names it in 'Killed' and 'Done' lines."""
    printer = Printer()
    printer.command(node)
    return printer.out


def show_function(name: str, body) -> str:
    """The source of a function, as 'declare -f' prints it."""
    return Printer().function(name, body) + "\n"
