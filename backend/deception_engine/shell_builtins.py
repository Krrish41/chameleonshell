"""
Shell builtins: variables and options, directories, input, traps, jobs and tests.

Each one reads and changes the state of the Shell that runs it. Messages follow bash 5.1 word for
word; dash, which is 'sh' on this system, has its own wording where scripts run into it.
"""
import re
from typing import Any, Dict, List, Optional, Tuple

from .shell_parser import ASSIGNMENT, ShellSyntaxError, parse, parse_script, show_function
from .shell_runtime import BASH_ONLY, BUILTINS, DECLARATIONS, ELEMENT, LETTERS, NAME, Call, ControlFlow, Job, Shell, Stdin, ansi_c, builtin, compare, file_test, quote_word
from .vst_state_tree import VFSError

SIGNALS = ("HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM STKFLT CHLD CONT STOP TSTP TTIN TTOU URG XCPU XFSZ VTALRM PROF WINCH IO PWR SYS").split()
KEYWORDS = {"if", "then", "else", "elif", "fi", "case", "esac", "for", "select", "while", "until", "do", "done", "in", "function", "time", "{", "}", "!", "[[", "]]", "coproc"}
SET_OPTIONS = sorted({*LETTERS.values(), "emacs", "history", "ignoreeof", "interactive-comments", "nolog", "pipefail", "posix", "vi"})
SHOPT_OPTIONS = ("autocd assoc_expand_once cdable_vars cdspell checkhash checkjobs checkwinsize cmdhist compat31 compat32 compat40 compat41 compat42 compat43 compat44 complete_fullquote direxpand dirspell dotglob "
                 "execfail expand_aliases extdebug extglob extquote failglob force_fignore globasciiranges globstar gnu_errfmt histappend histreedit histverify hostcomplete huponexit inherit_errexit "
                 "interactive_comments lastpipe lithist localvar_inherit localvar_unset login_shell mailwarn no_empty_cmd_completion nocaseglob nocasematch nullglob progcomp progcomp_alias promptvars "
                 "restricted_shell shift_verbose sourcepath xpg_echo").split()
UNARY = set("abcdefghknoprstuvwxzGLNORS")
BINARY = {"=", "==", "!=", "<", ">", "-eq", "-ne", "-lt", "-le", "-gt", "-ge", "-nt", "-ot", "-ef"}
BLANKS = " \t\n"


@builtin(":", "true")
def _true(c: Call) -> int:
    return 0


@builtin("false")
def _false(c: Call) -> int:
    return 1


# ---------------------------------------------------------------------- output
def echo_text(text: str) -> str:
    """The escapes of echo -e: octal numbers need a leading zero there."""
    def swap(match: "re.Match[str]") -> str:
        code = match.group(1)
        return "\\\\" if code == "\\" else "\\" + code[1:].rjust(3, "0") if code[0] == "0" else "\\\\" + code
    return ansi_c(re.sub(r"\\(\\|0[0-7]{0,3}|[1-7'\"?])", swap, text))


@builtin("echo")
def _echo(c: Call) -> int:
    args, newline, escapes = list(c.args), True, c.sh.dash
    while args and re.fullmatch(r"-n" if c.sh.dash else r"-[neE]+", args[0]):
        flag = args.pop(0)
        newline = newline and "n" not in flag
        escapes = "e" in flag or (escapes and "E" not in flag)
    text = " ".join(args)
    if escapes:
        cut = text.find("\\c")
        if cut >= 0:
            text, newline = text[:cut], False
        text = echo_text(text)
    c.write(text + ("\n" if newline else ""))
    return 0


@builtin("printf")
def _printf(c: Call) -> int:
    args = list(c.args)
    if c.sh.dash and any("%q" in a for a in args[:1]):
        return c.complain("printf: %q: invalid directive", 2)
    if args[:1] == ["-v"] and len(args) > 2:
        target, args = args[1], args[2:]
    else:
        target = ""
    if args[:1] == ["--"]:
        args = args[1:]
    if not args:
        c.error("printf: usage: printf [-v var] format [arguments]\n")
        return 2
    template, values = ansi_c(args[0]), args[1:]
    out, first, code = "", True, 0
    while first or values:
        first = False
        used = [0]

        def swap(match: "re.Match[str]") -> str:
            nonlocal code
            flags, kind = match.group(1), match.group(2)
            if kind == "%":
                return "%"
            while "*" in flags:
                flags = flags.replace("*", values.pop(0) if values else "0", 1)
            used[0] += 1
            value = values.pop(0) if values else ""
            if kind[0] == "(":
                from .command_support import format_time
                return format_time(c.vst.now() if value in ("", "-1") else float(value) if value.lstrip("-").isdigit() else 0, kind[1:-2] or "%X")
            if kind == "b":
                return ("%" + flags + "s") % echo_text(value)
            if kind == "q":
                return ("%" + flags + "s") % (re.sub(r"([^\w@%+=:,./-])", r"\\\1", value) if value else "''")
            if kind == "c":
                return ("%" + flags + "s") % value[:1]
            if kind == "s":
                return ("%" + flags + "s") % value
            try:
                number: Any = ord(value[1]) if value[:1] in ("'", '"') and len(value) > 1 else float(value or 0) if kind in "feEgG" else int(value or "0", 8 if re.fullmatch(r"-?0\d+", value) else 0)
            except ValueError:
                c.complain(f"printf: {value}: invalid number")
                head = re.match(r"\s*-?\d+", value)
                number, code = int(head.group()) if head else 0, 1
            return ("%" + flags + ("d" if kind in "iu" else kind)) % number
        out += re.sub(r"%([-+ #0]*[\d*]*(?:\.[\d*]*)?)(\([^)]*\)T|[diouxXfeEgGcsbq%])", swap, template)
        if not used[0]:
            break
    if target:
        c.sh.store(target, out)
    else:
        c.write(out)
    return code


# ---------------------------------------------------------------------- directories
def change_dir(c: Call, target: str, label: str) -> int:
    try:
        c.vst.change_dir(target)
        return 0
    except VFSError as problem:
        if c.sh.dash:
            return c.complain(f"cd: can't cd to {target}", 2)
        return c.complain(f"{label}: {target}: {problem}")


@builtin("cd")
def _cd(c: Call) -> int:
    args = [a for a in c.args if a not in ("-P", "-L", "--", "-e")]
    if len(args) > 1:
        return c.complain("cd: too many arguments")
    target = args[0] if args else c.vst.env.get("HOME", "/")
    back = target == "-"
    if back:
        target = c.vst.env.get("OLDPWD", "")
        if not target:
            return c.complain("cd: OLDPWD not set")
    code = change_dir(c, target or ".", "cd")
    if back and not code:
        c.write(c.vst.current_working_dir + "\n")
    return code


@builtin("pwd")
def _pwd(c: Call) -> int:
    c.write(c.vst.current_working_dir + "\n")
    return 0


@builtin("pushd", "popd", "dirs")
def _folders(c: Call) -> int:
    stack, home = c.sh.folders, c.vst.env.get("HOME", "/")
    given = next((a for a in c.args if not a.startswith("-") or a == "-"), "")
    here = c.vst.current_working_dir
    if c.name == "dirs" and "-c" in c.args:
        stack.clear()
        return 0
    if c.name == "pushd":
        if not given and not stack:
            return c.complain("pushd: no other directory")
        code = change_dir(c, given or stack.pop(0), "pushd")
        if code:
            return code
        stack.insert(0, here)
    elif c.name == "popd":
        if not stack:
            return c.complain("popd: directory stack empty")
        code = change_dir(c, stack.pop(0), "popd")
        if code:
            return code
    shown = [folder if "-l" in c.args or not (folder + "/").startswith(home + "/") else "~" + folder[len(home):] for folder in [c.vst.current_working_dir] + stack]
    c.write(("\n" if "-p" in c.args else " ").join(shown) + "\n")
    return 0


# ---------------------------------------------------------------------- control flow
@builtin("exit", "logout")
def _exit(c: Call) -> int:
    if c.args and not re.fullmatch(r"-?\d+", c.args[0]):
        c.complain(f"exit: {c.args[0]}: numeric argument required" if not c.sh.dash else f"exit: Illegal number: {c.args[0]}")
        raise ControlFlow("exit", 2)
    raise ControlFlow("exit", int(c.args[0]) if c.args else c.sh.status)


@builtin("return")
def _return(c: Call) -> int:
    if not c.sh.locals and not c.sh.sourcing and not c.sh.dash:
        return c.complain("return: can only `return' from a function or sourced script", 2)
    raise ControlFlow("return", int(c.args[0]) if c.args and c.args[0].isdigit() else c.sh.status)


@builtin("break", "continue")
def _break(c: Call) -> int:
    if not c.sh.looping:
        return 0 if c.sh.dash else c.complain(f"{c.name}: only meaningful in a `for', `while', or `until' loop", 0)
    raise ControlFlow(c.name, min(int(c.args[0]) if c.args and c.args[0].isdigit() else 1, c.sh.looping))


@builtin("eval")
def _eval(c: Call) -> int:
    text = " ".join(c.args)
    try:
        c.sh.status = 0
        c.sh.statements(parse(text, c.sh.dash), c.io)
    except ShellSyntaxError as problem:
        c.sh.syntax_error(problem, text, c.io, f"{c.sh.where()}: eval")
        if c.sh.dash and c.sh.script:
            raise ControlFlow("exit", 2)
        return 2
    return c.sh.status


@builtin("source", ".")
def _source(c: Call) -> int:
    if not c.args:
        return c.complain(f"{c.name}: filename argument required\n{c.name}: usage: {c.name} filename [arguments]", 2)
    sh, path = c.sh, c.args[0]
    found = sh.find_program(path) if "/" not in path else None
    if sh.dash and not found and "/" not in path:
        return c.stop(f".: {path}: not found")
    try:
        text = c.vst.read_file(found[0] if found else path)
    except VFSError as problem:
        return c.stop(f".: cannot open {path}: {str(problem).replace(' or directory', '')}") if sh.dash else c.complain(f"{path}: {problem}")
    program, problem = parse_script(text, sh.dash)
    saved = sh.positional, sh.source, sh.line
    if len(c.args) > 1:
        sh.positional = sh.positional[:1] + c.args[1:]
    sh.source = path
    sh.sourcing += 1
    sh.status = 0
    try:
        sh.source_lines(program, c.io)
        if problem:
            sh.syntax_error(problem, text, c.io, "" if sh.dash else path if sh.script else f"{sh.where()}: {path}")
    except ControlFlow as flow:
        if flow.kind != "return":
            raise
        sh.status = flow.value
    finally:
        sh.sourcing -= 1
        if len(c.args) > 1:
            sh.positional = saved[0]
        sh.source, sh.line = saved[1:]
    return sh.status


@builtin("exec")
def _exec(c: Call) -> int:
    args = list(c.args)
    while args and args[0] in ("-a", "-c", "-l", "--"):
        if args.pop(0) == "-a" and args:
            args.pop(0)
    if not args:
        return 0
    if "/" not in args[0] and not c.sh.find_program(args[0]):
        c.complain(f"exec: {args[0]}: not found")
        if not c.sh.script:
            return 127
        raise ControlFlow("exit", 127)
    if "/" in args[0]:
        path, reason = c.vst.abspath(args[0]), ""
        try:
            node = c.vst.lookup(path)
            reason = "Is a directory" if node.kind == "dir" else "" if c.vst.may(node, 1) else "Permission denied"
        except VFSError as problem:
            reason = str(problem)
        if reason:
            code = 127 if reason == "No such file or directory" else 126
            if c.sh.dash:
                c.complain(f"exec: {args[0]}: {'not found' if code == 127 else 'Permission denied'}")
            else:
                c.complain(f"{path}: {reason}")
                if code == 126:
                    c.complain(f"exec: {path}: cannot execute: {reason}")
            if not c.sh.script:
                return code
            raise ControlFlow("exit", code)
    code = c.sh.invoke(args, c.io, functions=False)
    if code == 0 and args[0].split("/")[-1] in ("bash", "sh", "su", "sudo") and not c.sh.script:
        return code                                     # another shell at the prompt takes over
    raise ControlFlow("exit", code)


@builtin("command", "builtin")
def _command(c: Call) -> int:
    args = list(c.args)
    if args[:1] in (["-v"], ["-V"]):
        code = 1
        for name in args[1:]:
            line = describe(c.sh, name, args[0] == "-V")
            if line:
                c.write(line + "\n")
                code = 0
            elif args[0] == "-V":
                c.complain(f"command: {name}: not found")
        return code if not c.sh.dash or not code else 127
    args = args[1:] if args[:1] in (["-p"], ["--"]) else args
    return c.sh.invoke(args, c.io, functions=False) if args else 0


def describe(shell: Shell, name: str, verbose: bool) -> str:
    """What 'type' (verbose) and 'command -v' say about a name. Empty when nothing is found."""
    if name in shell.aliases and not shell.script:
        return f"{name} is aliased to `{shell.aliases[name]}'" if verbose else f"alias {name}='{shell.aliases[name]}'"
    if name in KEYWORDS:
        return f"{name} is a shell keyword" if verbose else name
    if name in shell.functions:
        return f"{name} is a {'shell ' if shell.dash else ''}function" if verbose else name
    if name in BUILTINS and not (shell.dash and name in BASH_ONLY):
        return f"{name} is a shell builtin" if verbose else name
    found = shell.find_program(name) if "/" not in name else ((name, None) if shell.vst.exists(name) else None)
    return (f"{name} is {found[0]}" if verbose else found[0]) if found else ""


@builtin("type")
def _type(c: Call) -> int:
    code, flags = 0, "".join(a[1:] for a in c.args if a.startswith("-"))
    for name in [a for a in c.args if not a.startswith("-")]:
        line = describe(c.sh, name, True)
        path = c.sh.find_program(name) if "P" in flags or "a" in flags else None
        if "P" in flags:
            line = f"{name} is {path[0]}" if path else ""
        if not line:
            code = 1
            if c.sh.dash:
                c.write(f"{name}: not found\n")
                code = 127
            elif not set(flags) & set("tpP"):
                c.complain(f"type: {name}: not found")
        elif "t" in flags:
            c.write(next((kind for text, kind in (("aliased", "alias"), ("a shell keyword", "keyword"), ("a function", "function"), ("a shell builtin", "builtin")) if text in line), "file") + "\n")
        elif "p" in flags or "P" in flags:
            c.write(line.split(" is ")[1] + "\n" if " is /" in line else "")
        else:
            source = show_function(name, c.sh.functions[name]) if line.endswith("is a function") else ""
            c.write(line + "\n" + source + (f"{name} is {path[0]}\n" if path and not line.endswith(path[0]) else ""))
    return code


# ---------------------------------------------------------------------- variables
def declaration(shell: Shell, name: str) -> str:
    """One line of declare -p."""
    env, exported = shell.vst.env, shell.vst.frame.exported
    listed = name in shell.arrays
    flags = ("A" if name in shell.maps else "a" if listed else "") + "".join(letter for letter, group in (("i", shell.integers), ("r", shell.readonly), ("x", exported)) if name in group)

    def quote(value: str) -> str:
        return '"' + re.sub(r'(["\\$`])', r"\\\1", value) + '"' if not re.search(r"[\x00-\x1f]", value) else quote_word(value)
    head = f"declare -{flags or '-'} {name}"
    if listed:
        table = shell.arrays[name]
        body = " ".join(f"[{key if isinstance(key, int) else key if re.fullmatch(r'[A-Za-z0-9_./-]+', key) else quote(key)}]={quote(table[key])}" for key in shell.keys(name))
        return f"{head}=({body}{' ' if name in shell.maps and body else ''})"
    return f"{head}={quote(env[name])}" if name in env else head


def all_variables(shell: Shell) -> str:
    """The output of 'set' without arguments."""
    env, lines = shell.vst.env, []
    for name in sorted({*env, *shell.arrays}):
        if name in shell.arrays:
            lines.append(re.sub(r"^declare -\S+ ", "", declaration(shell, name)))
        else:
            lines.append(f"{name}={quote_word(env[name]) if env[name] else ''}")
    return "".join(line + "\n" for line in lines)


@builtin(*sorted(DECLARATIONS))
def _declare(c: Call) -> int:
    sh, frame = c.sh, c.vst.frame
    args, flags, dropped = list(c.args), set(), set()
    while args and re.fullmatch(r"[-+][A-Za-z]+|--", args[0]):
        word = args.pop(0)
        (flags if word[0] == "-" else dropped).update(word[1:].replace("-", ""))
    own = c.name == "local" or (c.name in ("declare", "typeset") and bool(sh.locals) and "g" not in flags)
    if c.name == "local" and not sh.locals:
        return c.stop("local: not in a function") if sh.dash else c.complain("local: can only be used in a function")
    if c.name == "export" and "n" in flags:
        dropped.add("x")
    elif c.name == "export":
        flags.add("x")
    elif c.name == "readonly":
        flags.add("r")
    if flags & {"f", "F"}:
        if c.name == "export":
            sh.passed.update(args)
        elif c.name in ("declare", "typeset"):
            known = [name for name in (args or sorted(sh.functions)) if name in sh.functions]
            c.write("".join((f"declare -f{'x' if name in sh.passed else ''} {name}\n" if not args else f"{name}\n") if "F" in flags else show_function(name, sh.functions[name]) for name in known))
            return 0 if len(known) == len(args) or not args else 1
        return 0
    if not args or "p" in flags:
        group = frame.exported if "x" in flags else sh.readonly if "r" in flags else set(sh.maps) if "A" in flags else {n for n in sh.arrays if n not in sh.maps} if "a" in flags else sh.integers if "i" in flags else None
        code = 0
        if not args and group is None and "p" not in flags:
            c.write(all_variables(sh))
            return 0
        for name in args or sorted(n for n in (group if group is not None else {*frame.env, *sh.arrays}) if n in frame.env or n in sh.arrays):
            if name in frame.env or name in sh.arrays:
                c.write(declaration(sh, name) + "\n")
            else:
                code = c.complain(f"{c.name}: {name}: not found")
        return code
    code = 0
    for item in args:
        match = ASSIGNMENT.match(item)
        name, index, plus = match.groups() if match else (item, None, "")
        value: Optional[str] = item[match.end():] if match else None
        if not match and not NAME.fullmatch(name):
            code = c.stop(f"{c.name}: {item.partition('=')[0]}: bad variable name") if sh.dash else c.complain(f"{c.name}: `{item}': not a valid identifier")
            continue
        if own:
            sh.remember(name)
        if name in sh.readonly and (value is not None or "r" in dropped):
            code = c.stop(f"{c.name}: {name}: is read only") if sh.dash else c.complain(f"{name}: readonly variable")
            continue
        if "i" in flags:
            sh.integers.add(name)
        if "A" in flags:
            sh.maps.add(name)
        if flags & {"a", "A"}:
            sh.arrays.setdefault(name, {})
        if value is not None and value.startswith("\0("):
            sh.assign_array(name, value[2:-1], bool(plus))
        elif value is not None:
            sh.put(name, index, value, bool(plus))
        if "r" in flags:
            sh.readonly.add(name)
        if "x" in dropped:
            frame.exported.discard(name)
        elif "x" in flags:
            frame.exported.add(name)
            if name == "HISTFILE" and name in frame.env:
                frame.exported.discard("HISTFILE_UNSET")
    return code


@builtin("unset")
def _unset(c: Call) -> int:
    sh, flags, code = c.sh, "".join(a[1:] for a in c.args if a.startswith("-")), 0
    for item in [a for a in c.args if not a.startswith("-")]:
        match = ELEMENT.fullmatch(item)
        if not match:
            code = c.complain(f"unset: `{item}': not a valid identifier")
            continue
        name, index = match.groups()
        if "f" in flags:
            sh.functions.pop(name, None)
        elif name in sh.readonly:
            code = c.complain(f"unset: {name}: cannot unset: readonly variable")
        elif index and index not in ("@", "*") and name in sh.arrays:
            key = sh.subscript(name, index)
            sh.arrays[name].pop(key, None)
            if key in (0, "0"):
                c.vst.env.pop(name, None)
        else:
            known = name in c.vst.env or name in sh.arrays
            c.vst.env.pop(name, None)
            sh.arrays.pop(name, None)
            for group in (sh.maps, sh.integers, c.vst.frame.exported):
                group.discard(name)
            if not known and "v" not in flags:
                sh.functions.pop(name, None)
            if name == "HISTFILE":
                c.vst.frame.exported.add("HISTFILE_UNSET")
    return code


# ---------------------------------------------------------------------- options
def read_options(shell: Shell, args: List[str], flags: set) -> Tuple[List[str], str, str]:
    """Applies -e, +x, -euo pipefail ... to flags. Returns the other arguments, a listing to print, and a wrong option."""
    listing = ""
    while args and re.fullmatch(r"[-+][A-Za-z]+", args[0]):
        word = args.pop(0)
        change = flags.add if word[0] == "-" else flags.discard
        for letter in word[1:]:
            if letter == "o":
                if not args:
                    listing = word[0]
                    break
                if args[0] not in SET_OPTIONS:
                    return args, "", f"{args[0]}: invalid option name"
                change(args.pop(0))
            elif letter in LETTERS:
                change(LETTERS[letter])
            elif letter not in "ilsrD":
                return args, "", f"{word[0]}{letter}: invalid option"
    return args, listing, ""


@builtin("set")
def _set(c: Call) -> int:
    sh = c.sh
    if not c.args:
        c.write(all_variables(sh))
        return 0
    args, listing, wrong = read_options(sh, list(c.args), sh.flags)
    if sh.dash and (wrong or "pipefail" in c.args[1:2]):
        return c.stop(f"set: Illegal option {'-o ' + wrong.partition(':')[0] if wrong.endswith('name') else wrong.partition(':')[0] or '-o pipefail'}")
    if wrong:
        c.complain(f"set: {wrong}")
        if wrong.endswith("invalid option"):
            c.error("set: usage: set [-abefhkmnptuvxBCHP] [-o option-name] [--] [arg ...]\n")
        return 2
    if listing == "-":
        c.write("".join(f"{name:<15}\t{'on' if name in sh.flags else 'off'}\n" for name in SET_OPTIONS))
    elif listing:
        c.write("".join(f"set {'-' if name in sh.flags else '+'}o {name}\n" for name in SET_OPTIONS))
    if args and args[0] in ("--", "-"):
        sh.positional = sh.positional[:1] + args[1:]
    elif args:
        sh.positional = sh.positional[:1] + args
    return 0


@builtin("shopt")
def _shopt(c: Call) -> int:
    sh, flags = c.sh, "".join(a[1:] for a in c.args if a.startswith("-"))
    known = SET_OPTIONS if "o" in flags else SHOPT_OPTIONS
    names, code = [a for a in c.args if not a.startswith("-")], 0
    for name in names or known:
        if name not in known:
            code = c.complain(f"shopt: {name}: invalid shell option name")
        elif "s" in flags and names:
            sh.flags.add(name)
        elif "u" in flags and names:
            sh.flags.discard(name)
        else:
            on = name in sh.flags
            if names:
                code = code or int(not on)
            elif ("s" in flags and not on) or ("u" in flags and on):
                continue
            if "p" in flags:
                c.write(f"shopt -{'s' if on else 'u'} {name}\n")
            elif "q" not in flags:
                c.write(f"{name:<15}\t{'on' if on else 'off'}\n")
    return code


@builtin("shift")
def _shift(c: Call) -> int:
    count = int(c.args[0]) if c.args and c.args[0].isdigit() else 1
    if count > len(c.sh.positional) - 1:
        return c.stop("shift: can't shift that many") if c.sh.dash else 1
    del c.sh.positional[1:1 + count]
    return 0


@builtin("getopts")
def _getopts(c: Call) -> int:
    if len(c.args) < 2:
        c.error("getopts: usage: getopts optstring name [arg ...]\n")
        return 2
    sh, env, (spec, name, *given) = c.sh, c.vst.env, c.args
    args, silent = given or sh.positional[1:], spec.startswith(":")
    index = int(env["OPTIND"]) if env.get("OPTIND", "").isdigit() and env["OPTIND"] != "0" else 1
    place = sh.option_at[1] if sh.option_at[0] == index else 1

    def finish(letter: str, value: Optional[str], code: int = 0) -> int:
        env["OPTIND"] = str(index)
        sh.option_at = (index, place)
        env.pop("OPTARG", None)
        if value is not None:
            env["OPTARG"] = value
        sh.store(name, letter)
        return code

    word = args[index - 1] if index <= len(args) else ""
    if place == 1 and (len(word) < 2 or word[0] != "-" or word == "--"):
        index += word == "--"
        return finish("?", None, 1)
    letter, place = word[place], place + 1
    rest = word[place:]
    at = spec.find(letter, int(silent))
    if letter == ":" or at < 0:
        if not rest:
            index, place = index + 1, 1
        if not silent and env.get("OPTERR", "1") != "0":
            c.error(f"{sh.positional[0]}: illegal option -- {letter}\n")
        return finish("?", letter if silent else None)
    if spec[at + 1:at + 2] != ":":
        if not rest:
            index, place = index + 1, 1
        return finish(letter, None)
    index, place = index + 1, 1
    if rest:
        return finish(letter, rest)
    if index <= len(args):
        index += 1
        return finish(letter, args[index - 2])
    if silent:
        return finish(":", letter)
    c.error(f"{sh.positional[0]}: option requires an argument -- {letter}\n")
    return finish("?", None)


# ---------------------------------------------------------------------- input
def split_fields(text: str, separators: str, limit: int = 0) -> List[str]:
    """Splits like $IFS does: a run of blanks counts once, every other separator counts by itself.

    With a limit the last field keeps the rest of the text."""
    blank, hard = "".join(s for s in separators if s in BLANKS), "".join(s for s in separators if s not in BLANKS)
    if not separators:
        return [text] if text else []
    forms = ([f"[{blank}]*[{re.escape(hard)}][{blank}]*" if blank else f"[{re.escape(hard)}]"] if hard else []) + ([f"[{blank}]+"] if blank else [])
    border = re.compile("|".join(forms))
    text = text.strip(blank) if blank else text
    out: List[str] = []
    while text:
        found = border.search(text)
        if found and limit and len(out) == limit - 1 and found.end() < len(text):
            return out + [text]
        out.append(text[:found.start()] if found else text)
        text = text[found.end():] if found else ""
    return out


@builtin("read")
def _read(c: Call) -> int:
    sh, args, names = c.sh, list(c.args), []
    given: Dict[str, str] = {}
    while args:
        arg = args.pop(0)
        if names or not arg.startswith("-") or arg == "-":
            names.append(arg)
            continue
        if arg == "--":
            names += args
            break
        for at, letter in enumerate(arg[1:], 2):
            if sh.dash and letter not in "pr":
                return c.complain(f"read: Illegal option -{letter}", 2)
            if letter in "adinNptu":
                given[letter] = arg[at:] or (args.pop(0) if args else "")
                break
            if letter not in "ers":
                c.complain(f"read: -{letter}: invalid option")
                c.error("read: usage: read [-ers] [-a array] [-d delim] [-i text] [-n nchars] [-N nchars] [-p prompt] [-t timeout] [-u fd] [name ...]\n")
                return 2
            given[letter] = ""
    source = c.io.stdin
    if "u" in given:
        source = c.io.table().get(int(given["u"]) if given["u"].isdigit() else -1)
        if not isinstance(source, Stdin):
            return c.complain(f"read: {given['u']}: invalid file descriptor: Bad file descriptor")
    if "p" in given and source.is_tty and not sh.script:
        c.error(given["p"])
    mark = given["d"][:1] or "\0" if "d" in given else "\n"
    count = next((int(given[k]) for k in "nN" if given.get(k, "").isdigit()), 0)
    if count:
        text = source.take(count)
        found = len(text) == count
        if "n" in given and mark in text:
            source.at -= len(text) - text.index(mark) - 1
            text, found = text[:text.index(mark)], True
    else:
        text, found = source.until(mark)
        while "r" not in given and found and mark == "\n" and re.search(r"(?<!\\)(?:\\\\)*\\$", text):       # a backslash continues the line
            more, found = source.until(mark)
            text = text[:-1] + more
    text = text.replace("\0", "")
    if "r" not in given:
        text = re.sub(r"\\(.)", r"\1", text, flags=re.S)
    separators = c.vst.env.get("IFS", BLANKS)
    if "a" in given:
        sh.arrays[given["a"]] = dict(enumerate(split_fields(text, separators)))
        c.vst.env[given["a"]] = sh.arrays[given["a"]].get(0, "")
    elif not names:
        sh.put("REPLY", None, text)
    elif "N" in given:
        for name in names:
            sh.store(name, text if name == names[0] else "")
    else:
        fields = split_fields(text, separators, len(names))
        for index, name in enumerate(names):
            sh.store(name, fields[index] if index < len(fields) else "")
    return 0 if found else 1


@builtin("mapfile", "readarray")
def _mapfile(c: Call) -> int:
    given: Dict[str, str] = {}
    args, name = list(c.args), "MAPFILE"
    while args:
        arg = args.pop(0)
        if not arg.startswith("-"):
            name = arg
            continue
        for at, letter in enumerate(arg[1:], 2):
            if letter in "dnOsuCc":
                given[letter] = arg[at:] or (args.pop(0) if args else "")
                break
            given[letter] = ""
    source: Any = c.io.stdin
    if "u" in given:
        source = c.io.table().get(int(given["u"]) if given["u"].isdigit() else -1)
        if not isinstance(source, Stdin):
            return c.complain(f"{c.name}: {given['u']}: invalid file descriptor: Bad file descriptor")
    mark = given["d"][:1] or "\0" if "d" in given else "\n"
    parts = source.read().split(mark)
    lines = [part if "t" in given else part + mark for part in parts[:-1]] + ([parts[-1]] if parts[-1] else [])
    lines = lines[int(given.get("s") or 0):]
    lines = lines[:int(given["n"])] if int(given.get("n") or 0) else lines
    start = int(given.get("O") or 0)
    c.sh.arrays[name] = {start + at: line.replace("\0", "") for at, line in enumerate(lines)}
    if 0 in c.sh.arrays[name]:
        c.vst.env[name] = c.sh.arrays[name][0]
    else:
        c.vst.env.pop(name, None)
    return 0


# ---------------------------------------------------------------------- history and aliases
@builtin("history")
def _history(c: Call) -> int:
    history = c.vst.history
    if "-c" in c.args:
        history.clear()
        return 0
    if c.args[:1] == ["-d"] and len(c.args) > 1:
        try:
            del history[int(c.args[1]) - 1]
            return 0
        except (ValueError, IndexError):
            return c.complain(f"history: {c.args[1]}: history position out of range")
    if c.args[:1] == ["-w"]:
        try:
            c.vst.write_file(c.sh.variable("HISTFILE") or "/dev/null", "".join(h + "\n" for h in history), mode=0o600)
        except VFSError:
            return 1
        return 0
    if c.args and c.args[0].startswith("-"):
        return 0
    count = int(c.args[0]) if c.args and c.args[0].isdigit() else len(history)
    if not c.sh.script:
        for index, line in list(enumerate(history, 1))[max(0, len(history) - count):]:
            c.write(f"{index:>5}  {line}\n")
    return 0


@builtin("alias")
def _alias(c: Call) -> int:
    code = 0
    for item in c.args:
        name, equals, value = item.partition("=")
        if equals:
            c.sh.aliases[name] = value
        elif name in c.sh.aliases:
            c.write(f"alias {name}='{c.sh.aliases[name]}'\n")
        else:
            code = c.complain(f"alias: {name}: not found")
    if not c.args:
        c.write("".join(f"alias {k}='{v}'\n" for k, v in sorted(c.sh.aliases.items())))
    return code


@builtin("unalias")
def _unalias(c: Call) -> int:
    if "-a" in c.args:
        c.sh.aliases.clear()
    for name in c.args:
        c.sh.aliases.pop(name, None)
    return 0


# ---------------------------------------------------------------------- tests
@builtin("test", "[")
def _test(c: Call) -> int:
    args, sh, name = list(c.args), c.sh, c.name.split("/")[-1]
    if name == "[":
        if not args or args[-1] != "]":
            return c.complain("[: missing `]'", 2)
        args.pop()

    def unary(word: str) -> bool:
        return len(word) == 2 and word[0] == "-" and word[1] in UNARY

    def small(words: List[str]) -> bool:
        """Up to three words: their number decides what they mean."""
        if len(words) < 2:
            return bool(words and words[0])
        if len(words) == 2:
            if words[0] == "!":
                return not words[1]
            if not unary(words[0]):
                raise VFSError(f"{words[0]}: unary operator expected")
            return file_test(sh, *words)
        first, op, last = words
        if sh.dash and op == "==":               # dash has no == in [ ]
            raise VFSError(f"{first}: unexpected operator")
        if op in BINARY:
            return compare(sh, first, op, last)
        if op in ("-a", "-o"):
            return (bool(first) and bool(last)) if op == "-a" else (bool(first) or bool(last))
        if first == "!":
            return not small(words[1:])
        if first == "(" and last == ")":
            return bool(op)
        raise VFSError(f"{op}: binary operator expected")

    def either() -> bool:
        value = both()
        while args and args[0] == "-o":
            args.pop(0)
            value = both() or value
        return value

    def both() -> bool:
        value = single()
        while args and args[0] == "-a":
            args.pop(0)
            value = single() and value
        return value

    def single() -> bool:
        if not args:
            return False
        if len(args) >= 3 and args[1] in BINARY:
            left, op, right = args.pop(0), args.pop(0), args.pop(0)
            return compare(sh, left, op, right)
        head = args.pop(0)
        if head == "!":
            return not single()
        if head == "(":
            value = either()
            if args:
                args.pop(0)
            return value
        if unary(head) and args and args[0] not in ("-a", "-o"):
            return file_test(sh, head, args.pop(0))
        return bool(head)
    try:
        if len(args) < 4:
            return 0 if small(args) else 1
        value = either()
        if args:
            raise VFSError("too many arguments")
    except VFSError as problem:
        return c.complain(f"{name}: {problem}", 2)
    return 0 if value else 1


@builtin("let")
def _let(c: Call) -> int:
    value = 0
    try:
        for item in c.args:
            value = c.sh.arithmetic(item)
    except VFSError as problem:
        return c.complain(f"let: {problem}")
    return 0 if value else 1


# ---------------------------------------------------------------------- jobs and signals
def signal_name(text: str) -> str:
    """EXIT, ERR, INT ... for 0, 2, SIGINT, int. Empty when there is no such signal."""
    if text.isdigit():
        return "EXIT" if text == "0" else SIGNALS[int(text) - 1] if int(text) <= len(SIGNALS) else ""
    name = text.upper()
    name = name[3:] if name.startswith("SIG") else name
    return name if name in SIGNALS or name in ("EXIT", "ERR", "DEBUG", "RETURN") else ""


@builtin("trap")
def _trap(c: Call) -> int:
    traps, args, code = c.sh.traps, list(c.args), 0
    if args[:1] == ["-l"]:
        return BUILTINS["kill"](Call(c.sh, "kill", ["-l"], c.io))
    shown = args[:1] == ["-p"] or not args
    args = args[1:] if args[:1] in (["-p"], ["--"]) else args
    if not shown:
        action = args.pop(0) if len(args) > 1 or not signal_name(args[0]) else "-"      # "trap INT" resets
        for word in args:
            name = signal_name(word)
            if c.sh.dash and name in ("", "ERR", "DEBUG", "RETURN"):
                c.error(f"trap: {word}: bad trap\n")
                return 1
            if not name:
                code = c.complain(f"trap: {word}: invalid signal specification")
            elif action == "-":
                traps.pop(name, None)
            else:
                traps[name] = action
        return code
    order = ["EXIT"] + SIGNALS + ["DEBUG", "ERR", "RETURN"]
    for name in sorted(traps, key=order.index):
        if not args or name in map(signal_name, args):
            quoted = traps[name].replace("'", "'\\''")
            c.write(f"trap -- '{quoted}' {'SIG' if name in SIGNALS and not c.sh.dash else ''}{name}\n")
    return 0


def find_job(shell: Shell, word: str) -> Optional[Job]:
    """The background job that %1, %%, %name or a process number means."""
    if not word.startswith("%"):
        return next((job for job in reversed(shell.jobs) if str(job.pid) == word), None)
    if word in ("%", "%%", "%+"):
        return shell.jobs[-1] if shell.jobs else None
    return next((job for job in shell.jobs if str(job.number) == word[1:] or not word[1:].isdigit() and job.text.startswith(word[1:])), None)


@builtin("jobs")
def _jobs(c: Call) -> int:
    jobs = c.sh.jobs
    for at, job in enumerate(jobs, 1):
        if job.until is not None and job.until <= c.vst.now():
            continue
        if "-p" in c.args:
            c.write(f"{job.pid}\n")
        else:
            c.write(f"[{job.number}]{'+' if at == len(jobs) else '-' if at == len(jobs) - 1 else ' '} {f'{job.pid} ' if '-l' in c.args else ' '}{'Running':<24}{job.text} &\n")
    return 0


@builtin("wait")
def _wait(c: Call) -> int:
    sh, code = c.sh, 0
    words = [a for a in c.args if not a.startswith("-")]
    if not words:
        for job in sorted(sh.jobs, key=lambda j: (j.until is None, j.until)):
            sh.finish_job(job)
        return 0
    for word in words:
        job = find_job(sh, word)
        if job:
            code = sh.finish_job(job)
        else:
            code = c.complain(f"wait: pid {word} is not a child of this shell" if word.isdigit() else f"wait: {word}: no such job" if word.startswith("%") else f"wait: `{word}': not a pid or valid job spec", 127)
    return code


@builtin("fg", "bg")
def _foreground(c: Call) -> int:
    if c.sh.script:
        return c.complain(f"{c.name}: no job control")
    job = find_job(c.sh, c.args[0] if c.args else "%%")
    if not job or job.until is not None and job.until <= c.vst.now():
        return c.complain(f"{c.name}: {c.args[0] if c.args else 'current'}: no such job")
    if c.name == "bg":
        return c.complain(f"bg: job {job.number} already in background", 0)
    c.write(job.text + "\n")
    c.sh.jobs.remove(job)
    return c.sh.finish_job(job)


@builtin("disown")
def _disown(c: Call) -> int:
    chosen = [find_job(c.sh, word) for word in c.args if not word.startswith("-")] or (list(c.sh.jobs) if "-a" in c.args else c.sh.jobs[-1:])
    c.sh.jobs = [job for job in c.sh.jobs if job not in chosen]
    return 0


@builtin("umask")
def _umask(c: Call) -> int:
    frame = c.vst.frame
    value = next((a for a in c.args if not a.startswith("-")), "")
    if not value:
        if "-S" in c.args:
            c.write(",".join(f"{who}={''.join(letter for bit, letter in ((4, 'r'), (2, 'w'), (1, 'x')) if not frame.umask >> shift & bit)}" for who, shift in (("u", 6), ("g", 3), ("o", 0))) + "\n")
        else:
            c.write(f"{frame.umask:04o}\n")
    elif re.fullmatch(r"[0-7]{1,4}", value):
        frame.umask = int(value, 8) & 0o777
    elif re.fullmatch(r"[ugoa]*[=+-][rwx]*(?:,[ugoa]*[=+-][rwx]*)*", value):
        allowed = ~frame.umask & 0o777
        for part in value.split(","):
            who, sign, bits = re.fullmatch(r"([ugoa]*)([=+-])([rwx]*)", part).groups()
            wanted = sum({"r": 4, "w": 2, "x": 1}[b] for b in set(bits))
            for shift in {"u": (6,), "g": (3,), "o": (0,)}.get(who, (6, 3, 0)) if len(who) < 2 else [{"u": 6, "g": 3, "o": 0}.get(w, 0) for w in who]:
                old = allowed >> shift & 7
                new = wanted if sign == "=" else old | wanted if sign == "+" else old & ~wanted
                allowed = allowed & ~(7 << shift) | new << shift
        frame.umask = ~allowed & 0o777
    else:
        return c.complain(f"umask: {value}: invalid symbolic mode operator")
    return 0


@builtin("ulimit")
def _ulimit(c: Call) -> int:
    if "-a" in c.args:
        c.write("real-time non-blocking time  (microseconds, -R) unlimited\ncore file size              (blocks, -c) 0\ndata seg size               (kbytes, -d) unlimited\nscheduling priority                 (-e) 0\n"
                "file size                   (blocks, -f) unlimited\npending signals                     (-i) 127734\nmax locked memory           (kbytes, -l) 4112016\nmax memory size             (kbytes, -m) unlimited\n"
                "open files                          (-n) 1024\npipe size                (512 bytes, -p) 8\nPOSIX message queues         (bytes, -q) 819200\nreal-time priority                  (-r) 0\n"
                "stack size                  (kbytes, -s) 8192\ncpu time                   (seconds, -t) unlimited\nmax user processes                  (-u) 127734\nvirtual memory              (kbytes, -v) unlimited\nfile locks                          (-x) unlimited\n")
    elif len(c.args) < 2:
        c.write({"-n": "1024", "-u": "127734", "-s": "8192", "-c": "0"}.get(c.args[0] if c.args else "", "unlimited") + "\n")
    return 0


@builtin("times")
def _times(c: Call) -> int:
    c.write("0m0.021s 0m0.009s\n0m0.034s 0m0.017s\n")
    return 0


@builtin("help")
def _help(c: Call) -> int:
    c.write("GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\nThese shell commands are defined internally.  Type `help' to see this list.\nType `help name' to find out more about the function `name'.\n")
    return 0


@builtin("hash", "enable", "bind", "complete", "compgen", "compopt", "suspend", "caller")
def _quiet(c: Call) -> int:
    return 0
