# ChameleonShell: documentation

Start with the [README](README.md) for what it is and how to start it. This file explains how every part works, how the numbers were measured, and what the limits are.

1. [The way of one command](#1-the-way-of-one-command)
2. [Files of the repository](#2-files-of-the-repository)
3. [The state tree](#3-the-state-tree)
4. [The shell](#4-the-shell)
5. [The slow path](#5-the-slow-path)
6. [Cloud decoys](#6-cloud-decoys)
7. [SSH listener](#7-ssh-listener)
8. [Records](#8-records)
9. [Web console and API](#9-web-console-and-api)
10. [Classifier and risk score](#10-classifier-and-risk-score)
11. [Rule compiler](#11-rule-compiler)
12. [Campaigns, recordings, scenes](#12-campaigns-recordings-scenes)
13. [Benchmarks](#13-benchmarks)
14. [The published site](#14-the-published-site)
15. [Settings](#15-settings)
16. [Running it on the open internet](#16-running-it-on-the-open-internet)
17. [Changing the code](#17-changing-the-code)
18. [Known limits](#18-known-limits)
19. [Work of others](#19-work-of-others)

---

## 1. The way of one command

```text
visitor --SSH/SFTP/SCP--> SSH listener --+
                                         +--> shell interpreter --> state tree --> answer to the visitor
operator --browser------> web console ---+          |                   ^
                                                    |                   | checked change
                                                    +--> slow path -----+
                                                         templates, or a language model if one is set

after the answer has left:  command --> classifier --> risk score --> rule compiler --> records, rule files
```

The answer is sent first and analysed afterwards, so the analysis never shows in the response time.

Nothing a visitor types is ever run on the real machine. The shell is an interpreter in Python that works on a tree in memory. It opens no socket and starts no process.

## 2. Files of the repository

| Path | What it does |
|---|---|
| `backend/deception_engine/vst_state_tree.py` | The state of the host: files, users, processes, sockets, clock, cloud data |
| `backend/deception_engine/shell_parser.py`, `shell_runtime.py`, `shell_builtins.py` | Parser, interpreter and builtin commands of the shells `bash` and `dash` |
| `backend/deception_engine/commands_*.py`, `command_support.py` | The programs: files, text, system, network, scripting, less known ones (`minor`) |
| `backend/deception_engine/fast_path_router.py` | `HoneypotSession`: one visitor, one host, one shell. Every other part uses this class |
| `backend/deception_engine/llm_slow_path.py`, `slow_path_templates.py` | Answers for large programs such as `aws`, `kubectl`, `docker`, and the optional language model |
| `backend/deception_engine/cloud_metadata_decoy.py` | Instance metadata service and Kubernetes API |
| `backend/deception_engine/ssh_honeypot_server.py` | SSH listener |
| `backend/deception_engine/static_baseline.py` | A table of fixed answers, the simplest honeypot there is, for comparison |
| `backend/mitre_classifier/` | Technique signatures, risk score, rule compiler |
| `backend/telemetry_sandbox/` | Campaigns, terminal recordings, probes and measurements |
| `backend/service.py`, `backend/main.py`, `backend/config.py` | What the web console can do, its HTTP server, all settings |
| `benchmarks/` | The full measurement and its results |
| `frontend/`, `pages/` | The web pages. `frontend/js/skin.js` draws the animal on the home page (WebGL 2, no library) |
| `scripts/build_pages.py` | Builds the published site and keeps its numbers true |

The engine (`deception_engine`, `mitre_classifier`, `telemetry_sandbox`, `service.py`) needs only the standard library of Python 3.13 or later. FastAPI, Uvicorn and AsyncSSH are needed for the web console and the SSH listener.

## 3. The state tree

The state of the host after command `t` is one tuple:

```text
S(t) = ( F, E, P, N, C, tau )
```

| Part | Content |
|---|---|
| F, files | Directories, files, links and devices with owner, mode, size, times and content. Hard links share one inode. <!--inodes-->749<!--/--> inodes at the start |
| E, environment | Variables, functions and aliases of the login |
| P, processes | One table behind `ps`, `top`, `jobs`, `kill`, `pgrep` and `/proc` |
| N, sockets | Listening ports and connections behind `ss`, `netstat`, `lsof` and `/proc/net` |
| C, cloud | Instance metadata, role credentials, Kubernetes service account and secrets, all made up |
| tau, clock | One clock behind `date`, `uptime`, file times and process start times. It follows real time plus the time that commands would have taken, and never runs backwards |

Every command reads and changes this one tree. That is why `ls -i`, `stat`, `find`, `du` and `sha256sum` agree on a file that the visitor has just written, and why a process started in the background is in `ps`, in `/proc` and dies with `kill`.

The host is an Ubuntu 22.04 server on an EC2 instance that works as a node of a Kubernetes cluster. Names, keys and tokens come from a seed. The same seed gives the same host, another seed another one (`DECOY_SEED`, or a random seed that is made once and kept in the data folder).

Limits for one host: 20,000 inodes, 32 MB of content, 400 processes. A visitor who goes over them sees the error that a real host would give (`No space left on device`, `Resource temporarily unavailable`).

## 4. The shell

`shell_parser.py` turns a line into a syntax tree, `shell_runtime.py` walks it, `shell_builtins.py` has the commands that are part of the shell. Supported are:

- pipes, lists (`;`, `&&`, `||`, `&`), subshells, groups, `if`, `for`, `while`, `until`, `case`, `select`, functions with `local`, `[[ ]]` with patterns and `=~`, `(( ))`;
- quoting, variables, indexed and associative arrays, `${...}` with defaults, cuts, replacements, slices and indirection, `$(...)`, `$((...))`, `<(...)` and `>(...)`, brace expansion, globs, tilde;
- redirections of all kinds, lasting ones with `exec`, here-documents, here-strings, `/dev/tcp/host/port`;
- background jobs with `jobs`, `wait`, `kill` and `disown`, `trap` for signals, `EXIT`, `ERR` and `DEBUG`, the options `-e`, `-u`, `-x`, `-n`, `-f`, `pipefail` and others;
- history, aliases, `source`, scripts with a `#!` line, `sudo` and `su` with their own identity.

`sh` is `dash`, as on every Ubuntu: it knows no arrays and no `[[ ]]`, and its messages look different. `bash <(curl ...)`, `curl ... | bash -s -- arguments` and a script with Windows line endings behave as on a real host.

**Compared with the real shells.** <!--shells.cases-->416<!--/--> scripts were run by `bash` 5.1 and `dash` 0.5.11 in an Ubuntu 22.04 container and by the engine. Output, error text and exit code are the same for <!--shells.same-->416 of 416<!--/-->, measured times aside. The scripts and the answers of the real shells are in `benchmarks/shell_cases.txt` and `benchmarks/shell_answers.json`, and `python -m benchmarks.run --check` compares them again. The engine was corrected with these scripts in view, so the figure says what has been checked, not how an unknown script will do.

More than 400 commands work on the tree. `awk`, `sed`, `grep`, `find`, `tar`, `python3`, `perl` and others are interpreters of the part of their language that shows up in attacks, not tables of answers.

Limits for one line: 20,000 steps, one second of computing, 1 MB of output, 40 levels of calls. An endless loop therefore ends like one that was interrupted, a fork bomb ends with `Resource temporarily unavailable`, and the next command works again.

An error inside the emulation is never shown. The visitor sees `Segmentation fault (core dumped)`, and the operator finds a `fault` record with the line that caused it.

## 5. The slow path

Some programs are too large to rebuild: `aws`, `kubectl`, `docker`, `gcc`, `git`, `psql` and the like. They are answered in three steps:

1. **A template** in `slow_path_templates.py` answers the calls that matter. Templates use the same tree: `docker run` adds a container to `docker ps`, `kubectl` and a direct request to the API give the same answer, `gcc` leaves a program that can be run.
2. **A language model**, if one is set (`LLM_PROVIDER`). It gets the state that its answer has to fit, and the command line as data. It returns `{stdout, stderr, exit_code, state_patch}` in a fixed JSON schema. The answer is thrown away when the shape is wrong, the text is too long or speaks about itself, a path points to `/proc`, `/sys`, `/dev` or `/boot`, or the patch cannot be applied as a whole.
3. **A fixed error** if there is no template and no usable answer. It is the same every time, like that of a broken installation.

A program that does not exist on the host is `command not found`. No model is asked about it.

The model never touches the tree itself. It proposes a change, and the change is applied completely or not at all:

```text
S(t+1) = S(t) + dS(t)     if every part of dS(t) can be applied
S(t+1) = S(t)             otherwise
```

Requests end after 6 seconds. After three failures in a row the model is left alone for a minute. There are at most 30 requests per minute, and the same question is asked once.

| Provider | Settings |
|---|---|
| `LLM_PROVIDER=gemini` | `GEMINI_API_KEY`, `GEMINI_MODEL` (default `gemini-helium`) |
| `LLM_PROVIDER=ollama` | `OLLAMA_HOST` (default `http://127.0.0.1:11434`), `OLLAMA_MODEL` (default `llama3.2`) |

Without `LLM_PROVIDER` nothing that a visitor types leaves the machine. All benchmarks were made without a model.

## 6. Cloud decoys

- **Instance metadata**, `http://169.254.169.254/`: version 2 with tokens that expire (`PUT /latest/api/token`), version 1 without a token, the usual tree with identity document, network data, user data and role credentials.
- **Kubernetes**: a service account below `/var/run/secrets` with few rights, the API at `https://kubernetes.default.svc`, and `kubectl` with pods, secrets and nodes.
- **AWS command line**: `aws sts get-caller-identity`, `aws s3 ls` and others, with the keys that the visitor has found.

`curl`, `wget`, Python and `/dev/tcp` all reach the same decoys. The keys have the right format and open nothing.

## 7. SSH listener

```bash
python -m backend.deception_engine.ssh_honeypot_server
```

It offers the version string and the algorithms of OpenSSH 8.9p1 on Ubuntu 22.04. Interactive terminals (with Tab, arrow keys, Ctrl-C), single commands, piped input, SFTP and SCP all work on the same tree.

- **One host for each source address.** It is kept for 24 hours, so a visitor who comes back finds their files. At most 500 hosts are kept.
- **Passwords.** An address gets in with its first, second or third password; which one depends on the address. This machine itself gets in with the first one, but through Docker it has the address of the Docker network. The accepted pair keeps working, and no other password opens that account afterwards. Public keys are noted and refused.
- **Tunnels are always refused**, in both directions. The listener cannot be used to reach another machine.
- **Files** that a visitor uploads stay in memory, up to 8 MB each. The record has their size and SHA-256.

## 8. Records

Everything is in the data folder (`DATA_DIR`, in containers the volume `data`).

| File | Content |
|---|---|
| `events-<date>.jsonl` | One JSON object per line, one file per day (UTC) |
| `casts/<date-time>-<session>.cast` | Every terminal as an asciicast v2 recording; `asciinema play` shows it |
| `rules/chameleonshell.rules`, `.conf`, `.nft` | Rules for Snort 3, ModSecurity and nftables, each rule once |
| `host_*`, `seed` | Keys of the SSH server and the seed of the persona. Keep them: a host whose key changes gives itself away |

Kinds of events, all with `time`, `session` and `address`:

| `event` | More fields |
|---|---|
| `connect`, `disconnect` | `port`; the highest risk score |
| `login` | `user`, `password`, `accepted`, `client` |
| `key` | `user`, `fingerprint` |
| `command` | `user`, `command`, `exit_code`, `milliseconds`, `slow_path`, `techniques`, `severity`, `risk`, `indicators`, `rules` |
| `upload` | `path`, `size`, `sha256` |
| `tunnel` | `target`, `allowed` (always false) |
| `fault` | The line and the internal error. There should be none |

## 9. Web console and API

```bash
python -m backend.main        # http://127.0.0.1:8080
```

Every browser gets its own host by a cookie. It ends after half an hour without a command. The console has no login and therefore listens on this machine only.

| Route | Answer |
|---|---|
| `GET /api/health` | State and version |
| `POST /api/terminal/execute` `{command, target, attacker_ip}` | Output, techniques and rules. `target`: `both`, `chameleonshell`, `static` |
| `POST /api/terminal/reset` | A new host |
| `GET /api/vst/tree` | File tree, environment, sockets, processes |
| `GET /api/mitre/tactics`, `/api/mitre/telemetry` | Matrix with the tactics seen; summary of the session |
| `POST /api/mitre/classify`, `/api/rules/synthesize` `{command, technique_id, attacker_ip}` | One command on its own |
| `GET /api/campaigns`, `POST /api/campaigns/{key}/run`, `GET /api/sessions/replay?key=` | Campaigns, one run, one recording |
| `POST /api/scenarios/{key}/run` | A scene of the benchmark page |
| `GET /api/benchmarks`, `POST /api/benchmarks/run` | Stored results; the measurements that need no other host, taken now |
| `ANY /latest/...` | The metadata service, for a network that routes 169.254.169.254 here |
| `WS /ws/telemetry` | `{"type": "COMMAND", "command": ...}` gives `EXECUTION_RESULT`, `PING` gives `PONG` |

`/api/docs` lists the same with all fields. Limits: 8,192 characters per command, 240 commands per minute and address, 200 visitors. WebSocket connections from other sites are refused.

## 10. Classifier and risk score

`mitre_knowledge_base.py` holds <!--techniques-->163<!--/--> techniques of ATT&CK Enterprise version 16 in <!--tactics-->13<!--/--> tactics. Each has signatures and a weight. A signature is a regular expression, or a program name with a pattern for its arguments, so that `cat notes-about-wget` is not a download.

All techniques of a command are reported. The one with the highest weight is the primary one. The risk score follows the session:

```text
S(t) = 0.88 * S(t-1) + weight(t) * novelty(t)        shown: min(100, S(t))
```

`novelty` is 1 for something new in this session and 0.35 for a repetition. A single `ls` fades quickly; a chain of discovery, credential access and download adds up.

`confidence` is measured, not guessed: it is how often the primary technique was right on the held-out half of the attack scripts, 0.74 with one matching signature and 0.93 with two or more.

## 11. Rule compiler

A rule is written only for something that is visible on a network: an address, a port, a URL, a host name, or a path that web attacks ask for. A command that stays on the host gets no rule, and the answer says why.

| Format | What it matches |
|---|---|
| Snort 3 | Downloads and connections by address, host name, path |
| ModSecurity | Requests that ask for files such as `/etc/shadow` or `.aws/credentials`, or for the metadata service |
| nftables, iptables | Source and destination addresses. nftables entries end after 24 hours |

Every indicator comes from an attacker. It has to fit a strict alphabet or is encoded before it enters a rule, so no command can close a rule and open another one. Private addresses, public resolvers and shared services such as GitHub or PyPI are never blocked by address, so nobody can use the decoy to cut a network off from its own tools.

Look at the rules before you load them. They are suggestions from what one visitor did.

## 12. Campaigns, recordings, scenes

Six scripted attacks with 14 to 20 steps each, 96 together. The `exit` at the end counts as a command, not as a step:

| Key | Campaign |
|---|---|
| `alpha` | <!--option.alpha-->Campaign Alpha: Cryptominer Dropper (15 commands)<!--/--> |
| `bravo` | <!--option.bravo-->Campaign Bravo: Instance Metadata to Object Storage (16 commands)<!--/--> |
| `charlie` | <!--option.charlie-->Campaign Charlie: Privilege Escalation and Hash Theft (20 commands)<!--/--> |
| `delta` | <!--option.delta-->Campaign Delta: Service Account Theft and Container Survey (15 commands)<!--/--> |
| `echo` | <!--option.echo-->Campaign Echo: Encoded Reverse Shell and Trace Removal (15 commands)<!--/--> |
| `foxtrot` | <!--option.foxtrot-->Campaign Foxtrot: Honeypot Fingerprinting (21 commands)<!--/--> |

Each step has a condition that a real host would fulfil, for example "the file that was just downloaded is there and can be run". A campaign stops at the first step whose condition fails, as a script with `set -e` would. That gives the depth in the benchmarks.

## 13. Benchmarks

```bash
python -m benchmarks.run            # everything, needs Docker, about 4 minutes
python -m benchmarks.run --check    # the parts without Docker, compared with the stored results
```

`benchmarks/results.json` has every result with the commands and the date. The pages, the README and this file take their numbers from it; the build stops when one of them differs. The stored results were measured on <!--made-->25 December 2026<!--/--> on a <!--processor-->12th Gen Intel Core i7-12700H<!--/--> with Windows 11 and Docker.

### What was compared

- **ChameleonShell** in its own container, over SSH, without a language model.
- **Cowrie <!--cowrie.version-->3.1.13<!--/-->**, a widely used honeypot with an emulated shell, as its image is shipped.
- **Ubuntu 22.04**, a real system with a real OpenSSH server, as the control. A probe that the control fails is a wrong probe.
- **A table of fixed answers** (`static_baseline.py`), the simplest honeypot there is.

### Consistency

49 probes ask for the same fact in two ways, or change something and look again: write and read, `stat` and `ls`, hard links, `/proc` and `ps`, clock and file times. Three more need the cloud decoys.

| Host | Probes passed |
|---|---|
| Ubuntu 22.04, control | <!--consistency.ubuntu-->49 of 49<!--/--> |
| ChameleonShell | <!--consistency.engine-->49 of 49<!--/-->, cloud <!--cloud.engine-->3 of 3<!--/--> |
| Cowrie | <!--consistency.cowrie-->34 of 49<!--/--> |
| Table of fixed answers | <!--consistency.static-->1 of 49<!--/--> |

### Depth

How many steps of each campaign run before the first answer that a real host would not give.

| Host | Mean depth of <!--steps.mean-->16 steps<!--/--> | Campaigns run to the end | Steps |
|---|---|---|---|
| ChameleonShell | <!--depth.engine-->16.0 steps<!--/--> | <!--campaigns.engine-->6 of 6<!--/--> | <!--steps.engine-->96 of 96<!--/--> |
| Cowrie | <!--depth.cowrie-->5.5 steps<!--/--> | <!--campaigns.cowrie-->0 of 6<!--/--> | <!--steps.cowrie-->33 of 96<!--/--> |
| Table of fixed answers | <!--depth.static-->2.2 steps<!--/--> | <!--campaigns.static-->0 of 6<!--/--> | <!--steps.static-->13 of 96<!--/--> |

The control passes <!--control.steps-->76 of 96<!--/--> step conditions. The other <!--control.cloud_steps-->20<!--/--> need a cloud account, a cluster, Docker or the files of the persona, which a plain Ubuntu does not have.

### Speed

| | Median | 95 % are faster than |
|---|---|---|
| Round trip over SSH, ChameleonShell | <!--roundtrip.engine-->1.7 ms<!--/--> | <!--roundtrip.engine.p95-->2.5 ms<!--/--> |
| Round trip over SSH, Cowrie | <!--roundtrip.cowrie-->1.5 ms<!--/--> | <!--roundtrip.cowrie.p95-->3.7 ms<!--/--> |
| Round trip over SSH, Ubuntu | <!--roundtrip.ubuntu-->1.2 ms<!--/--> | <!--roundtrip.ubuntu.p95-->1.8 ms<!--/--> |
| Shell alone, per command | <!--time.shell-->0.13 ms<!--/--> | <!--time.shell.p95-->0.47 ms<!--/--> |
| Classifier | <!--time.classifier-->0.13 ms<!--/--> | <!--time.classifier.p95-->0.68 ms<!--/--> |
| Rule compiler | <!--time.rules-->0.03 ms<!--/--> | <!--time.rules.p95-->0.07 ms<!--/--> |

The round trip is the time from the Enter key to the next prompt, seen by a client on the same machine, for six short commands. The other rows are <!--commands-->102<!--/--> commands of the campaigns, inside the process.

### Classification

The labelled commands are the Linux tests of [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) at a fixed commit. They were split in two halves by the hash of their id. The signatures were written with the development half in view. The held-out half was not looked at, so only its score says how well unknown commands are recognised.

| | Held-out half, <!--held_out.scripts-->191<!--/--> scripts | Development half, <!--development.scripts-->232<!--/--> scripts |
|---|---|---|
| The right technique is among the reported ones | <!--held_out.technique-->74.9%<!--/--> | <!--development.technique-->95.3%<!--/--> |
| The right parent technique | <!--held_out.parent_technique-->78.5%<!--/--> | <!--development.parent_technique-->95.7%<!--/--> |
| The right tactic | <!--held_out.tactic-->82.2%<!--/--> | <!--development.tactic-->97.0%<!--/--> |
| The primary technique is the right one | <!--held_out.first_technique-->59.7%<!--/--> | <!--development.first_technique-->78.0%<!--/--> |
| Techniques reported per script | <!--held_out.found-->2.1<!--/--> | <!--development.found-->2.1<!--/--> |

Of <!--ordinary.commands-->104<!--/--> ordinary commands of an administrator (`benchmarks/ordinary_commands.txt`) <!--ordinary-->4<!--/--> were rated high or critical. All <!--robust.scripts-->423<!--/--> attack scripts went through the shell with <!--robust.errors-->0<!--/--> internal errors.

### Rules

The rules of the campaigns, of the attack scripts and of commands that try to break out of a rule were loaded into the real programs:

| Program | Version | Result |
|---|---|---|
| Snort 3 | <!--rules.snort.version-->3.9.2.0<!--/--> | <!--rules.snort-->25 accepted<!--/--> |
| ModSecurity | <!--rules.modsecurity.version-->2.9.5<!--/--> | <!--rules.modsecurity-->30 accepted<!--/-->; <!--rules.blocked-->4 of 4<!--/--> attack requests refused, <!--rules.passed-->2 of 2<!--/--> normal requests passed |
| nftables | <!--rules.nftables.version-->1.1.7<!--/--> | <!--rules.nftables-->15 accepted<!--/--> |
| iptables | | <!--rules.iptables-->15 accepted<!--/--> |

### What these numbers do not say

- The probes and campaigns were written together with the engine. Full marks show that nothing is broken. They do not show that a person cannot tell the difference.
- Cowrie does not claim to be a cloud host, and its operators usually adapt it. Here it runs as shipped. Its result varies by a step between runs.
- No honeypot that is driven by a language model alone was measured, so there are no numbers about one.
- How long real attackers stay was not measured. That needs a deployment on the open internet over weeks.

## 14. The published site

<https://krrish41.github.io/chameleonshell/> has no server. `scripts/build_pages.py` packs the engine into `engine/engine.pack`, and the browser runs it with [Pyodide](https://pyodide.org), a Python for the browser that is served from the same site. The lab is therefore the same code as the SSH listener, and nothing typed there leaves the browser. If Node is installed, the build compiles the Python files with `scripts/compile_engine.mjs`, so that a browser does not have to do it at every start. The two ZIP archives on the site end in `.pack`, because download managers take files that end in `.zip` away from the page. If a file of the engine is missing or empty, the page says that the engine could not be loaded. On a computer the engine starts when the page is loaded, on a phone with the first tap into the command line. Until it runs, the four sample commands of the home page show an answer that was recorded from the engine at the build, marked as `RECORDED ANSWER`. Any other command waits for the engine: the lab shows it at once and counts the seconds below it, and the animal keeps its colour of rest until there is an answer.

```bash
python scripts/build_pages.py                 # _site/ for /chameleonshell/
python scripts/build_pages.py --base-path /   # for the root of a host
python scripts/build_pages.py --refresh       # write the numbers of results.json into pages and documents
```

A push to `main` checks the engine, builds the site and publishes it (`.github/workflows/deploy-pages.yml`).

## 15. Settings

All of them are environment variables.

| Name | Default | Meaning |
|---|---|---|
| `DATA_DIR` | `data` | Keys, records, rules |
| `HOST`, `PORT` | `127.0.0.1`, `8080` | Web console |
| `ALLOWED_ORIGINS` | empty | Other sites that may use the API, separated by commas |
| `MAX_VISITORS`, `VISITOR_SECONDS`, `COMMANDS_PER_MINUTE` | `200`, `1800`, `240` | Limits of the web console |
| `SSH_HOST`, `SSH_PORT` | `127.0.0.1`, `2222` | SSH listener |
| `SSH_IDLE_SECONDS`, `SSH_MAX_CONNECTIONS`, `SSH_MAX_PER_ADDRESS` | `600`, `100`, `8` | Limits of the SSH listener |
| `LLM_PROVIDER` | empty | `gemini` or `ollama`; see [section 5](#5-the-slow-path) |
| `DECOY_SEED` | random, kept in `DATA_DIR` | Seed of the persona |

With `docker compose`, the SSH listener gets the settings of the language model and `DECOY_SEED` from your environment; the others keep their defaults. `SSH_BIND` (default `127.0.0.1`), `SSH_PORT` and `CONSOLE_PORT` are then the address and the ports on your machine.

## 16. Running it on the open internet

The emulation runs nothing that a visitor types, but it is still software that strangers talk to. Before you open the port:

1. Use a machine that has no other job, no keys and no route to your own network.
2. Move your real SSH server to another port and allow it only from your own address.
3. Start only the listener, on port 22 of all addresses: `SSH_BIND=0.0.0.0 SSH_PORT=22 docker compose up -d ssh`.
4. Keep the web console on `127.0.0.1`. It has no login. Reach it through an SSH tunnel.
5. Block outgoing connections of the container. The listener needs none, unless a language model is set.
6. The records contain addresses and passwords of strangers. Find out which rules on personal data apply to you, limit who can read the records, and delete them after a fixed time.
7. Look at the first day of records. A `fault` record is a bug, a rule is a suggestion.

The containers run without extra rights: another user than root, a read-only file system, no capabilities, limits on memory and processes, and a network of their own.

## 17. Changing the code

| To add | Do this |
|---|---|
| A command | A function in one of the `commands_*.py` files with the decorator `utility` (options are read for you) or `raw` (you get the arguments as they are). It gets a `Call` with arguments, input, output and the tree |
| A template for a large program | A function in `slow_path_templates.py`; return `None` for calls it does not cover |
| A technique | A row in `mitre_knowledge_base.py` |
| A probe or a scene | `benchmark_evaluator.py`; check it against the control: `python -m benchmarks.run --hosts ubuntu` |
| A campaign | `attack_botnet_simulator.py`; every step needs a condition that a real host fulfils |
| A file or folder at the top of the repository | Name it in `.gitignore`: git leaves out everything there that is not named, and pictures, notes and archives anywhere |

Afterwards run `python -m benchmarks.run --check`. If results change on purpose, run the full benchmark and `python scripts/build_pages.py --refresh`.

## 18. Known limits

- It is a medium-interaction honeypot. A patient person with a rare command will find a difference sooner or later.
- Programs that visitors bring along do not run. A script does, a binary only seems to.
- `python3` and `perl` understand the calls that are common in attacks. Rarer modules end in an error.
- Editors and other full-screen programs are only hinted at.
- One process serves all visitors. Heavy commands of many visitors at once make each other slower.
- The emulated network has IPv4 addresses only.

## 19. Work of others

| Work | Licence | Where |
|---|---|---|
| [Three.js](https://threejs.org) | MIT | `frontend/js/three.min.js` |
| Inter, Space Grotesk, JetBrains Mono | SIL Open Font License 1.1 | `frontend/assets/fonts/` |
| [Pyodide](https://pyodide.org) | MPL 2.0 | Downloaded by the build, served with the site |
| [AsyncSSH](https://asyncssh.readthedocs.io), [FastAPI](https://fastapi.tiangolo.com), [Uvicorn](https://www.uvicorn.org) | EPL 2.0, MIT, BSD | Installed with pip |
| [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) | MIT | Downloaded by the benchmark |
| [Cowrie](https://github.com/cowrie/cowrie) | BSD | Started by the benchmark as a container |
| [MITRE ATT&CK](https://attack.mitre.org) | Terms of use of MITRE | Names and numbers of the techniques |

ChameleonShell itself is under the [Apache License 2.0](LICENSE).
