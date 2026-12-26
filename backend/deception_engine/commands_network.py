"""Network utilities. Nothing here opens a socket: every answer is computed from the state tree.

A download from an outside address returns synthetic content derived from the URL. The URL is
recorded as an indicator, the visitor's file appears on the virtual disk, and no byte is
requested from the real server.
"""
import hashlib
import json
import re
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from .cloud_metadata_decoy import CloudMetadataDecoy, KubernetesApiDecoy
from .command_support import Opts, format_time, human, on_terminal, raw, split_lines, table, utility
from .commands_system import root_only
from .shell_runtime import Call, StillRunning
from .vst_state_tree import VFSError, elf_stub, to_bytes

PUBLIC = {"google.com": "142.250.72.110", "www.google.com": "142.250.72.100", "github.com": "140.82.112.4", "raw.githubusercontent.com": "185.199.108.133", "archive.ubuntu.com": "91.189.91.83", "amazon.com": "205.251.242.103",
          "one.one.one.one": "1.1.1.1", "dns.google": "8.8.8.8"}
IP_SERVICES = {"ifconfig.me", "icanhazip.com", "ipv4.icanhazip.com", "api.ipify.org", "checkip.amazonaws.com", "ident.me", "ip.sb", "ipecho.net", "ifconfig.co", "ipinfo.io", "ipv4.wtfismyip.com", "myexternalip.com", "ip.me"}
REFUSED = "Connection refused"
TIMED_OUT = "Connection timed out"


def resolve(c: Call, host: str) -> str:
    """Address of a name: /etc/hosts first, then a fixed table, then a stable documentation address."""
    v = c.vst
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        return host if all(int(x) < 256 for x in host.split(".")) else ""
    host = host.lower().rstrip(".")
    for line in v._file_text("/etc/hosts").splitlines():
        fields = line.split("#")[0].split()
        if len(fields) > 1 and host in fields[1:] and ":" not in fields[0]:
            return fields[0]
    if host in (v.hostname, f"{v.hostname}.ec2.internal", "instance"):
        return v.profile.local_ip
    if host in ("kubernetes.default.svc", "kubernetes.default", "kubernetes", "kubernetes.default.svc.cluster.local"):
        return "10.100.0.1"
    if host in ("instance-data", "instance-data.ec2.internal"):
        return "169.254.169.254"
    if host in PUBLIC:
        return PUBLIC[host]
    if "." not in host or host.endswith((".internal", ".local", ".svc")) or not re.fullmatch(r"[a-z0-9_.-]+", host):
        return ""
    digest = hashlib.sha256(host.encode()).digest()
    return f"{('192.0.2', '198.51.100', '203.0.113')[digest[0] % 3]}.{digest[1] % 254 + 1}"


def is_local(c: Call, address: str) -> bool:
    return address.startswith("127.") or address in (c.vst.profile.local_ip, "172.17.0.1", "0.0.0.0", c.vst.profile.public_ip)


def is_private(address: str) -> bool:
    return bool(re.match(r"10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|127\.|0\.", address))


def port_state(c: Call, address: str, port: int) -> str:
    """'open', or the error of connect()."""
    if is_local(c, address):
        listening = any(s["state"] == "LISTEN" and s["proto"] == "tcp" and s["local_addr"].endswith(f":{port}") for s in c.vst.sockets)
        return "open" if listening else REFUSED
    if address == "169.254.169.254":
        return "open" if port == 80 else TIMED_OUT
    if address == "10.100.0.1":
        return "open" if port == 443 else TIMED_OUT
    if address == "172.31.24.17":
        return "open" if port in (22, 5432) else TIMED_OUT
    if address == "172.31.27.90":
        return "open" if port in (22, 8200) else TIMED_OUT
    if is_private(address):
        return "No route to host"
    return "open" if port in (80, 443, 8080, 8000, 8443, 8888) or address in PUBLIC.values() and port == 53 else TIMED_OUT


class Reply:
    """What the emulated HTTP client received."""

    def __init__(self, status: int = 0, headers: Optional[Dict[str, str]] = None, body: str = "", error: str = "", size: Optional[int] = None, code: int = 0, address: str = ""):
        self.status, self.headers, self.body, self.error, self.code, self.address = status, headers or {}, body, error, code, address
        self.size = len(to_bytes(body)) if size is None else size


REASONS = {200: "OK", 201: "Created", 204: "No Content", 301: "Moved Permanently", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Not Allowed"}


def synthetic_download(c: Call, url: str) -> Tuple[str, Optional[int], str]:
    """Content that stands in for a file on an outside server: (text, displayed size, type)."""
    path = urllib.parse.urlsplit(url).path
    name = path.split("/")[-1].lower()
    number = int(hashlib.sha256(url.encode()).hexdigest()[:8], 16)
    if re.search(r"\.(sh|bash|txt|py|pl|conf|cfg|json|ya?ml|env|php|js|css)$", name):
        return ("#!/bin/sh\n" if name.endswith(("sh", "bash")) else "{}\n" if name.endswith("json") else "") + "", None, "text/plain"
    if name.endswith((".html", ".htm")) or not name:
        return "<html>\n<head><title>Index</title></head>\n<body>\n</body>\n</html>\n", None, "text/html"
    if name.endswith((".gz", ".tgz", ".zip", ".xz", ".bz2", ".deb", ".rpm", ".tar")):
        return elf_stub(url)[:0] + "\x1f\udc8b\x08\0" + "\0" * 60, 180000 + number % 9000000, "application/octet-stream"
    return elf_stub(url), 80000 + number % 6200000, "application/octet-stream"


def fetch(c: Call, method: str, url: str, headers: Dict[str, str], data: str = "", unix_socket: str = "") -> Reply:
    """Performs one emulated HTTP request."""
    if "://" not in url:
        url = "http://" + url
    parts = urllib.parse.urlsplit(url)
    host, secure = parts.hostname or "", parts.scheme == "https"
    try:
        port = parts.port or (443 if secure else 80)
    except ValueError:
        return Reply(error="URL using bad/illegal format or missing URL", code=3)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    if parts.scheme not in ("http", "https", "ftp"):
        return Reply(error=f"Protocol \"{parts.scheme}\" not supported or disabled in libcurl", code=1)
    if unix_socket:
        from .slow_path_templates import docker_api
        try:
            node = c.vst.lookup(unix_socket)
        except VFSError:
            return Reply(error="Couldn't connect to server", code=7)
        if not c.vst.may(node, 2):
            return Reply(error="Couldn't connect to server", code=7)
        status, body = docker_api(c, method, parts.path)
        return Reply(status, {"Api-Version": "1.47", "Content-Type": "application/json", "Docker-Experimental": "false", "Ostype": "linux", "Server": "Docker/27.3.1 (linux)"}, body)
    address = resolve(c, host)
    if not address:
        c.sh.delay(0.04)
        return Reply(error=f"Could not resolve host: {host}", code=6)
    if not is_private(address) and not is_local(c, address):
        c.sh.observe("url", url)
    if host in IP_SERVICES:
        if host == "ipinfo.io" and parts.path in ("", "/", "/json"):
            return Reply(200, {"Content-Type": "application/json"}, json.dumps({"ip": c.vst.profile.public_ip, "hostname": f"ec2-{c.vst.profile.public_ip.replace('.', '-')}.compute-1.amazonaws.com", "city": "Ashburn", "region": "Virginia", "country": "US", "org": "AS14618 Amazon.com, Inc.", "timezone": "America/New_York"}, indent=2) + "\n", address=address)
        return Reply(200, {"Content-Type": "text/plain"}, c.vst.profile.public_ip + ("" if host in ("api.ipify.org", "ifconfig.me") else "\n"), address=address)
    state = port_state(c, address, port)
    if state != "open":
        c.sh.delay(0.0 if state == REFUSED else 3.1 if state == "No route to host" else 130.0)
        spent = 0 if state == REFUSED else 3061 if state == "No route to host" else 130120
        return Reply(error=f"Failed to connect to {host} port {port} after {spent} ms: {state}", code=7 if state != TIMED_OUT else 28, address=address)
    if address == "169.254.169.254":
        status, answer, body = CloudMetadataDecoy(c.vst).handle_imds_request(method, path, headers)
        return Reply(status, {**answer, "Content-Length": str(len(body))}, body, address=address)
    if address == "10.100.0.1":
        status, answer, body = KubernetesApiDecoy(c.vst).handle(method, path, headers)
        return Reply(status, answer, body, address=address)
    if address == "172.31.27.90":
        return Reply(200, {"Content-Type": "application/json"}, '{"initialized":true,"sealed":false,"standby":false,"version":"1.17.5","cluster_name":"vault-prod"}\n', address=address) if parts.path == "/v1/sys/health" else Reply(403, {"Content-Type": "application/json"}, '{"errors":["permission denied"]}\n', address=address)
    if is_local(c, address):
        served = c.vst._file_text("/var/www/html" + parts.path) if parts.path not in ("", "/") else c.vst._file_text("/var/www/html/index.nginx-debian.html")
        if "/." in parts.path or not served:
            return Reply(404, {"Server": "nginx/1.18.0 (Ubuntu)", "Content-Type": "text/html"}, "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx/1.18.0 (Ubuntu)</center>\r\n</body>\r\n</html>\r\n", address=address)
        return Reply(200, {"Server": "nginx/1.18.0 (Ubuntu)", "Content-Type": "text/html", "Connection": "keep-alive"}, served, address=address)
    if method in ("POST", "PUT") or data:
        c.sh.delay(0.2 + len(data) / 4e6)
        return Reply(200, {"Server": "nginx", "Content-Type": "text/plain", "Content-Length": "0"}, "", address=address)
    body, size, kind = synthetic_download(c, url)
    c.sh.delay(0.08 + (size or 0) / 11.5e6)
    return Reply(200, {"Server": "nginx", "Content-Type": kind, "Content-Length": str(size if size is not None else len(to_bytes(body)))}, body, size=size, address=address)


def save(c: Call, path: str, reply: Reply) -> None:
    node = c.vst.write_file(path, reply.body)
    if node.kind == "file" and reply.size != len(to_bytes(reply.body)):
        node.fixed_size = reply.size


@utility("curl", "sSLkviIfgGOJ#Z0ajnNq46RlB", "XHdFTouAexmwbcCEKQrtUYyz", "silent=s show-error=S location=L insecure=k verbose=v include=i head=I fail=f get=G remote-name=O request=X header=H data=d data-raw=d data-binary=d data-urlencode=d form=F upload-file=T output=o user=u user-agent=A referer=e "
         "proxy=x max-time=m write-out=w cookie=b cookie-jar=c connect-timeout=y retry=z retry-delay=z unix-socket=Q compressed=q http1.1=q http2=q tlsv1.2=q proto=z tlsv1.3=q socks5=x socks5-hostname=x progress-bar=# create-dirs=q resolve=z json=d interface=z noproxy=z globoff=g", 2)
def _curl(c: Call, o: Opts, urls: List[str]) -> int:
    if not urls:
        c.error("curl: try 'curl --help' or 'curl --manual' for more information\n")
        return 2
    headers: Dict[str, str] = {"User-Agent": o.get("A", "curl/7.81.0"), "Accept": "*/*"}
    for line in o.every.get("H", []):
        key, _, value = str(line).partition(":")
        headers[key.strip()] = value.strip()
    data = ""
    for item in o.every.get("d", []) + o.every.get("F", []):
        text = str(item)
        source = text[1:] if text.startswith("@") else text.split("=@", 1)[1] if "=@" in text else ""
        if source:
            try:
                text = c.io.stdin.read() if source == "-" else c.vst.read_file(source)
            except VFSError:
                c.error(f"Warning: Couldn't read data from file \"{source}\", this makes an empty POST.\n")
                text = ""
        data += ("&" if data else "") + text
    if "T" in o:
        try:
            data = c.io.stdin.read() if o["T"] == "-" else c.vst.read_file(o["T"])
        except VFSError:
            c.error(f"curl: Can't open '{o['T']}'!\ncurl: try 'curl --help' or 'curl --manual' for more information\n")
            return 26
    method = o.get("X") or ("PUT" if "T" in o else "HEAD" if "I" in o else "POST" if ("d" in o or "F" in o) and "G" not in o else "GET")
    code = 0
    for url in urls:
        for target in [url]:
            before = c.vst.now()
            reply = fetch(c, method, target, headers, data, o.get("Q", ""))
            limit = float(o.get("m") or o.get("y") or 0) if re.fullmatch(r"[\d.]+", str(o.get("m") or o.get("y") or "")) else 0.0
            if limit and c.vst.now() - before > limit:
                excess = c.vst.now() - before - limit
                c.vst.skew -= excess
                c.sh.result.delay -= excess
                reply = Reply(error=f"Connection timed out after {int(limit * 1000)} milliseconds" if "y" in o or not reply.status else f"Operation timed out after {int(limit * 1000)} milliseconds with 0 bytes received", code=28)
            output = o.get("o") or (urllib.parse.urlsplit(target).path.split("/")[-1] if "O" in o else "")
            hidden = "s" in o
            if "v" in o and reply.address:
                parts = urllib.parse.urlsplit(target if "://" in target else "http://" + target)
                port = parts.port or (443 if parts.scheme == "https" else 80)
                c.error(f"*   Trying {reply.address}:{port}...\n")
                if reply.status:
                    c.error(f"* Connected to {parts.hostname} ({reply.address}) port {port} (#0)\n> {method} {parts.path or '/'} HTTP/1.1\n> Host: {parts.netloc}\n" + "".join(f"> {k}: {v}\n" for k, v in headers.items()) + ">\n* Mark bundle as not supporting multiuse\n"
                            f"< HTTP/1.1 {reply.status} {REASONS.get(reply.status, '')}\n" + "".join(f"< {k}: {v}\n" for k, v in reply.headers.items()) + "<\n")
            if reply.error:
                if not hidden or "S" in o:
                    c.error(f"curl: ({reply.code}) {reply.error}\n")
                code = reply.code
            elif "f" in o and reply.status >= 400:
                if not hidden or "S" in o:
                    c.error(f"curl: (22) The requested URL returned error: {reply.status}\n")
                code = 22
            else:
                stamp = {"Date": format_time(c.vst.now(), "%a, %d %b %Y %H:%M:%S GMT"), **reply.headers}
                text = (f"HTTP/1.1 {reply.status} {REASONS.get(reply.status, '')}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in stamp.items()) + "\r\n") if "i" in o or "I" in o else ""
                text += "" if method == "HEAD" else reply.body
                if (output or not on_terminal(c)) and not hidden and "#" not in o:
                    speed = max(1, int(reply.size / max(0.05, c.vst.now() - before)))
                    c.error("  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n                                 Dload  Upload   Total   Spent    Left  Speed\n"
                            f"\r  0     0    0     0    0     0      0      0 --:--:-- --:--:-- --:--:--     0\r100 {short(reply.size):>5}  100 {short(reply.size):>5}    0     0 {short(speed):>6}      0 --:--:-- --:--:-- --:--:-- {short(speed):>5}\n")
                if output and output != "-":
                    try:
                        save(c, output, Reply(reply.status, reply.headers, text, size=reply.size if text == reply.body else None))
                    except VFSError as problem:
                        c.error(f"Warning: Failed to create the file {output}: {problem}\ncurl: (23) Failure writing output to destination\n")
                        code = 23
                else:
                    c.write(text)
            if "w" in o:
                known = {"http_code": f"{reply.status:03d}", "response_code": f"{reply.status:03d}", "size_download": str(reply.size), "time_total": f"{c.vst.now() - before + 0.0412:.6f}", "url_effective": target, "remote_ip": reply.address, "content_type": reply.headers.get("Content-Type", "")}
                c.write(re.sub(r"%\{(\w+)\}", lambda m: known.get(m.group(1), ""), str(o["w"]).replace("\\n", "\n").replace("\\t", "\t")))
    return code


def short(size: int) -> str:
    """curl's five character numbers."""
    if size < 100000:
        return str(size)
    if size < 10000 * 1024:
        return f"{size // 1024}k"
    return f"{size / 1048576:.1f}M" if size < 100 * 1048576 else f"{size // 1048576}M"


def scaled(value: float, limit: float, places: int) -> str:
    """wget's sizes: 252K, 2.1M, 252.02K."""
    if value < 1024:
        return str(int(value))
    unit = 0
    while value >= 1024 and unit < 3:
        value, unit = value / 1024, unit + 1
    return f"{value:.{places if value < limit else 0}f}{' KMG'[unit]}"


def rate(bytes_per_second: float) -> Tuple[str, str]:
    """wget's transfer rate, three digits: ('10.9', 'MB/s')."""
    unit = 0
    while bytes_per_second >= 1024 and unit < 3:
        bytes_per_second, unit = bytes_per_second / 1024, unit + 1
    return f"{bytes_per_second:.{0 if bytes_per_second >= 99.95 else 1 if bytes_per_second >= 9.995 else 2}f}", ("B/s", "KB/s", "MB/s", "GB/s")[unit]


@utility("wget", "qbcNSxErkKpHLvi", "OPoTtUwQDAlReBa", "quiet=q output-document=O directory-prefix=P no-check-certificate=v no-verbose=v timeout=T tries=t user-agent=U header=e post-data=B post-file=B continue=c background=b spider=x recursive=r method=B body-data=B no-cache=v show-progress=v no-parent=v no-clobber=N")
def _wget(c: Call, o: Opts, urls: List[str]) -> int:
    v, code = c.vst, 0
    quiet = "q" in o
    if not urls:
        c.error("wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options.\n")
        return 1
    for url in urls:
        url = url if "://" in url else "http://" + url
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        say = (lambda text: None) if quiet else c.error
        say(f"--{format_time(v.now(), '%F %T')}--  {url if parts.path else url + '/'}\n")
        address = resolve(c, host)
        if address != host:
            say(f"Resolving {host} ({host})... {address or 'failed: Name or service not known.'}\n")
        if not address:
            c.error(f"wget: unable to resolve host address ‘{host}’\n")
            code = 4
            continue
        where = f"{host}:{port}" if address == host else f"{host} ({host})|{address}|:{port}"
        reply = fetch(c, "GET", url, {"User-Agent": str(o.get("U", "Wget/1.21.2"))})
        if reply.error:
            reason = reply.error.rpartition(": ")[2]
            say(f"Connecting to {where}... failed: {reason}.\n" + ("Retrying.\n\n" if reason == TIMED_OUT else ""))
            code = 4
            continue
        say(f"Connecting to {where}... connected.\nHTTP request sent, awaiting response... {reply.status} {REASONS.get(reply.status, '')}\n")
        if reply.status >= 400:
            say(f"{format_time(v.now(), '%F %T')} ERROR {reply.status}: {REASONS.get(reply.status, '')}.\n\n")
            code = 8
            continue
        kind = reply.headers.get("Content-Type", "text/html")
        say(f"Length: {reply.size}" + (f" ({scaled(reply.size, 10, 1)})" if reply.size >= 1024 else "") + f" [{kind}]\n")
        if "x" in o:
            say("Remote file exists.\n\n")
            continue
        name = str(o.get("O") or parts.path.split("/")[-1] or "index.html")
        if "P" in o and "O" not in o:
            v.make_dirs(str(o["P"]))
            name = f"{str(o['P']).rstrip('/')}/{name}"
        if name == "-":
            say("Saving to: ‘STDOUT’\n\n")
            c.write(reply.body)
            say(f"\n{'-':<19} 100%[===================>] {scaled(reply.size, 1000, 2):>7}  --.-KB/s    in 0s      \n\n{format_time(v.now(), '%F %T')} (21.4 MB/s) - written to stdout [{reply.size}/{reply.size}]\n\n")
        else:
            base = name
            number = 0
            while "O" not in o and "c" not in o and "N" not in o and v.exists(name):
                number += 1
                name = f"{base}.{number}"
            try:
                save(c, name, reply)
            except VFSError as problem:
                c.error(f"{name}: {problem}\n\nCannot write to ‘{name}’ (Success).\n")
                code = 3
                continue
            spent = reply.size / 11.5e6
            number, unit = rate(reply.size / spent if reply.size > 20000 else 38.0e6 + reply.size * 400)
            shown = f"{number:>4}{unit}" if reply.size > 20000 else "--.-KB/s"
            say(f"Saving to: ‘{name}’\n\n{name[:19]:<19} 100%[===================>] {scaled(reply.size, 1000, 2):>7}  {shown}    in {spent:.1g}s    \n\n" if reply.size > 20000 else f"Saving to: ‘{name}’\n\n{name[:19]:<19} 100%[===================>] {scaled(reply.size, 1000, 2):>7}  {shown}    in 0s      \n\n")
            say(f"{format_time(v.now(), '%F %T')} ({number} {unit}) - ‘{name}’ saved [{reply.size}/{reply.size}]\n\n")
    return code


# ---------------------------------------------------------------------- clients that would leave the machine
def endpoint(text: str) -> Tuple[str, str]:
    user, _, host = text.rpartition("@")
    return user, host


@raw("ssh sftp telnet nc netcat ncat ftp rsync ssh-copy-id ssh-keyscan nc.openbsd socat")
def _connect(c: Call) -> int:
    name, args, v = c.name.split("/")[-1], list(c.args), c.vst
    if name == "rsync" and not any(":" in a for a in args if not a.startswith("-")):
        return COPY(Call(c.sh, "rsync", ["-r"] + [a for a in args if not a.startswith("-")], c.io))
    if name == "ssh" and args[:1] == ["-V"]:
        c.error("OpenSSH_8.9p1 Ubuntu-3ubuntu0.10, OpenSSL 3.0.2 15 Mar 2022\n")
        return 0
    flags, rest, port, listen = "", [], 0, False
    valued = {"ssh": "bcDEeFIiJLlmOopQRSWw", "sftp": "bcFiloPRS", "nc": "IiMmOPpqsTVWwXx", "netcat": "IiMmOPpqsTVWwXx", "ncat": "epwism", "ssh-keyscan": "fpTt", "rsync": "e"}.get(name, "")
    while args:
        arg = args.pop(0)
        if arg.startswith("-") and len(arg) > 1 and not (rest and name == "ssh"):
            letters = arg[1:]
            while letters:
                letter, letters = letters[0], letters[1:]
                if letter in valued:
                    value = letters or (args.pop(0) if args else "")
                    if letter in "pP" and value.isdigit():
                        port = int(value)
                    break
                flags += letter
        else:
            rest.append(arg)
    if name in ("nc", "netcat", "nc.openbsd"):
        if "e" in flags or "c" in flags:
            c.error("nc: invalid option -- 'e'\nusage: nc [-46CDdFhklNnrStUuvZz] [-I length] [-i interval] [-M ttl]\n\t  [-m minttl] [-O length] [-P proxy_username] [-p source_port]\n\t  [-q seconds] [-s sourceaddr] [-T keyword] [-V rtable] [-W recvlimit]\n\t  [-w timeout] [-X proxy_protocol] [-x proxy_address[:port]]\n\t  [destination] [port]\n")
            for a, b in zip(rest, rest[1:]):
                if b.isdigit():
                    c.sh.observe("connect", f"{a}:{b}")
            return 1
        if "l" in flags:
            port = port or next((int(r) for r in reversed(rest) if r.isdigit()), 0)
            if port and port < 1024 and v.current_uid:
                c.error("nc: Permission denied\n")
                return 1
            if c.sh.background_pid:
                v.sockets.append({"proto": "tcp", "local_addr": f"0.0.0.0:{port}", "remote_addr": "0.0.0.0:*", "state": "LISTEN", "pid": c.sh.background_pid, "program": "nc", "fd": 3})
            if "v" in flags:
                c.error(f"Listening on 0.0.0.0 {port}\n")
            raise StillRunning
    if not rest:
        c.error("usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface]\n           [-b bind_address] [-c cipher_spec] [-D [bind_address:]port]\n           destination [command [argument ...]]\n" if name == "ssh" else f"usage: {name} [options] destination [port]\n")
        return 255 if name in ("ssh", "sftp") else 1
    user, host = endpoint(rest[0])
    if name == "rsync":
        user, host = endpoint(next(a for a in rest if ":" in a).split(":")[0])
    host = host.split(":")[0]
    if name in ("telnet", "nc", "netcat", "ncat", "nc.openbsd") and len(rest) > 1:
        port = int(re.match(r"\d+", rest[1]).group()) if re.match(r"\d+", rest[1]) else {"ssh": 22, "http": 80, "https": 443}.get(rest[1], 0)
    port = port or {"telnet": 23, "ftp": 21}.get(name, 22)
    address = resolve(c, host)
    if not address:
        c.error({"telnet": f"telnet: could not resolve {host}/{port}: Name or service not known\n", "nc": f"nc: getaddrinfo for host \"{host}\" port {port}: Name or service not known\n"}.get(name, f"ssh: Could not resolve hostname {host}: Name or service not known\n" + ("lost connection\n" if name == "rsync" else "")))
        return 255 if name in ("ssh", "sftp", "rsync") else 1
    if not is_private(address):
        c.sh.observe("connect", f"{host}:{port}")
    state = port_state(c, address, port)
    if not is_private(address) and port not in (80, 443):
        state = TIMED_OUT
    if name == "telnet":
        c.write(f"Trying {address}...\n")
    if state != "open":
        c.sh.delay(0.0 if state == REFUSED else 3.1 if state == "No route to host" else 60.0 if "w" not in " ".join(c.args) else 5.0)
        c.error({"telnet": f"telnet: Unable to connect to remote host: {state}\n", "ftp": f"ftp: Can't connect to `{address}:{port}': {state}\nftp: Can't connect to `{host}'\n"}.get(name, f"nc: connect to {host} port {port} (tcp) failed: {state}\n" if name.startswith("nc") or name == "netcat" else f"ssh: connect to host {host} port {port}: {state}\n" + ("rsync: connection unexpectedly closed (0 bytes received so far) [sender]\nrsync error: unexplained error (code 255) at io.c(231) [sender=3.2.7]\n" if name == "rsync" else "")))
        return 1 if name in ("telnet", "ftp") or name.startswith("nc") or name == "netcat" else 255
    if name in ("nc", "netcat", "ncat", "nc.openbsd"):
        if "v" in flags:
            label = f"{host} {port}" if address == host else f"{host} ({address}) {port}"
            c.error(f"Connection to {label} port [tcp/{ {22: 'ssh', 80: 'http', 443: 'https', 5432: 'postgresql'}.get(port, '*') }] succeeded!\n")
        if "z" not in flags:
            c.write("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n" if port == 22 else "")
        return 0
    if name == "telnet":
        c.write(f"Connected to {host}.\nEscape character is '^]'.\n" + ("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\n" if port == 22 else "") + "Connection closed by foreign host.\n")
        return 1
    if name == "ssh-keyscan":
        c.error(f"# {host}:22 SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\n")
        c.write(f"{host} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{v.profile.base62('kh' if address == '172.31.24.17' else 'kh' + address, 43)}\n")
        return 0
    c.sh.delay(0.3)
    known = v._file_text(v.env.get("HOME", "/") + "/.ssh/known_hosts")
    if host not in known and "StrictHostKeyChecking=no" in " ".join(c.args):
        c.error(f"Warning: Permanently added '{host}' (ED25519) to the list of known hosts.\n")
        home = v.env.get("HOME", "/")
        v.make_dirs(home + "/.ssh")
        v.write_file(home + "/.ssh/known_hosts", f"{host} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{v.profile.base62('kh' + address, 43)}\n", append=True, mode=0o600)
    elif host not in known:
        c.error("Host key verification failed.\n")
        return 255
    c.error(f"{user or v.current_user}@{host}: Permission denied (publickey).\n")
    return 255


from .commands_files import _copy  # noqa: E402
from .command_support import options  # noqa: E402


def COPY(c: Call) -> int:
    parsed, paths = options(c, "r", "", {})
    return _copy(Call(c.sh, "cp", c.args, c.io), parsed, paths)


@raw("ping ping6 traceroute tracepath mtr")
def _ping(c: Call) -> int:
    name, args, count = c.name.split("/")[-1], list(c.args), 0
    host = ""
    while args:
        arg = args.pop(0)
        if arg in ("-c", "-W", "-w", "-i", "-s", "-t", "-I", "-m", "-q") and args and arg != "-q":
            value = args.pop(0)
            count = int(value) if arg == "-c" and value.isdigit() else count
        elif re.fullmatch(r"-c\d+", arg):
            count = int(arg[2:])
        elif not arg.startswith("-"):
            host = arg
    if not host:
        c.error(f"{name}: usage error: Destination address required\n")
        return 1
    address = resolve(c, host)
    if not address:
        c.error(f"{name}: {host}: Name or service not known\n")
        return 2
    alive = is_local(c, address) or address in PUBLIC.values() or address in ("1.0.0.1", "8.8.4.4", "172.31.24.17", "172.31.27.90")
    if not is_private(address) and not alive:
        c.sh.observe("connect", host)
    if name in ("traceroute", "tracepath", "mtr"):
        c.write(f"traceroute to {host} ({address}), 30 hops max, 60 byte packets\n" + "".join(f"{hop:>2}  * * *\n" for hop in range(1, 31)))
        c.sh.delay(15)
        return 0
    c.write(f"PING {host} ({address}) 56(84) bytes of data.\n")
    base, ttl = (0.031, 64) if is_local(c, address) else (0.412, 64) if is_private(address) else (1.48, 117)
    rounds = count or 4
    times = [base * (1 + c.vst.profile.number(f"ping{address}{i}{int(c.vst.now())}", 100) / 400) for i in range(min(rounds, 100))]
    if alive:
        c.write("".join(f"64 bytes from {address}: icmp_seq={i} ttl={ttl} time={t:.{3 if t < 1 else 2}f} ms\n" for i, t in enumerate(times, 1)))
    c.sh.delay(rounds - 1 if alive else rounds + 9)
    if not count:
        raise StillRunning
    c.write(f"\n--- {host} ping statistics ---\n{rounds} packets transmitted, {rounds if alive else 0} received, {0 if alive else 100}% packet loss, time {(rounds - 1) * 1001 + 1}ms\n")
    if alive:
        mean = sum(times) / len(times)
        c.write(f"rtt min/avg/max/mdev = {min(times):.3f}/{mean:.3f}/{max(times):.3f}/{(sum((t - mean) ** 2 for t in times) / len(times)) ** 0.5:.3f} ms\n")
    return 0 if alive else 1


@raw("dig nslookup host whois")
def _dig(c: Call) -> int:
    name, v = c.name.split("/")[-1], c.vst
    words = [a for a in c.args if not a.startswith(("-", "+", "@")) and a.upper() not in ("A", "MX", "TXT", "ANY", "NS", "AAAA", "SOA", "CNAME", "PTR", "IN")]
    host = words[0] if words else ""
    if name == "whois":
        c.error("connect: Connection timed out\n")
        c.sh.delay(20)
        return 1
    address = resolve(c, host) if host else ""
    if host and address and not is_private(address) and host not in PUBLIC and address != host:
        c.sh.observe("domain", host)
    if name == "dig":
        if "+short" in c.args:
            c.write(address + "\n" if address else "")
            return 0
        number = v.profile.number("dig" + host + str(int(v.now())), 65535)
        c.write(f"\n; <<>> DiG 9.18.28-0ubuntu0.22.04.1-Ubuntu <<>> {' '.join(c.args)}\n;; global options: +cmd\n;; Got answer:\n;; ->>HEADER<<- opcode: QUERY, status: {'NOERROR' if address else 'NXDOMAIN'}, id: {number}\n;; flags: qr rd ra; QUERY: 1, ANSWER: {1 if address else 0}, AUTHORITY: 0, ADDITIONAL: 1\n\n"
                f";; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:; udp: 65494\n;; QUESTION SECTION:\n;{host}.\t\t\tIN\tA\n\n" + (f";; ANSWER SECTION:\n{host}.\t\t60\tIN\tA\t{address}\n\n" if address else "") +
                f";; Query time: 3 msec\n;; SERVER: 127.0.0.53#53(127.0.0.53) (UDP)\n;; WHEN: {format_time(v.now(), '%a %b %d %H:%M:%S UTC %Y')}\n;; MSG SIZE  rcvd: 55\n\n")
        return 0
    if name == "nslookup":
        c.write("Server:\t\t127.0.0.53\nAddress:\t127.0.0.53#53\n\n" + (f"Non-authoritative answer:\nName:\t{host}\nAddress: {address}\n\n" if address else f"** server can't find {host}: NXDOMAIN\n\n"))
    else:
        c.write(f"{host} has address {address}\n" if address else f"Host {host} not found: 3(NXDOMAIN)\n")
    return 0 if address else 1


# ---------------------------------------------------------------------- interfaces, routes, sockets
def interfaces(c: Call) -> List[Dict[str, Any]]:
    p = c.vst.profile
    six = p.mac.split(":")
    link6 = f"fe80::{int(six[0], 16) ^ 2:x}{six[1]}:{six[2]}ff:fe{six[3]}:{six[4]}{six[5]}"
    return [{"n": 1, "name": "lo", "flags": "LOOPBACK,UP,LOWER_UP", "mtu": 65536, "qdisc": "noqueue", "state": "UNKNOWN", "mac": "00:00:00:00:00:00", "ip": "127.0.0.1", "bits": 8, "six": "::1", "extra": "scope host lo", "kind": "loopback"},
            {"n": 2, "name": "ens5", "flags": "BROADCAST,MULTICAST,UP,LOWER_UP", "mtu": 9001, "qdisc": "mq", "state": "UP", "mac": p.mac, "ip": p.local_ip, "bits": 20, "six": link6, "extra": "metric 100 brd 172.31.31.255 scope global dynamic ens5", "kind": "ether"},
            {"n": 3, "name": "docker0", "flags": "BROADCAST,MULTICAST,UP,LOWER_UP", "mtu": 1500, "qdisc": "noqueue", "state": "UP", "mac": "02:42:9c:1d:77:0a", "ip": "172.17.0.1", "bits": 16, "six": "fe80::42:9cff:fe1d:770a", "extra": "brd 172.17.255.255 scope global docker0", "kind": "ether"}]


@raw("ip")
def _ip(c: Call) -> int:
    flags = [a for a in c.args if a.startswith("-")]
    words = [a for a in c.args if not a.startswith("-")]
    topic = words[0] if words else ""
    ip = c.vst.profile.local_ip
    if any(w in ("add", "del", "delete", "set", "flush", "replace", "change") for w in words[1:]):
        if root_only(c, "RTNETLINK answers: Operation not permitted\n"):
            return 2
        return 0
    if topic and ("address".startswith(topic) or "link".startswith(topic)):
        wanted = [w for w in words[1:] if w not in ("show", "dev", "list", "ls", "s", "up")]
        rows = [i for i in interfaces(c) if not wanted or i["name"] in wanted]
        if not rows:
            c.error(f"Device \"{wanted[0]}\" does not exist.\n")
            return 1
        for i in rows:
            if "-br" in flags or "-brief" in flags:
                c.write(f"{i['name']:<17}{i['state']:<15}" + (f"{i['ip']}/{i['bits']} {i['six']}/{128 if i['n'] == 1 else 64} \n" if "address".startswith(topic) else f"{i['mac']} <{i['flags']}> \n"))
                continue
            c.write(f"{i['n']}: {i['name']}: <{i['flags']}> mtu {i['mtu']} qdisc {i['qdisc']} state {i['state']} {'group default' if 'address'.startswith(topic) else 'mode DEFAULT group default'} qlen 1000\n    link/{i['kind']} {i['mac']} brd {'00:00:00:00:00:00' if i['n'] == 1 else 'ff:ff:ff:ff:ff:ff'}\n")
            if i["name"] == "ens5":
                c.write("    altname enp0s5\n")
            if "address".startswith(topic):
                left = 3600 - int(c.vst.uptime()) % 1800
                life = f"{left}sec" if i["name"] == "ens5" else "forever"
                c.write(f"    inet {i['ip']}/{i['bits']} {i['extra']}\n       valid_lft {life} preferred_lft {life}\n" + ("" if "-4" in flags else f"    inet6 {i['six']}/{128 if i['n'] == 1 else 64} scope {'host' if i['n'] == 1 else 'link'} \n       valid_lft forever preferred_lft forever\n"))
    elif topic and "route".startswith(topic):
        if "get" in words:
            c.write(f"{words[-1]} via 172.31.16.1 dev ens5 src {ip} uid {c.vst.current_uid} \n    cache \n")
        else:
            c.write(f"default via 172.31.16.1 dev ens5 proto dhcp src {ip} metric 100 \n172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 \n172.31.0.2 via 172.31.16.1 dev ens5 proto dhcp src {ip} metric 100 \n172.31.16.0/20 dev ens5 proto kernel scope link src {ip} metric 100 \n172.31.16.1 dev ens5 proto dhcp scope link src {ip} metric 100 \n")
    elif topic and "neighbour".startswith(topic) or topic == "neighbor":
        c.write("172.31.16.1 dev ens5 lladdr 02:7c:1f:3a:90:01 REACHABLE\n172.31.24.17 dev ens5 lladdr 02:4e:63:0b:c4:17 STALE\n172.17.0.2 dev docker0 lladdr 02:42:ac:11:00:02 STALE\n")
    elif topic and "rule".startswith(topic):
        c.write("0:\tfrom all lookup local\n32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n")
    elif topic == "netns":
        c.write("")
    else:
        c.error("Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n       ip [ -force ] -batch filename\nwhere  OBJECT := { address | addrlabel | amt | fou | help | ila | ioam | l2tp |\n                   link | macsec | maddress | monitor | mptcp | mroute | mrule |\n                   neighbor | neighbour | netconf | netns | nexthop | ntable |\n                   ntbl | route | rule | sit | tcpmetrics | token | tunnel | tuntap | xfrm }\n" if not topic else f"Object \"{topic}\" is unknown, try \"ip help\".\n")
        return 255 if not topic else 1
    return 0


@raw("ifconfig route arp")
def _ifconfig(c: Call) -> int:
    name, words = c.name.split("/")[-1], [a for a in c.args if not a.startswith("-")]
    if name == "route":
        c.write("Kernel IP routing table\nDestination     Gateway         Genmask         Flags Metric Ref    Use Iface\n0.0.0.0         172.31.16.1     0.0.0.0         UG    100    0        0 ens5\n172.17.0.0      0.0.0.0         255.255.0.0     U     0      0        0 docker0\n172.31.0.2      172.31.16.1     255.255.255.255 UGH   100    0        0 ens5\n172.31.16.0     0.0.0.0         255.255.240.0   U     100    0        0 ens5\n172.31.16.1     0.0.0.0         255.255.255.255 UH    100    0        0 ens5\n")
        return 0
    if name == "arp":
        c.write("Address                  HWtype  HWaddress           Flags Mask            Iface\n172.31.16.1              ether   02:7c:1f:3a:90:01   C                     ens5\n172.31.24.17             ether   02:4e:63:0b:c4:17   C                     ens5\n172.17.0.2               ether   02:42:ac:11:00:02   C                     docker0\n")
        return 0
    if len(words) > 1 and root_only(c, f"SIOCSIFFLAGS: Operation not permitted\n"):
        return 255
    rows = [i for i in reversed(interfaces(c)) if not words or i["name"] == words[0]]
    if not rows:
        c.error(f"{words[0]}: error fetching interface information: Device not found\n")
        return 1
    masks = {8: "255.0.0.0", 16: "255.255.0.0", 20: "255.255.240.0"}
    for i in rows:
        seen = int(c.vst.uptime())
        inbound = seen * (31 if i["name"] == "ens5" else 3) // 10
        c.write(f"{i['name']}: flags={'73<UP,LOOPBACK,RUNNING>' if i['n'] == 1 else '4163<UP,BROADCAST,RUNNING,MULTICAST>'}  mtu {i['mtu']}\n        inet {i['ip']}  netmask {masks[i['bits']]}" + ("" if i["n"] == 1 else f"  broadcast {'172.31.31.255' if i['n'] == 2 else '172.17.255.255'}") +
                f"\n        inet6 {i['six']}  prefixlen {128 if i['n'] == 1 else 64}  scopeid {'0x10<host>' if i['n'] == 1 else '0x20<link>'}\n        {'loop  txqueuelen 1000  (Local Loopback)' if i['n'] == 1 else 'ether ' + i['mac'] + '  txqueuelen 1000  (Ethernet)'}\n"
                f"        RX packets {inbound}  bytes {inbound * 812} ({inbound * 812 / 1e6:.1f} MB)\n        RX errors 0  dropped 0  overruns 0  frame 0\n        TX packets {inbound * 7 // 8}  bytes {inbound * 344} ({inbound * 344 / 1e6:.1f} MB)\n        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n")
    return 0


@raw("netstat ss")
def _netstat(c: Call) -> int:
    v, name = c.vst, c.name.split("/")[-1]
    letters = "".join(a[1:] for a in c.args if a.startswith("-") and not a.startswith("--"))
    letters += "".join({"--listening": "l", "--tcp": "t", "--udp": "u", "--numeric": "n", "--processes": "p", "--all": "a", "--programs": "p", "--route": "r", "--program": "p"}.get(a, "") for a in c.args)
    if "r" in letters and name == "netstat":
        return _ifconfig(Call(c.sh, "route", [], c.io))
    if "i" in letters and name == "netstat":
        c.write("Kernel Interface table\nIface      MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg\nens5      9001  1138320      0      0 0        996030      0      0      0 BMRU\nlo       65536    22100      0      0 0         22100      0      0      0 LRU\n")
        return 0
    kinds = [k for k, flag in (("tcp", "t"), ("udp", "u")) if flag in letters] or ["tcp", "udp"]
    rows = [s for s in v.sockets if s["proto"] in kinds]
    if "l" in letters:
        rows = [s for s in rows if s["state"] in ("LISTEN", "UNCONN")]
    elif "a" not in letters:
        rows = [s for s in rows if s["state"] == "ESTABLISHED"]
    names = v.user_names()

    def mine(s: Dict[str, Any]) -> bool:
        proc = v.procs.get(s["pid"])
        return v.current_uid == 0 or proc is not None and proc.user == names.get(v.current_uid)

    def label(address: str) -> str:
        host, _, port = address.rpartition(":")
        if "n" in letters:
            return address
        return f"{'localhost' if host == '127.0.0.1' else host}:{ {'22': 'ssh', '80': 'http', '53': 'domain', '5432': 'postgresql', '68': 'bootpc'}.get(port, port) }"
    if name == "ss":
        if "s" in letters and "t" not in letters:
            c.write(f"Total: {164 + len(rows)}\nTCP:   {len(v.sockets)} (estab 1, closed 0, orphaned 0, timewait 0)\n\nTransport Total     IP        IPv6\nRAW\t  0         0         0        \nUDP\t  4         3         1        \nTCP\t  7         5         2        \nINET\t  11        8         3        \nFRAG\t  0         0         0        \n\n")
            return 0
        out = [(["Netid"] if len(kinds) > 1 else []) + ["State", "Recv-Q", "Send-Q", "Local Address:Port", "Peer Address:Port", "Process"]]
        first = len(out[0]) - 3                     # the two address columns line up at the colon
        for s in rows:
            local = label(s["local_addr"]).replace("127.0.0.53:", "127.0.0.53%lo:")
            backlog = {"sshd": "128", "nginx": "511", "postgres": "244", "systemd-resolve": "4096"}.get(s["program"], "128") if s["state"] == "LISTEN" else "0"
            out.append(([s["proto"]] if len(kinds) > 1 else []) + ["ESTAB" if s["state"] == "ESTABLISHED" else s["state"], "0", backlog, local, label(s["remote_addr"]), f"users:((\"{s['program']}\",pid={s['pid']},fd={s['fd']}))" if "p" in letters and mine(s) else ""])
        for column in (first, first + 1):
            hosts, ports = [r[column].rpartition(":")[0] for r in out], [r[column].rpartition(":")[2] for r in out]
            wide, narrow = max(map(len, hosts)) + 3, max(map(len, ports))
            for r, host, port in zip(out, hosts, ports):
                r[column] = f"{host:>{wide}}:{port:<{narrow}}"
        c.write(table(out if "H" not in letters else out[1:], gap="  "))
        return 0
    if "p" in letters and v.current_uid:
        c.error("(Not all processes could be identified, non-owned process info\n will not be shown, you would have to be root to see it all.)\n")
    c.write(f"Active Internet connections ({'only servers' if 'l' in letters else 'servers and established' if 'a' in letters else 'w/o servers'})\nProto Recv-Q Send-Q Local Address           Foreign Address         State      " + (" PID/Program name    " if "p" in letters else "") + "\n")
    for s in rows:
        c.write(f"{s['proto']:<5} {0:>6} {0:>6} {label(s['local_addr']):<23} {label(s['remote_addr']):<23} {'' if s['state'] == 'UNCONN' else s['state']:<11}" + ((f" {s['pid']}/{s['program']}" if mine(s) else " -") + "    " if "p" in letters else "") + "\n")
    return 0


@raw("lsof fuser")
def _lsof(c: Call) -> int:
    v, args = c.vst, c.args
    if c.name.endswith("fuser"):
        target = next((a for a in args if not a.startswith("-") and a not in ("tcp", "udp")), "")
        port = re.match(r"(\d+)(/tcp)?$", target)
        found = [s for s in v.sockets if port and s["local_addr"].endswith(":" + port.group(1))]
        for s in found:
            c.error(f"{target}:")
            c.write(f"{s['pid']:>21}")
            c.error("\n")
            if any("k" in a for a in args if a.startswith("-")) and v.current_uid == 0:
                v.end_process(s["pid"])
        return 0 if found else 1
    port = next((re.search(r":(\d+)", a).group(1) for a in args if re.search(r":(\d+)", a)), "")
    rows = [["COMMAND", "PID", "USER", "FD", "TYPE", "DEVICE", "SIZE/OFF", "NODE", "NAME"]]
    names = v.user_names()
    network = any("i" in a for a in args if a.startswith("-"))
    pid = next((args[i + 1] for i, a in enumerate(args[:-1]) if a == "-p"), "")
    for p in sorted(v.procs.values(), key=lambda q: q.pid):
        if p.vsz == 0 or (v.current_uid and p.user != names.get(v.current_uid)) or pid and str(p.pid) != pid:
            continue
        if not network:
            rows.append([p.comm[:9], str(p.pid), p.user[:8], "cwd", "DIR", "259,1", "4096", "2", "/"])
            rows.append([p.comm[:9], str(p.pid), p.user[:8], "txt", "REG", "259,1", str(p.vsz * 100), "1289", p.exe or (p.cmd.split()[0] if p.cmd.startswith("/") else "/usr/bin/" + p.comm)])
        for s in v.sockets:
            if s["pid"] == p.pid and (not port or s["local_addr"].endswith(":" + port)):
                link = s["local_addr"].replace("0.0.0.0", "*") + (f"->{s['remote_addr']} (ESTABLISHED)" if s["state"] == "ESTABLISHED" else " (LISTEN)" if s["state"] == "LISTEN" else "")
                rows.append([p.comm[:9], str(p.pid), p.user[:8], f"{s['fd']}u", "IPv4", str(21000 + p.pid), "0t0", s["proto"].upper(), link])
    if len(rows) == 1:
        return 1
    c.write(table(rows, right="1346"))
    return 0


# ---------------------------------------------------------------------- firewall and capture
@raw("iptables ip6tables iptables-save ip6tables-save iptables-restore nft ufw")
def _iptables(c: Call) -> int:
    v, name, args = c.vst, c.name.split("/")[-1], list(c.args)
    if name == "ufw":
        if root_only(c, "ERROR: You need to be root to run this script\n"):
            return 1
        verb = args[0] if args else ""
        state = v.extra.setdefault("ufw", False)
        if verb in ("enable", "disable"):
            v.extra["ufw"] = verb == "enable"
            c.write("Firewall is active and enabled on system startup\n" if verb == "enable" else "Firewall stopped and disabled on system startup\n")
        elif verb == "status":
            c.write("Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\n80/tcp                     ALLOW       Anywhere\n\n" if state else "Status: inactive\n")
        else:
            c.write("Rules updated\nRules updated (v6)\n" if verb else "ERROR: not enough args\n")
        return 0
    if name == "nft":
        if root_only(c, "Operation not permitted (you must be root)\nnetlink: Error: cache initialization failed: Operation not permitted\n"):
            return 1
        c.write("table ip nat {\n\tchain DOCKER {\n\t}\n\n\tchain POSTROUTING {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t\toifname != \"docker0\" ip saddr 172.17.0.0/16 counter packets 0 bytes 0 masquerade\n\t}\n}\n" if "list" in args else "")
        return 0
    if root_only(c, f"{name} v1.8.7 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)\n"):
        return 4
    rules: List[str] = v.extra.setdefault(name[:9].replace("-save", "").rstrip("-"), [])
    if name.endswith("-save"):
        c.write(f"# Generated by {name} v1.8.7 on {format_time(v.now(), '%a %b %e %H:%M:%S %Y')}\n*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n" + "".join(r + "\n" for r in rules) + "COMMIT\n# Completed\n")
        return 0
    if name.endswith("-restore"):
        c.io.stdin.read()
        return 0
    if "-t" in args:
        at = args.index("-t")
        table_name = args[at + 1] if at + 1 < len(args) else ""
        del args[at:at + 2]
        if table_name not in ("filter", ""):
            return 0
    verb = next((a for a in args if a in ("-A", "-I", "-D", "-F", "-X", "-P", "-L", "-S", "-Z", "-N", "--flush", "--append", "--list")), "")
    if verb in ("-F", "--flush"):
        chain = args[args.index(verb) + 1] if args.index(verb) + 1 < len(args) else ""
        rules[:] = [r for r in rules if chain and r.split()[1] != chain]
    elif verb in ("-A", "-I", "--append"):
        at = args.index(verb)
        chain = args[at + 1] if at + 1 < len(args) else "INPUT"
        rest = args[at + 2:]
        rest = rest[1:] if rest and rest[0].isdigit() else rest
        rules.insert(0 if verb == "-I" else len(rules), " ".join(["-A", chain] + rest))
    elif verb == "-D":
        text = " ".join(["-A"] + args[args.index("-D") + 1:])
        if text not in rules:
            c.error(f"{name}: Bad rule (does a matching rule exist in that chain?).\n")
            return 1
        rules.remove(text)
    elif verb == "-S":
        c.write("-P INPUT ACCEPT\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n" + "".join(r + "\n" for r in rules))
    elif verb in ("-L", "--list"):
        for chain, policy in (("INPUT", "ACCEPT"), ("FORWARD", "DROP"), ("OUTPUT", "ACCEPT")):
            c.write(f"{'' if chain == 'INPUT' else chr(10)}Chain {chain} (policy {policy})\ntarget     prot opt source               destination         \n")
            for r in [r for r in rules if r.split()[1] == chain]:
                field = lambda flag, default: (re.search(rf"{flag} (\S+)", r) or [None, default])[1]
                c.write(f"{field('-j', ''):<10} {field('-p', 'all'):<4} --  {field('-s', '0.0.0.0/0'):<20} {field('-d', '0.0.0.0/0'):<20}" + (f"tcp dpt:{field('--dport', '')}" if "--dport" in r else "") + "\n")
    elif not verb:
        c.error(f"{name} v1.8.7 (nf_tables): no command specified\nTry `{name} -h' or '{name} --help' for more information.\n")
        return 2
    return 0


@raw("tcpdump tshark")
def _tcpdump(c: Call) -> int:
    if root_only(c, "tcpdump: ens5: You don't have permission to perform this capture on that device\n(socket: Operation not permitted)\n"):
        return 1
    c.error("tcpdump: verbose output suppressed, use -v[v]... for full protocol decode\nlistening on ens5, link-type EN10MB (Ethernet), snapshot length 262144 bytes\n")
    raise StillRunning


# ---------------------------------------------------------------------- ssh keys
def randomart(digest: bytes) -> List[str]:
    """OpenSSH's drunken bishop."""
    field = [[0] * 17 for _ in range(9)]
    x, y = 8, 4
    for byte in digest:
        for _ in range(4):
            x = min(16, max(0, x + (1 if byte & 1 else -1)))
            y = min(8, max(0, y + (1 if byte & 2 else -1)))
            field[y][x] += 1
            byte >>= 2
    letters = " .o+=*BOX@%&#/^"
    rows = [[letters[min(n, len(letters) - 1)] for n in row] for row in field]
    rows[4][8], rows[y][x] = "S", "E"
    return ["|" + "".join(row) + "|" for row in rows]


@raw("ssh-keygen ssh-add ssh-agent")
def _keygen(c: Call) -> int:
    import base64
    v, args, name = c.vst, list(c.args), c.name.split("/")[-1]
    if name == "ssh-agent":
        pid = v.spawn("ssh-agent", tty="?", stat="Ss").pid
        c.write(f"SSH_AUTH_SOCK=/tmp/ssh-{v.profile.base62('agent' + str(pid), 12)}/agent.{pid - 1}; export SSH_AUTH_SOCK;\nSSH_AGENT_PID={pid}; export SSH_AGENT_PID;\necho Agent pid {pid};\n")
        return 0
    if name == "ssh-add":
        c.error("Could not open a connection to your authentication agent.\n")
        return 2
    options_: Dict[str, str] = {}
    while args:
        arg = args.pop(0)
        if arg.startswith("-"):
            key = arg[1:2]
            options_[key] = arg[2:] or (args.pop(0) if args and key in "tfNbCRmP" else "")
    home = v.env.get("HOME", "/")
    kind = options_.get("t", "rsa")
    path = options_.get("f") or f"{home}/.ssh/id_{kind}"
    if "l" in options_:
        text = v.read_file(path if v.exists(path) else path + ".pub")
        blob = text.split()[1] if len(text.split()) > 1 else text
        c.write(f"256 SHA256:{base64.b64encode(hashlib.sha256(blob.encode()).digest()).decode().rstrip('=')} {text.split()[-1]} ({'ED25519' if 'ed25519' in text else 'RSA'})\n")
        return 0
    if "R" in options_:
        known = f"{home}/.ssh/known_hosts"
        lines = split_lines(v._file_text(known))
        kept = [x for x in lines if not x.startswith(options_["R"])]
        if len(kept) == len(lines):
            c.write(f"Host {options_['R']} not found in {known}\n")
            return 0
        v.write_file(known, "".join(x + "\n" for x in kept))
        c.write(f"# Host {options_['R']} found: line {len(kept) + 1}\n{known} updated.\nOriginal contents retained as {known}.old\n")
        return 0
    if v.exists(path):
        c.write(f"Generating public/private {kind} key pair.\n{path} already exists.\nOverwrite (y/n)? ")
        if not c.io.stdin.read().strip().lower().startswith("y"):
            c.write("\n")
            return 1
    seed = f"{path}|{v.now()}|{v.session_id}"
    body = v.profile.base62(seed, 43 if kind == "ed25519" else 360)
    prefix = "AAAAC3NzaC1lZDI1NTE5AAAAI" if kind == "ed25519" else "AAAAB3NzaC1yc2EAAAADAQABAAABgQC"
    label = f"{v.current_user}@{v.hostname}" if "C" not in options_ else options_["C"]
    secret = v.profile.base62(seed + "private", 340 if kind == "ed25519" else 2500)
    v.make_dirs(path.rpartition("/")[0] or ".")
    v.write_file(path, "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(("b3BlbnNzaC1rZXktdjEAAAAA" + secret)[i:i + 70] for i in range(0, len(secret) + 24, 70)) + "\n-----END OPENSSH PRIVATE KEY-----\n", mode=0o600)
    v.write_file(path + ".pub", f"ssh-{kind} {prefix}{body} {label}\n")
    if "q" not in options_:
        digest = hashlib.sha256(body.encode()).digest()
        title = "ED25519 256" if kind == "ed25519" else "RSA 3072"
        c.write(f"Generating public/private {kind} key pair.\nYour identification has been saved in {path}\nYour public key has been saved in {path}.pub\nThe key fingerprint is:\nSHA256:{base64.b64encode(digest).decode().rstrip('=')} {label}\nThe key's randomart image is:\n"
                f"+{('[' + title + ']').center(17, '-')}+\n" + "\n".join(randomart(digest)) + f"\n+{'[SHA256]'.center(17, '-')}+\n")
    return 0

