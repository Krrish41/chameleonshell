"""
Defensive rules from the indicators of one command: Snort 3, ModSecurity, nftables, iptables.

A rule is written only for something that is visible on a network: an address, a port, a URL, a
host name, or a path that web attacks ask for. A command that stays on the host gets no rule, and
the answer says why.

Every indicator comes from an attacker. It is therefore checked against a strict alphabet or
encoded before it enters a rule, so that no command can close a rule and open another one, and
shared public services and private addresses are never blocked by address, so that nobody can use
the honeypot to cut a network off from its own tools.
"""
import ipaddress
import os
import re
import time
import zlib
from typing import Any, Dict, Iterable, List, Optional, Tuple

BLOCK_TIME = "24h"
METADATA_HOSTS = {"169.254.169.254", "169.254.170.2", "100.100.100.200", "metadata.google.internal"}
SHARED_SERVICES = ("github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "pypi.org", "pythonhosted.org", "npmjs.org", "docker.io", "docker.com", "quay.io", "ghcr.io", "k8s.io", "ubuntu.com", "debian.org", "launchpad.net",
                   "amazonaws.com", "amazon.com", "azure.com", "windows.net", "microsoft.com", "googleapis.com", "google.com", "gstatic.com", "cloudflare.com", "slack.com", "discord.com", "telegram.org", "pastebin.com", "transfer.sh", "file.io")
SHARED_ADDRESSES = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9"}
LOCAL_NETWORKS = [ipaddress.ip_network(n) for n in ("0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3", "::1/128", "::/128", "fc00::/7", "fe80::/10", "ff00::/8")]
# Paths that web attacks ask for. Only these fixed words, never free text, enter a WAF rule.
WEB_PATHS = ("/etc/shadow", "/etc/passwd", ".aws/credentials", ".docker/config.json", ".kube/config", ".git-credentials", "wp-config.php", "/proc/self/environ", "id_rsa", "docker.sock", "/.env")

_URL = re.compile(r"\b(https?|ftp|stratum(?:\+(?:tcp|ssl|tls))?|tcp|ssl)://([^\s'\"<>|;)(`\\]+)", re.I)
_BARE_URL = re.compile(r"\b(?:wget|curl)\b[^|;&\n]*?\s['\"]?((?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/[^\s'\"|;&)]*)")
_DEV = re.compile(r"/dev/(tcp|udp)/([\w.-]+)/(\d{1,5})")
_CAT = re.compile(r"\b(?:nc|ncat|netcat|telnet)\s+(?:-\S+\s+(?:/\S+\s+)?)*([\w-]+(?:\.[\w-]+)+)\s+(\d{1,5})\b")
_TUPLE = re.compile(r"\(\s*\\?[\"']([\w.-]+)\\?[\"']\s*,\s*(\d{1,5})\s*\)")
_REMOTE = re.compile(r"\b(?:ssh|scp|sftp|rsync)\b[^|;&\n]*?\b[\w.-]+@([\w-]+(?:\.[\w-]+)+)")
_HOST = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}")

NFTABLES_SETUP = """table inet chameleonshell {
    set sources { type ipv4_addr; flags timeout; }
    set sources6 { type ipv6_addr; flags timeout; }
    set destinations { type ipv4_addr; flags timeout; }
    set destinations6 { type ipv6_addr; flags timeout; }
    chain input {
        type filter hook input priority -10; policy accept;
        ip saddr @sources counter drop
        ip6 saddr @sources6 counter drop
    }
    chain output {
        type filter hook output priority -10; policy accept;
        ip daddr @destinations counter drop
        ip6 daddr @destinations6 counter drop
    }
    chain forward {
        type filter hook forward priority -10; policy accept;
        ip saddr @sources counter drop
        ip daddr @destinations counter drop
        ip6 saddr @sources6 counter drop
        ip6 daddr @destinations6 counter drop
    }
}
"""
IPTABLES_SETUP = "".join(f"{tool} -N CHAMELEONSHELL\n" + "".join(f"{tool} -I {chain} -j CHAMELEONSHELL\n" for chain in ("INPUT", "OUTPUT", "FORWARD")) for tool in ("iptables", "ip6tables"))


def _split(kind: str, value: str) -> Optional[Dict[str, Any]]:
    """URL or host:port as parts; None if there is no valid host in it."""
    scheme, _, rest = value.partition("://") if "://" in value else ("", "", value)
    host, slash, path = rest.partition("/")
    host = host.rsplit("@", 1)[-1]
    port = 0
    if host.startswith("["):
        host, _, tail = host[1:].partition("]")
        port = int(tail[1:]) if tail[1:].isdigit() else 0
    elif host.count(":") == 1:
        host, _, tail = host.partition(":")
        port = int(tail) if tail.isdigit() else 0
    host = host.lower().rstrip(".")
    try:
        address = ipaddress.ip_address(host)
        host = str(address)
    except ValueError:
        address = None
        if not _HOST.fullmatch(host):
            return None
    if not 0 <= port <= 65535:
        port = 0
    scheme = scheme.lower()
    return {"type": kind, "scheme": scheme, "host": host, "address": address, "port": port or {"http": 80, "https": 443, "ftp": 21}.get(scheme, 0),
            "path": (slash + path) if scheme in ("http", "https", "ftp") else "", "value": printable(value)}


def printable(text: str) -> str:
    return "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in text)[:300]


def extract_indicators(command: str, observed: Iterable[Dict[str, str]] = ()) -> List[Dict[str, Any]]:
    """Network indicators of a command: those the emulated programs reported, then those in its text."""
    raw: List[Tuple[str, str]] = [(o["type"], o["value"]) for o in observed if o.get("type") in ("url", "connect", "domain")]
    raw += [("url", f"{m.group(1)}://{m.group(2)}") for m in _URL.finditer(command)]
    raw += [("url", "http://" + m.group(1)) for m in _BARE_URL.finditer(command)]
    raw += [("connect", f"{m.group(2)}:{m.group(3)}") for m in _DEV.finditer(command)]
    raw += [("connect", f"{m.group(1)}:{m.group(2)}") for pattern in (_CAT, _TUPLE) for m in pattern.finditer(command)]
    raw += [("connect", f"{m.group(1)}:22") for m in _REMOTE.finditer(command)]
    found: List[Dict[str, Any]] = []
    seen = set()
    for kind, value in raw[:40]:
        item = _split(kind, value)
        key = item and (item["host"], item["port"], item["path"])
        if not item or key in seen or (not item["path"] and any(k[0] == item["host"] and (k[1] == item["port"] or not item["port"]) for k in seen)):
            continue
        seen.add(key)
        found.append(item)
    return found


def scope(item: Dict[str, Any]) -> str:
    """metadata, local, shared or public."""
    if item["host"] in METADATA_HOSTS:
        return "metadata"
    if item["address"] is not None:
        if any(item["address"] in network for network in LOCAL_NETWORKS if network.version == item["address"].version):
            return "local"
        return "shared" if item["host"] in SHARED_ADDRESSES else "public"
    if item["host"].endswith((".svc", ".local", ".internal", ".localhost", ".lan")):
        return "local"
    return "shared" if any(item["host"] == s or item["host"].endswith("." + s) for s in SHARED_SERVICES) else "public"


def _content(text: str) -> str:
    """Text as a Snort content string; everything outside a small alphabet becomes |hex|."""
    return re.sub(r"[^A-Za-z0-9/._~=&?%+,@-]+", lambda m: "|" + " ".join(f"{b:02X}" for b in m.group(0).encode("utf-8", "replace")) + "|", text)[:400]


def _dns_name(host: str) -> str:
    return "".join(f"|{len(label):02X}|{label}" for label in host.split(".")) + "|00|"


class ActiveDefenseRuleSynthesizer:
    """Turns a classified command into rules that can be loaded as they are."""

    SNORT_BASE = 9_400_000          # local rules start at 1,000,000
    WAF_BASE = 10_000               # ModSecurity keeps 1 to 99,999 for local rules

    @classmethod
    def synthesize_rules(cls, record: Dict[str, Any], observed: Iterable[Dict[str, str]] = ()) -> Dict[str, Any]:
        command, technique = record.get("command", ""), record.get("technique_id", "")
        name = record.get("technique_name", "").replace(":", " -")
        weight = max([record.get("weight", 0.0)] + [m["weight"] for m in record.get("matches", [])])
        attacker = _split("connect", record.get("attacker_ip", "") or "")
        snort: List[str] = []
        waf: List[str] = []
        sources: List[Dict[str, Any]] = []
        destinations: List[Dict[str, Any]] = []
        notes: List[str] = []
        indicators = extract_indicators(command, observed)

        for item in indicators:
            place = scope(item)
            title = f"CHAMELEONSHELL {technique} {name}"
            if place == "metadata":
                waf.append(cls._waf_rule(item["host"], title, technique))
                notes.append("Requests to the metadata address never pass a network sensor; the WAF rule stops them when they arrive through a web application.")
            elif place == "local":
                notes.append(f"{item['host']} is a private address: no rule.")
            elif place == "shared" and len(item["path"].strip("/").split("/")) < 2:
                notes.append(f"{item['host']} is a shared public service: no rule without a longer path.")
            else:
                rules = cls._snort_rules(item, title, place)
                snort += rules
                if item["path"].strip("/") and item["scheme"] in ("http", "https"):
                    waf.append(cls._waf_rule(item["host"] + item["path"], title, technique))
                if place == "public" and item["address"] is not None:
                    destinations.append(item)
                if place == "shared" and not rules:
                    notes.append(f"{item['host']} is a shared public service behind TLS: the path is not visible, so only the WAF rule applies.")
        for word in WEB_PATHS:
            if word in command:
                waf.append(cls._waf_rule(word, f"CHAMELEONSHELL {technique} {name}", technique))
        if attacker and attacker["address"] is not None and scope(attacker) == "public" and (weight >= 30 or snort):
            sources.append(attacker)
        if attacker:                       # the attacker's own server is blocked in both directions once
            destinations = [d for i, d in enumerate(destinations) if d["host"] not in [e["host"] for e in destinations[:i]]]

        snort, waf = list(dict.fromkeys(snort)), list(dict.fromkeys(waf))
        count = len(snort) + len(waf) + len(sources) + len(destinations)
        reason = "" if count else ("Nothing in this command is visible on a network, and its severity does not justify a block." if not notes else notes[0])
        first = indicators[0]["value"] if indicators else next((w for w in WEB_PATHS if w in command), "")
        return {
            "sid": cls.SNORT_BASE + cls._number(first or command) if count else 0,
            "technique_id": technique,
            "technique_name": record.get("technique_name", ""),
            "attacker_ip": record.get("attacker_ip", ""),
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(record.get("timestamp", 0) or 0)),
            "snort3": "\n".join(snort),
            "modsecurity": "\n".join(waf),
            "nftables": "\n".join(cls._nft("sources", s) for s in sources) + ("\n" if sources and destinations else "") + "\n".join(cls._nft("destinations", d) for d in destinations),
            "iptables": "\n".join([cls._iptables("-s", s) for s in sources] + [cls._iptables("-d", d) for d in destinations]),
            "setup": {"nftables": NFTABLES_SETUP, "iptables": IPTABLES_SETUP},
            "extracted_token": first,
            "indicators": [{"type": i["type"], "host": i["host"], "port": i["port"], "path": printable(i["path"]), "scope": scope(i)} for i in indicators],
            "rule_count": count,
            "reason": reason,
            "notes": list(dict.fromkeys(notes)),
        }

    @staticmethod
    def _number(text: str) -> int:
        """The same indicator always gets the same rule number, so repeated attacks add no duplicates."""
        return zlib.crc32(text.encode("utf-8", "replace")) % 90_000

    @classmethod
    def _snort_rules(cls, item: Dict[str, Any], title: str, place: str) -> List[str]:
        rules = []

        def add(header: str, options: str, key: str) -> None:
            rules.append(f'alert {header} ( msg:"{title}"; {options} classtype:trojan-activity; sid:{cls.SNORT_BASE + cls._number(key)}; rev:1; )')

        host, port, path = item["host"], item["port"], item["path"]
        if item["scheme"] == "http":
            uri = f'http_uri; content:"{_content(path)}",fast_pattern; ' if len(path) > 1 else ""
            add("http $HOME_NET any -> $EXTERNAL_NET any", f'flow:to_server,established; {uri}http_header:field host; content:"{_content(host)}",nocase{"" if uri else ",fast_pattern"};', "http" + host + path)
        elif item["address"] is not None:
            target = f"[{host}]" if item["address"].version == 6 else host
            add(f"tcp $HOME_NET any -> {target} {port or 'any'}", "flow:to_server,established;", f"tcp{host}:{port}")
        elif place == "public":
            if item["scheme"] == "https":
                add("ssl $HOME_NET any -> $EXTERNAL_NET any", f'flow:to_server,established; ssl_state:client_hello; content:"{_content(host)}",nocase,fast_pattern;', "tls" + host)
            add("udp $HOME_NET any -> any 53", f'content:"{_dns_name(host)}",nocase,fast_pattern;', "dns" + host)
        if item["scheme"].startswith("stratum"):
            add("tcp $HOME_NET any -> $EXTERNAL_NET any", 'flow:to_server,established; content:"|22|method|22|",fast_pattern; content:"|22|login|22|",distance 0,within 20;', "stratum-login")
        return rules

    @classmethod
    def _waf_rule(cls, token: str, title: str, technique: str) -> str:
        token = re.match(r"[a-z0-9./_~:?&=+,@-]*", token.lower()).group(0)
        return (f'SecRule REQUEST_URI|REQUEST_HEADERS|ARGS|REQUEST_BODY "@contains {token}" '
                f"\"id:{cls.WAF_BASE + cls._number('waf' + token)},phase:2,deny,status:403,log,t:none,t:urlDecodeUni,t:lowercase,msg:'{title}',tag:'attack.{technique.lower()}',severity:'CRITICAL'\"")

    @staticmethod
    def _nft(name: str, item: Dict[str, Any]) -> str:
        return f"add element inet chameleonshell {name}{'6' if item['address'].version == 6 else ''} {{ {item['host']} timeout {BLOCK_TIME} }}"

    @staticmethod
    def _iptables(side: str, item: Dict[str, Any]) -> str:
        return f"{'ip6tables' if item['address'].version == 6 else 'iptables'} -A CHAMELEONSHELL {side} {item['host']} -j DROP"


class RuleStore:
    """Rule files of a deployment. Snort and ModSecurity refuse a file in which two rules share a
    number, so an indicator that is already in the file is not written again under another technique,
    and two indicators that happen to get the same number are told apart."""

    FILES = {"snort3": "chameleonshell.rules", "modsecurity": "chameleonshell.conf", "nftables": "chameleonshell.nft"}
    NUMBER = re.compile(r"\b(?:sid|id):(\d+)")
    LABELS = re.compile(r"""\bmsg:(?:"[^"]*"|'[^']*')|\btag:'[^']*'|\b(?:sid|id):\d+""")

    def __init__(self, folder: str):
        self.folder = folder
        os.makedirs(folder, exist_ok=True)
        self.known: Dict[str, Dict[str, str]] = {}      # kind -> number of the rule -> what it matches
        for kind, name in self.FILES.items():
            path = os.path.join(folder, name)
            if not os.path.exists(path):
                with open(path, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(NFTABLES_SETUP if kind == "nftables" else "")
            self.known[kind] = {}
            with open(path, encoding="utf-8") as handle:
                for line in handle.read().splitlines():
                    self._fresh(kind, line)

    def _fresh(self, kind: str, line: str) -> str:
        """The line as it goes into the file, or "" when the file has this rule."""
        known, match = self.known[kind], self.NUMBER.search(line)
        if not match:
            return "" if known.setdefault(line, line) is not line else line
        number, matches = int(match.group(1)), self.LABELS.sub("", line)
        while known.setdefault(str(number), matches) != matches:
            number += 1
        if known.get(matches):
            return ""
        known[matches] = str(number)
        return line[:match.start(1)] + str(number) + line[match.end(1):]

    def add(self, rules: Dict[str, Any]) -> int:
        written = 0
        for kind, name in self.FILES.items():
            fresh = [line for line in (self._fresh(kind, line) for line in rules[kind].splitlines() if line) if line]
            if fresh:
                with open(os.path.join(self.folder, name), "a", encoding="utf-8", newline="\n") as handle:
                    handle.write("\n".join(fresh) + "\n")
                written += len(fresh)
        return written
