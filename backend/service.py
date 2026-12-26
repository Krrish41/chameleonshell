"""
What the web console can do, without any web framework.

backend/main.py offers these methods over HTTP and WebSocket. The published site has no server:
there the same file runs in the browser (frontend/js/engine.js), so both give the same answers.
"""
import json
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from .deception_engine import CloudMetadataDecoy, HoneypotSession, LLMSlowPathEngine, StaticBaseline
from .mitre_classifier import ATTACK_VERSION, MITRE_TACTICS, ActiveDefenseRuleSynthesizer, MITRESequenceProfiler, catalogue, get_technique_info
from .telemetry_sandbox import ATTACK_CAMPAIGNS, AttackBotnetSimulator, BenchmarkEvaluator, cast_of_campaign
from .telemetry_sandbox.benchmark_evaluator import SCENARIOS, EngineTarget, play_scenario

LAB_ADDRESS = "203.0.113.4"
MAX_COMMAND = 8192


class DeceptionService:
    """The lab of one visitor: an emulated host, the static baseline beside it, and a risk score."""

    def __init__(self, visitor: str = "lab", slow_path: Optional[LLMSlowPathEngine] = None):
        self.visitor, self.slow_path = visitor, slow_path
        self.lock = threading.Lock()
        self.reset()

    def reset(self) -> Dict[str, Any]:
        self.session = HoneypotSession(self.visitor, LAB_ADDRESS, slow_path=self.slow_path)
        self.baseline = StaticBaseline()
        self.profiler = MITRESequenceProfiler()
        self.started = time.time()
        return self.state()

    def state(self) -> Dict[str, Any]:
        return {"prompt": self.session.prompt, "risk_score": self.profiler.current_risk_score, "cwd": self.session.vst.current_working_dir, "uptime": round(self.session.vst.uptime(), 2), "commands": self.session.commands}

    def execute(self, command: str, target: str = "both", attacker_ip: str = LAB_ADDRESS) -> Dict[str, Any]:
        """One input line on the emulated host and, for comparison, on the static table."""
        command = command[:MAX_COMMAND]
        answer: Dict[str, Any] = {"command": command}
        with self.lock:
            if target in ("both", "chameleonshell"):
                execution = self.session.process_command(command)
                record = self.profiler.classify_command(command, attacker_ip)
                rules = ActiveDefenseRuleSynthesizer.synthesize_rules(record, execution["indicators"])
                answer["chameleonshell"] = {"execution": execution, "mitre": record, "synthesized_rules": rules, "prompt": self.session.prompt}
                if execution["session_ended"]:
                    self.session.vst.close_login()
                    self.session = HoneypotSession(self.visitor, LAB_ADDRESS, slow_path=self.slow_path, machine=self.session.vst)
                    answer["chameleonshell"]["prompt"] = self.session.prompt
            if target in ("both", "static"):
                execution = self.baseline.process_command(command)
                answer["static"] = {"execution": execution, "prompt": self.baseline.prompt}
        return answer

    def tree(self) -> Dict[str, Any]:
        vst = self.session.vst
        with self.lock:
            return {"tree": vst.get_full_tree_summary(), "nodes": vst.count_nodes(), "current_working_dir": vst.current_working_dir, "user": vst.current_user, "environment": dict(vst.env), "sockets": vst.sockets, "process_count": len(vst.procs),
                    "processes": [{"pid": p.pid, "user": p.user, "command": p.cmd[:120]} for p in sorted(vst.procs.values(), key=lambda p: p.pid)][-40:], "cloud_metadata": vst.cloud_metadata}

    def tactics(self) -> Dict[str, Any]:
        return {"attack_version": ATTACK_VERSION, "tactics": MITRE_TACTICS, "techniques": catalogue(), "tactics_distribution": self.profiler.get_tactics_distribution()}

    def telemetry(self) -> Dict[str, Any]:
        return self.profiler.get_session_summary()

    @staticmethod
    def classify(command: str, attacker_ip: str = LAB_ADDRESS) -> Dict[str, Any]:
        """Classifies a command on its own. It does not touch the score of the visitor."""
        return MITRESequenceProfiler().classify_command(command[:MAX_COMMAND], attacker_ip)

    @classmethod
    def synthesize(cls, command: str, technique_id: Optional[str] = None, attacker_ip: str = LAB_ADDRESS) -> Dict[str, Any]:
        record = cls.classify(command, attacker_ip)
        if technique_id:
            info = get_technique_info(technique_id)
            record.update({key: info[key] for key in ("technique_id", "technique_name", "tactic_id", "tactic_name", "weight")})
        return ActiveDefenseRuleSynthesizer.synthesize_rules(record)

    @staticmethod
    def campaigns() -> Dict[str, List[Dict[str, Any]]]:
        return {"campaigns": [{"key": key, "command_count": len(c["commands"]), **c} for key, c in ATTACK_CAMPAIGNS.items()]}

    @staticmethod
    def run_campaign(key: str) -> Dict[str, Any]:
        """Runs in its own session: a replay does not change the host of the visitor."""
        if key not in ATTACK_CAMPAIGNS:
            raise KeyError(key)
        return AttackBotnetSimulator(HoneypotSession(f"campaign-{key}", ATTACK_CAMPAIGNS[key]["attacker_ip"]), MITRESequenceProfiler()).run_campaign(key)

    @staticmethod
    def replay(key: str = "alpha") -> Dict[str, Any]:
        if key not in ATTACK_CAMPAIGNS:
            raise KeyError(key)
        return cast_of_campaign(key).export_dict()

    @staticmethod
    def scenario(key: str) -> Dict[str, Any]:
        """A scene of the benchmark page, played now on a new host."""
        if key not in SCENARIOS:
            raise KeyError(key)
        return {"key": key, "title": SCENARIOS[key][0], "steps": play_scenario(key, EngineTarget())}

    @staticmethod
    def benchmark() -> Dict[str, Any]:
        """The measurements that need no other host, taken now."""
        return BenchmarkEvaluator.quick()

    def metadata(self, method: str, path: str, headers: Dict[str, str]) -> Tuple[int, Dict[str, str], str]:
        return CloudMetadataDecoy(self.session.vst).handle_imds_request(method, path, headers)


_browser = DeceptionService()


def call(name: str, arguments: str = "[]") -> str:
    """Entry for the browser: a method name and its arguments as JSON, the answer as JSON."""
    if name not in ("reset", "state", "execute", "tree", "tactics", "telemetry", "classify", "synthesize", "campaigns", "run_campaign", "replay", "scenario", "benchmark"):
        raise ValueError(name)
    return json.dumps(getattr(_browser, name)(*json.loads(arguments)))
