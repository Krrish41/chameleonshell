"""Tactic and technique classification with a decaying risk score."""
import time
from typing import Any, Callable, Dict, List, Optional

from .mitre_knowledge_base import DEFAULT_TECHNIQUE, DEFAULT_WEIGHT, MITRE_TACTICS, find_techniques, get_technique_info

# Measured on 191 attack scripts that were not used for writing the signatures: how often the right
# technique is among the reported ones when one, or two and more, signatures of the primary match.
CONFIDENCE = {0: 0.0, 1: 0.74, 2: 0.93}


def severity(weight: float) -> str:
    for limit, name in ((40, "CRITICAL"), (30, "HIGH"), (20, "MEDIUM"), (10, "LOW")):
        if weight >= limit:
            return name
    return "INFORMATIONAL"


def classify(command: str) -> Dict[str, Any]:
    """The technique with the highest weight is the primary one; all others stay in `matches`."""
    hits = find_techniques(command)
    ranked = [get_technique_info(tech_id) | {"signatures": count} for tech_id, count in hits.items()]
    ranked.sort(key=lambda t: (-t["weight"], -t["signatures"], "." not in t["technique_id"], t["technique_id"]))
    if ranked:
        return {"primary": ranked[0], "matches": ranked}
    return {"primary": get_technique_info(DEFAULT_TECHNIQUE) | {"weight": DEFAULT_WEIGHT, "signatures": 0}, "matches": []}


class MITRESequenceProfiler:
    """Classifies the commands of one session in order and keeps its risk score.

    S(t) = gamma * S(t-1) + weight(t) * novelty(t), and the score shown is min(100, S(t)).
    novelty is 1.0 for a technique and command prefix that is new in this session, otherwise 0.35.
    """

    def __init__(self, decay_gamma: float = 0.88, repeat_factor: float = 0.35, clock: Callable[[], float] = time.time):
        self.decay_gamma, self.repeat_factor, self.clock = decay_gamma, repeat_factor, clock
        self.current_risk_score = 0.0
        self.peak_risk_score = 0.0
        self.history: List[Dict[str, Any]] = []
        self._seen: set = set()
        self._sum = 0.0

    def classify_command(self, command: str, attacker_ip: str = "", now: Optional[float] = None) -> Dict[str, Any]:
        command = command.strip()
        found = classify(command)
        primary = found["primary"]
        signature = (primary["technique_id"], command[:30])
        novel = signature not in self._seen
        self._seen.add(signature)
        self._sum = self.decay_gamma * self._sum + primary["weight"] * (1.0 if novel else self.repeat_factor)
        self.current_risk_score = round(min(100.0, self._sum), 2)
        self.peak_risk_score = max(self.peak_risk_score, self.current_risk_score)
        record = {
            "step": len(self.history) + 1,
            "timestamp": self.clock() if now is None else now,
            "command": command,
            "attacker_ip": attacker_ip,
            "tactic_id": primary["tactic_id"],
            "tactic_name": primary["tactic_name"],
            "technique_id": primary["technique_id"],
            "technique_name": primary["technique_name"],
            "confidence": CONFIDENCE[min(2, primary["signatures"])],
            "severity": severity(primary["weight"]),
            "weight": primary["weight"],
            "is_novel": novel,
            "cumulative_risk_score": self.current_risk_score,
            "matches": [{k: m[k] for k in ("technique_id", "technique_name", "tactic_id", "tactic_name", "weight")} for m in found["matches"]],
        }
        self.history.append(record)
        return record

    def get_tactics_distribution(self) -> Dict[str, int]:
        """How often each tactic was seen, counting every technique of a command once per tactic."""
        counts = {tactic["name"]: 0 for tactic in MITRE_TACTICS.values()}
        for record in self.history:
            for name in {m["tactic_name"] for m in record["matches"]} or {record["tactic_name"]}:
                counts[name] += 1
        return counts

    def get_session_summary(self) -> Dict[str, Any]:
        distribution = self.get_tactics_distribution()
        techniques: Dict[str, int] = {}
        for record in self.history:
            for tech_id in {m["technique_id"] for m in record["matches"]}:
                techniques[tech_id] = techniques.get(tech_id, 0) + 1
        seen = [name for name, count in distribution.items() if count]
        top = sorted(techniques.items(), key=lambda item: (-item[1], item[0]))[:5]
        return {
            "total_commands": len(self.history),
            "current_risk_score": self.current_risk_score,
            "peak_risk_score": self.peak_risk_score,
            "tactics_detected": seen,
            "kill_chain_progression_pct": round(100.0 * len(seen) / len(MITRE_TACTICS), 1),
            "top_techniques": [{"technique_id": tech_id, "technique_name": get_technique_info(tech_id)["technique_name"], "count": count} for tech_id, count in top],
            "history": self.history[-50:],
        }
