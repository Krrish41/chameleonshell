"""Settings. Every value can be changed with an environment variable of the same name."""
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"
RESULTS_FILE = BASE_DIR / "benchmarks" / "results.json"
DATA_DIR = Path(os.getenv("DATA_DIR", str(BASE_DIR / "data")))      # keys, logs, recordings, rules: never in Git

PROJECT_TITLE = "ChameleonShell: Autonomous Cloud Deception & Active Threat Intelligence"
PLATFORM_VERSION = "3.0.0"
ORGANIZATION = "ChameleonShell Threat Research Group"

# Web console. It has no login, so it listens on this machine only unless HOST says otherwise.
HOST = os.getenv("HOST", "127.0.0.1")
PORT = int(os.getenv("PORT", "8080"))
ALLOWED_ORIGINS = [origin.strip() for origin in os.getenv("ALLOWED_ORIGINS", "").split(",") if origin.strip()]
MAX_VISITORS = int(os.getenv("MAX_VISITORS", "200"))
VISITOR_SECONDS = int(os.getenv("VISITOR_SECONDS", "1800"))
COMMANDS_PER_MINUTE = int(os.getenv("COMMANDS_PER_MINUTE", "240"))

# SSH listener
SSH_HOST = os.getenv("SSH_HOST", "127.0.0.1")
SSH_PORT = int(os.getenv("SSH_PORT", "2222"))
SSH_IDLE_SECONDS = int(os.getenv("SSH_IDLE_SECONDS", "600"))
SSH_MAX_CONNECTIONS = int(os.getenv("SSH_MAX_CONNECTIONS", "100"))
SSH_MAX_PER_ADDRESS = int(os.getenv("SSH_MAX_PER_ADDRESS", "8"))

# Slow path: "" keeps the fixed templates, "gemini" or "ollama" asks a model for programs nobody implemented.
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "")


def decoy_seed(folder: Path) -> str:
    """Seed of the decoy persona: DECOY_SEED, or a random one that is made once and kept."""
    if os.getenv("DECOY_SEED"):
        return os.environ["DECOY_SEED"]
    path = folder / "seed"
    if not path.exists():
        path.write_text(secrets.token_hex(16), encoding="ascii")
    return path.read_text(encoding="ascii").strip()
