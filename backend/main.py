"""
Web console and API.

    python -m backend.main

Each visitor gets an emulated host of their own (cookie cs_visitor). It ends after half an hour
without a command. There is no login, so the server listens on 127.0.0.1 unless HOST is set.
"""
import json
import secrets
import time
from collections import OrderedDict
from threading import Lock
from typing import Any, Dict, Optional, Tuple

import uvicorn
from fastapi import FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from . import config
from .deception_engine import LLMSlowPathEngine
from .service import LAB_ADDRESS, DeceptionService

STARTED = time.time()
COOKIE = "cs_visitor"
PAGES = {"/": "frontend/index.html", "/lab": "pages/lab.html", "/architecture": "pages/architecture.html", "/benchmarks": "pages/benchmarks.html", "/privacy": "pages/privacy-policy.html", "/privacy-policy": "pages/privacy-policy.html",
         "/terms": "pages/terms-of-service.html", "/terms-of-service": "pages/terms-of-service.html"}


class Visitors:
    """Sessions by cookie, with a limit on their number, their age and their rate of commands."""

    def __init__(self) -> None:
        self.known: "OrderedDict[str, Tuple[DeceptionService, float]]" = OrderedDict()
        self.budget: Dict[str, Tuple[float, float]] = {}
        self.slow_path = LLMSlowPathEngine(config.LLM_PROVIDER)
        self.lock = Lock()

    def get(self, visitor: Optional[str], address: str = "") -> Tuple[str, DeceptionService]:
        """The host of a cookie, or of a client address for clients that keep no cookies."""
        now = time.time()
        with self.lock:
            while self.known and (len(self.known) > config.MAX_VISITORS or now - next(iter(self.known.values()))[1] > config.VISITOR_SECONDS):
                self.known.popitem(last=False)
            if address:
                visitor = f"address {address}"
            elif visitor not in self.known or " " in visitor:
                visitor = secrets.token_urlsafe(18)
            service = self.known.pop(visitor, (None, 0.0))[0] or DeceptionService(visitor, self.slow_path)
            self.known[visitor] = (service, now)
            return visitor, service

    def allow(self, address: str) -> bool:
        """Token bucket for each client address."""
        now, rate = time.monotonic(), config.COMMANDS_PER_MINUTE / 60.0
        with self.lock:
            if len(self.budget) > 10000:
                self.budget.clear()
            tokens, last = self.budget.get(address, (config.COMMANDS_PER_MINUTE / 4.0, now))
            tokens = min(config.COMMANDS_PER_MINUTE / 4.0, tokens + (now - last) * rate)
            self.budget[address] = (max(0.0, tokens - 1.0), now)
            return tokens >= 1.0


visitors = Visitors()
app = FastAPI(title=config.PROJECT_TITLE, version=config.PLATFORM_VERSION, docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json")
if config.ALLOWED_ORIGINS:
    app.add_middleware(CORSMiddleware, allow_origins=config.ALLOWED_ORIGINS, allow_credentials=True, allow_methods=["GET", "POST"], allow_headers=["Content-Type"])


class CommandRequest(BaseModel):
    command: str = Field(max_length=8192)
    target: str = Field("both", pattern="^(both|chameleonshell|static)$")
    attacker_ip: str = Field(LAB_ADDRESS, max_length=45)


class ClassifyRequest(BaseModel):
    command: str = Field(max_length=8192)
    technique_id: Optional[str] = Field(None, max_length=12)
    attacker_ip: str = Field(LAB_ADDRESS, max_length=45)


@app.middleware("http")
async def security_headers(request: Request, call_next: Any) -> Response:
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    return response


def lab(request: Request, response: Response) -> DeceptionService:
    if not visitors.allow(request.client.host if request.client else ""):
        raise HTTPException(429, "Too many commands. Wait a moment.")
    visitor, service = visitors.get(request.cookies.get(COOKIE))
    if visitor != request.cookies.get(COOKIE):
        response.set_cookie(COOKIE, visitor, max_age=config.VISITOR_SECONDS, httponly=True, samesite="lax")
    return service


@app.get("/api/health")
def health() -> Dict[str, Any]:
    return {"status": "ok", "system": config.PROJECT_TITLE, "version": config.PLATFORM_VERSION, "organization": config.ORGANIZATION, "engine_status": "ONLINE", "uptime_seconds": round(time.time() - STARTED, 1), "visitors": len(visitors.known)}


@app.post("/api/terminal/execute")
def execute(body: CommandRequest, request: Request, response: Response) -> Dict[str, Any]:
    return lab(request, response).execute(body.command, body.target, body.attacker_ip)


@app.post("/api/terminal/reset")
def reset(request: Request, response: Response) -> Dict[str, Any]:
    return lab(request, response).reset()


@app.get("/api/vst/tree")
def tree(request: Request, response: Response) -> Dict[str, Any]:
    return lab(request, response).tree()


@app.get("/api/mitre/tactics")
def tactics(request: Request, response: Response) -> Dict[str, Any]:
    return lab(request, response).tactics()


@app.get("/api/mitre/telemetry")
def telemetry(request: Request, response: Response) -> Dict[str, Any]:
    return lab(request, response).telemetry()


@app.post("/api/mitre/classify")
def classify(body: ClassifyRequest) -> Dict[str, Any]:
    return DeceptionService.classify(body.command, body.attacker_ip)


@app.post("/api/rules/synthesize")
def synthesize(body: ClassifyRequest) -> Dict[str, Any]:
    return DeceptionService.synthesize(body.command, body.technique_id, body.attacker_ip)


@app.get("/api/campaigns")
def campaigns() -> Dict[str, Any]:
    return DeceptionService.campaigns()


@app.post("/api/campaigns/{key}/run")
def run_campaign(key: str, request: Request, response: Response) -> Dict[str, Any]:
    lab(request, response)
    try:
        return DeceptionService.run_campaign(key)
    except KeyError:
        raise HTTPException(404, "Unknown campaign")


@app.get("/api/sessions/replay")
def replay(key: str = "alpha") -> Dict[str, Any]:
    try:
        return DeceptionService.replay(key)
    except KeyError:
        raise HTTPException(404, "Unknown campaign")


@app.post("/api/scenarios/{key}/run")
def scenario(key: str, request: Request, response: Response) -> Dict[str, Any]:
    lab(request, response)
    try:
        return DeceptionService.scenario(key)
    except KeyError:
        raise HTTPException(404, "Unknown scenario")


@app.get("/api/benchmarks")
def benchmarks() -> Dict[str, Any]:
    """The stored measurements with the commands that made them (benchmarks/run.py)."""
    if not config.RESULTS_FILE.exists():
        raise HTTPException(404, "No stored results. Run: python -m benchmarks.run")
    return json.loads(config.RESULTS_FILE.read_text(encoding="utf-8"))


@app.post("/api/benchmarks/run")
def benchmark(request: Request, response: Response) -> Dict[str, Any]:
    """The same measurements, taken on this machine now."""
    lab(request, response)
    return DeceptionService.benchmark()


@app.api_route("/latest/{path:path}", methods=["GET", "PUT", "POST", "HEAD"])
def metadata(path: str, request: Request, response: Response) -> Response:
    """The cloud metadata decoy, for a deployment that routes 169.254.169.254 here."""
    if request.cookies.get(COOKIE):
        service = lab(request, response)
    else:
        address = request.client.host if request.client else "unknown"
        if not visitors.allow(address):
            raise HTTPException(503, "Service Unavailable")
        service = visitors.get(None, address)[1]
    status, headers, body = service.metadata(request.method, "/latest/" + path, dict(request.headers))
    return Response("" if request.method == "HEAD" else body, status, headers)


@app.websocket("/ws/telemetry")
async def stream(socket: WebSocket) -> None:
    """{"type": "COMMAND", "command": ...} -> EXECUTION_RESULT, {"type": "PING"} -> PONG."""
    origin = socket.headers.get("origin")
    if origin and origin not in config.ALLOWED_ORIGINS and origin.partition("://")[2] != socket.headers.get("host"):
        await socket.close(1008)
        return
    await socket.accept()
    _, service = visitors.get(socket.cookies.get(COOKIE))
    await socket.send_json({"type": "INIT_STATE", **service.state()})
    try:
        while True:
            try:
                message = json.loads(await socket.receive_text())
                kind = message.get("type")
            except (ValueError, AttributeError):
                await socket.send_json({"type": "ERROR", "detail": "Send one JSON object per message."})
                continue
            if kind == "PING":
                await socket.send_json({"type": "PONG", "time": time.time()})
            elif kind == "COMMAND" and isinstance(message.get("command"), str):
                if not visitors.allow(socket.client.host if socket.client else ""):
                    await socket.send_json({"type": "ERROR", "detail": "Too many commands. Wait a moment."})
                    continue
                answer = await run_in_threadpool(service.execute, message["command"])
                shell = answer["chameleonshell"]
                await socket.send_json({"type": "EXECUTION_RESULT", "command": answer["command"], "chameleonshell": shell["execution"], "static": answer["static"]["execution"], "mitre": shell["mitre"], "rules": shell["synthesized_rules"],
                                        "prompt": shell["prompt"], "risk_score": shell["mitre"]["cumulative_risk_score"]})
            else:
                await socket.send_json({"type": "ERROR", "detail": "Unknown message type."})
    except WebSocketDisconnect:
        pass


@app.get("/whitepaper", include_in_schema=False)
@app.get("/paper", include_in_schema=False)
def moved() -> RedirectResponse:
    return RedirectResponse("/benchmarks", 301)


def _page(name: str) -> Any:
    def send() -> FileResponse:
        return FileResponse(config.BASE_DIR / name)
    return send


for _route, _name in PAGES.items():
    app.add_api_route(_route, _page(_name), methods=["GET", "HEAD"], include_in_schema=False)
for _folder in ("assets", "css", "js"):
    app.mount(f"/{_folder}", StaticFiles(directory=config.FRONTEND_DIR / _folder), name=_folder)


@app.exception_handler(404)
async def missing(request: Request, problem: Any) -> Response:
    detail = getattr(problem, "detail", "Not Found")
    return JSONResponse({"detail": detail}, 404)


if __name__ == "__main__":
    uvicorn.run(app, host=config.HOST, port=config.PORT, log_level="info", server_header=False)
