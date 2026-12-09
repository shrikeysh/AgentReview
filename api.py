"""FastAPI service.  Run:  uvicorn api:app --host 0.0.0.0 --port 8000

Optional LLM-written fixes: set LLM_API_KEY (and LLM_BASE_URL / LLM_MODEL for non-OpenAI providers).
"""
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from agentreview import MAX_CODE_CHARS, FixEngine, Orchestrator, llm_from_env

STATIC_DIR = Path(__file__).parent / "static"

app = FastAPI(title="AgentReview", version="1.0.0",
              description="Multi-agent code review: planner, specialist agents, judge and explainer.")
orchestrator = Orchestrator(llm_from_env())


class ReviewRequest(BaseModel):
    code: str = Field(min_length=1, max_length=MAX_CODE_CHARS)
    filename: str = Field(default="snippet.py", max_length=120)


@app.get("/api/health")
def health():
    return {"status": "ok", "llm": orchestrator.llm.name, "agents": sorted(orchestrator.agents)}


@app.post("/api/review")
def review(req: ReviewRequest):
    try:
        return orchestrator.review(req.code, req.filename)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


class FixRequest(ReviewRequest):
    include_unsafe: bool = False


@app.post("/api/fix")
def fix(req: FixRequest):
    """Validated fixes as a diff plus the patched code. Nothing is stored or executed."""
    engine = FixEngine(Orchestrator(semgrep=False))
    return engine.fix(req.code, req.filename, include_unsafe=req.include_unsafe)


@app.get("/")
def index():
    return FileResponse(STATIC_DIR / "index.html")


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
