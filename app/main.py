"""
MVP web app: a small FastAPI service exposing the WAF pipeline as an
HTTP API, plus a single-page dashboard for live demo purposes.

Run: uvicorn app.main:app --reload --port 8000
Then open http://127.0.0.1:8000
"""

from pathlib import Path

from fastapi import FastAPI, BackgroundTasks
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from security.waf_pipeline import process_request, async_review_pass_request, Policy
from database import logger

app = FastAPI(title="WAF MVP")

logger.init_db()

TEMPLATE_PATH = Path(__file__).resolve().parent / "static" / "index.html"


class CheckRequest(BaseModel):
    request_text: str
    source_ip: str | None = None
    policy: str = "permissive"


@app.get("/", response_class=HTMLResponse)
def index():
    return TEMPLATE_PATH.read_text()


@app.post("/api/check")
def check(payload: CheckRequest, background_tasks: BackgroundTasks):
    result = process_request(payload.request_text, policy=payload.policy, source_ip=payload.source_ip)
    logger.log_verdict(payload.request_text, result)

    # If this landed in the async-review pool, run the review in the
    # background -- the response to THIS request has already been
    # decided (result["verdict"]), the async review can only affect
    # future requests from the same source_ip.
    if result["sampled_for_async_review"]:
        background_tasks.add_task(_run_async_review, payload.request_text, result)

    return result


def _run_async_review(raw_text, result):
    review = async_review_pass_request(result["decoded_text"], source_ip=result["source_ip"])
    logger.log_verdict(raw_text, {**result, "xgb_score": review["score"]}, is_async_review=True)


@app.get("/api/logs")
def logs(limit: int = 25):
    return logger.recent_logs(limit)


@app.get("/api/stats")
def stats():
    return logger.verdict_counts()


@app.get("/api/blocked-ips")
def blocked_ips():
    from security.waf_pipeline import _blocked_ips
    return {"blocked_ips": sorted(_blocked_ips)}