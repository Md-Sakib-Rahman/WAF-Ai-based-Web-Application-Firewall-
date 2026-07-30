from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, Response
import httpx
from security.regex_engine import regex_check
from database.logger import setup_database, log_attack, get_recent_logs

BACKEND_URL = "http://localhost:8000"

client = httpx.AsyncClient()

@asynccontextmanager

async def lifespan(app: FastAPI):
    setup_database()
    yield
    await client.aclose()
app = FastAPI(lifespan=lifespan)

 

def ai_check(url: str) -> bool:
    """
    Placeholder for AI/ML-based anomaly detection.
    Will be imported from security.ai_engine in Day 3.
    """
    return True


async def forward_request(request: Request, method:str):
    url = str(request.url)
    body = await request.body()
    payload = body.decode("utf-8", errors ="ignore")
    ip_address = request.client.host if request.client else "Unknown IP"
    if not regex_check(url, payload):
        log_attack(ip_address, url, payload, "Regex")
        return Response(content="Forbidden: blocked by WAF (Regex)", status_code = 403)
    if not ai_check(url):
        return Response(content="Forbidden: blocked by WAF (AI)", status_code = 403)

    target_url = f"{BACKEND_URL}/{request.url.path}"
    if request.url.query: 
        target_url+= f"?{request.url.query}"
    headers= dict(request.headers)
    headers.pop("host",None)

    try:
        if method == "GET":
            resp = await client.get(target_url, headers=headers)
        else:
            resp = await client.post(target_url, headers=headers, content=body)
    except httpx.RequestError as exc:
        return Response(content=f"Bad Gateway: Backend server unavailable. Details: {exc}", status_code=502)
    return Response(
        content=resp.content,
        status_code = resp.status_code,
        headers=dict(resp.headers)
    ) 
@app.get("/admin/logs")
async def view_logs():
  
    logs = get_recent_logs(limit=20)
    return {
        "status": "success",
        "total_logs": len(logs),
        "data": logs
    }


@app.get("/{full_path:path}")
async def proxy_get(full_path: str, request: Request):
    return await forward_request(request, "GET")


@app.post("/{full_path:path}")
async def proxy_post(full_path: str, request: Request):
    return await forward_request(request, "POST")





if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="0.0.0.0", port=8080, reload=True)

