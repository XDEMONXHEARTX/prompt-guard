"""FastAPI integration example."""
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel
from typing import Optional

from prompt_guard import create_scanner, ThreatLevel

app = FastAPI(title="LLM API with Prompt Guard")

# Initialize scanner
scanner = create_scanner(threshold=ThreatLevel.MEDIUM)


class ChatRequest(BaseModel):
    message: str
    user_id: Optional[str] = None


class ChatResponse(BaseModel):
    response: str
    guarded: bool = False


@app.middleware("http")
async def prompt_guard_middleware(request: Request, call_next):
    """Middleware to scan all POST requests to /chat."""
    if request.method == "POST" and request.url.path == "/chat":
        body = await request.body()
        if body:
            text = body.decode("utf-8")
            result = scanner.scan(text)
            if result.is_malicious:
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": "Prompt injection detected",
                        "threat_level": result.max_threat_level.value,
                        "risk_score": result.risk_score,
                        "detections": [d.model_dump() for d in result.detections],
                    }
                )
    return await call_next(request)


@app.post("/chat", response_model=ChatResponse)
async def chat(req: ChatRequest):
    """Chat endpoint - protected by Prompt Guard middleware."""
    # In real app, call your LLM here
    response = f"Echo: {req.message}"
    return ChatResponse(response=response)


@app.get("/health")
async def health():
    return {"status": "healthy", "guard": "active"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)