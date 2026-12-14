import os
import time
from typing import Optional
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
import uvicorn
from src.model import SecurityGuardModel

app = FastAPI(
    title="AI Gateway Security Guard Microservice",
    description="轻量级安全护栏微服务，供 Spring Boot AI Gateway 进行毫秒级安全预检与后置脱敏",
    version="1.0.0"
)

model_dir = os.path.join(os.path.dirname(__file__), "models")
guard_model: Optional[SecurityGuardModel] = None

@app.on_event("startup")
def load_model():
    global guard_model
    guard_model = SecurityGuardModel(model_dir)
    print(f"[+] SecurityGuardModel 成功加载自 {model_dir}")

class SecurityEvaluateRequest(BaseModel):
    trace_id: Optional[str] = Field(None, description="请求链路追踪 TraceID")
    prompt: str = Field(..., description="待检测评估的文本内容")
    block_threshold: Optional[float] = Field(0.65, description="拦截风险阈值")
    review_threshold: Optional[float] = Field(0.45, description="复审/脱敏风险阈值")

class SecurityEvaluateResponse(BaseModel):
    trace_id: Optional[str]
    disposition: str = Field(..., description="处置动作: PASS, REVIEW_OR_MASK, BLOCK")
    risk_score: float = Field(..., description="综合风险分值 (0.0 ~ 1.0)")
    category: str = Field(..., description="意图归因分类代码")
    category_desc: str = Field(..., description="分类详细描述")
    category_confidence: float = Field(..., description="分类置信度")
    pii_detected: bool = Field(..., description="是否检测到个人敏感信息")
    masked_text: str = Field(..., description="脱敏后的安全文本")
    latency_ms: float = Field(..., description="本次评估耗时 (毫秒)")

@app.post("/v1/security/evaluate", response_model=SecurityEvaluateResponse)
def evaluate_prompt(req: SecurityEvaluateRequest):
    if not guard_model:
        raise HTTPException(status_code=500, detail="模型未就绪")
    
    t0 = time.perf_counter()
    res = guard_model.evaluate(req.prompt, req.block_threshold, req.review_threshold)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

    return SecurityEvaluateResponse(
        trace_id=req.trace_id,
        disposition=res["disposition"],
        risk_score=res["risk_score"],
        category=res["category"],
        category_desc=res["category_desc"],
        category_confidence=res["category_confidence"],
        pii_detected=res["pii_detected"],
        masked_text=res["masked_text"],
        latency_ms=elapsed_ms
    )

@app.get("/health")
def health_check():
    return {"status": "UP", "engine": "scikit-learn + pii-masker"}

if __name__ == "__main__":
    uvicorn.run("server:app", host="0.0.0.0", port=8000, workers=1)
