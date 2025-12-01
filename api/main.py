from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from backend.smart_sanitizer.engine import sanitize_text

app = FastAPI(
    title="Smart Email Sanitizer API",
    description="Analyze and sanitize email text for sensitive data.",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class EmailRequest(BaseModel):
    text: str


class SanitizationResponse(BaseModel):
    score: int
    score_label: str
    sanitized_text: str
    findings: list[dict]


@app.post("/analyze", response_model=SanitizationResponse)
async def analyze_email(req: EmailRequest):
    """
    Analyze + sanitize email text.
    Returns:
    - score + label
    - sanitized text
    - findings list
    """
    result = sanitize_text(req.text)

    return SanitizationResponse(
        score=result.score,
        score_label=result.score_label,
        sanitized_text=result.sanitized_text,
        findings=[
            {
                "type": f.type,
                "value": f.value,
                "start": f.start,
                "end": f.end,
                "rule_name": f.rule_name,
            }
            for f in result.findings
        ],
    )
