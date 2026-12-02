from fastapi import FastAPI
from logs import router

app = FastAPI(
    title="SOC AI",
    description="SOC Automation Platform",
    version="1.0"
)

app.include_router(router)


@app.get("/")
def health():
    return {
        "status": "running",
        "service": "SOC-AI"
    }