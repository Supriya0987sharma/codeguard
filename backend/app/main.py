
from fastapi import FastAPI

from backend.app.api.scans import router as scan_router

app = FastAPI(
    title="CodeGuard API",
    description="AI-powered Code Security and Intelligence Platform",
    version="0.2.0",
)

# Register security scanning routes
app.include_router(scan_router)


@app.get("/")
async def root():
    return {
        "message": "Welcome to CodeGuard",
        "status": "operational",
        "version": "0.2.0",
    }


@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "service": "CodeGuard Backend",
    }
