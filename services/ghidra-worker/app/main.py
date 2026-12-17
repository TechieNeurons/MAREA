"""
FastAPI application for Headless PyGhidra Microservice.
"""

from fastapi import FastAPI
from app.ghidra_engine import router as ghidra_router
import pyghidra
import os

app = FastAPI(title="MAREA Ghidra Worker", version="1.0")

@app.on_event("startup")
async def startup_event():
    # Initialize pyghidra embedded JVM
    pyghidra.start()

app.include_router(ghidra_router, prefix="/tools")
app.include_router(ghidra_router)

@app.get("/health")
async def health_check():
    return {"status": "healthy", "ghidra_install_dir": os.environ.get("GHIDRA_INSTALL_DIR")}
