"""Entry point.  Run:  uvicorn app.main:app --reload     OWNER: Husnain

TODO(Husnain): call init_db() on startup, add error handlers (stable error codes, no stack
traces, see CONTRACTS.md section 8), add security headers, mount static/ last.
"""
from fastapi import FastAPI

from .routers import admin, auth_routes, scans, snapshots

app = FastAPI(title="CloudPosture Lite")

for r in (auth_routes, snapshots, scans, admin):
    app.include_router(r.router)
