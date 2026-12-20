"""PawTrack Local API server."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api.middleware import LocalRequestSecurityMiddleware
from backend.api.routes import router
from backend.config.settings import settings


app = FastAPI(
    title=settings.application_name + " API",
    description="Local activity tracking API",
    version=settings.version,
)

app.include_router(router, prefix=settings.api_prefix)

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.allowed_origins),
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

# Register last so Host and Origin checks run before CORS.
app.add_middleware(
    LocalRequestSecurityMiddleware,
    allowed_hosts=settings.allowed_hosts,
    allowed_origins=settings.allowed_origins,
)
