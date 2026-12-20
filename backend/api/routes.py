
"""PawTrack API routes."""

from fastapi import APIRouter, Depends

from backend.api.security import require_scope


router = APIRouter()


@router.get("/health")
async def health_check():
    """Return API health status."""
    return {
        "application": "PawTrack",
        "status": "healthy",
        "version": "0.1.0",
    }


@router.post(
    "/events",
    dependencies=[Depends(require_scope("desktop:events:write"))],
)
async def receive_activity_event():
    """Placeholder for desktop activity events."""
    return {
        "status": "not_implemented",
        "message": "Activity event processing is not available yet.",
    }


@router.post(
    "/browser/events",
    dependencies=[Depends(require_scope("browser:events:write"))],
)
async def receive_browser_event():
    """Placeholder for browser activity events."""
    return {
        "status": "not_implemented",
        "message": "Browser event processing is not available yet.",
    }


@router.get(
    "/settings",
    dependencies=[Depends(require_scope("settings:read"))],
)
async def get_settings():
    """Placeholder for tracking settings."""
    return {
        "status": "not_implemented",
        "message": "Settings service is not available yet.",
    }


@router.post(
    "/tracking/pause",
    dependencies=[Depends(require_scope("tracking:control"))],
)
async def pause_tracking():
    """Placeholder for pausing activity tracking."""
    return {
        "status": "not_implemented",
        "message": "Tracking control is not available yet.",
    }


@router.post(
    "/tracking/resume",
    dependencies=[Depends(require_scope("tracking:control"))],
)
async def resume_tracking():
    """Placeholder for resuming activity tracking."""
    return {
        "status": "not_implemented",
        "message": "Tracking control is not available yet.",
    }
