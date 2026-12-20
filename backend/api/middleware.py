"""Local request security middleware for PawTrack."""

from starlette.responses import JSONResponse


class LocalRequestSecurityMiddleware:
    """Validate Host and Origin headers for the local PawTrack API."""

    def __init__(self, app, allowed_hosts, allowed_origins):
        self.app = app
        self.allowed_hosts = frozenset(allowed_hosts)
        self.allowed_origins = frozenset(allowed_origins)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {
            key.lower(): value
            for key, value in scope.get("headers", [])
        }

        host = headers.get(b"host")

        if host is None or host.decode("latin-1") not in self.allowed_hosts:
            response = JSONResponse(
                status_code=400,
                content={"detail": "Invalid Host header."},
            )
            await response(scope, receive, send)
            return

        origin = headers.get(b"origin")

        if origin is not None:
            origin_value = origin.decode("latin-1")

            if origin_value not in self.allowed_origins:
                response = JSONResponse(
                    status_code=403,
                    content={"detail": "Origin not allowed."},
                )
                await response(scope, receive, send)
                return

        await self.app(scope, receive, send)
