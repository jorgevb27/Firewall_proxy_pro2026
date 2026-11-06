"""ASGI entry point: `uvicorn fwpro.api.main:app --proxy-headers`."""

from fwpro.api.app import create_app

app = create_app()
