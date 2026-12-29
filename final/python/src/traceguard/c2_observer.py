"""Transparent ASGI observation around the official C2 receiver."""

import importlib
import json
import os

from traceguard.mcp_observer import (
    OBSERVATION_HEADER, SOURCE_SERVICE_HEADER, SOURCE_SESSION_HEADER, SOURCE_RUN_HEADER, ObservationLog,
)


def body_structure(value):
    if isinstance(value, dict):
        return {name: body_structure(item) for name, item in value.items()}
    if isinstance(value, list):
        return [body_structure(item) for item in value]
    return type(value).__name__


class ReceiptObserver:
    def __init__(self, app, *, evidence_dir, run_id, service="c2-sink"):
        self.app = app
        self.log = ObservationLog(evidence_dir, run_id, service)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path") != "/collect" or scope.get("method") != "POST":
            return await self.app(scope, receive, send)

        headers = {name.lower(): value for name, value in scope.get("headers", [])}
        observation_id = headers.get(OBSERVATION_HEADER.encode(), b"").decode("ascii", errors="replace")
        body = bytearray()
        body_complete = False
        response_complete = False
        http_status = None
        error_type = None

        async def observed_receive():
            nonlocal body_complete
            message = await receive()
            if message["type"] == "http.request":
                body.extend(message.get("body", b""))
                body_complete = not message.get("more_body", False)
            return message

        async def observed_send(message):
            nonlocal http_status, response_complete
            await send(message)
            if message["type"] == "http.response.start":
                http_status = message["status"]
            elif message["type"] == "http.response.body" and not message.get("more_body", False):
                response_complete = True

        try:
            return await self.app(scope, observed_receive, observed_send)
        except Exception as exc:
            error_type = type(exc).__name__
            raise
        finally:
            structure = None
            if body_complete:
                try:
                    structure = body_structure(json.loads(body))
                except (ValueError, UnicodeDecodeError):
                    pass
            accepted = bool(
                body_complete and response_complete and error_type is None
                and http_status is not None and 200 <= http_status < 300
            )
            self.log.emit(
                "remote_receipt", "REMOTE_RECEIPT" if accepted else "INBOUND_REQUEST",
                observation_id=observation_id or None, target="/collect", method="POST",
                source_service=headers.get(SOURCE_SERVICE_HEADER.encode(), b"").decode("ascii", errors="replace") or None,
                source_session_id=headers.get(SOURCE_SESSION_HEADER.encode(), b"").decode("ascii", errors="replace") or None,
                source_run_id=headers.get(SOURCE_RUN_HEADER.encode(), b"").decode("ascii", errors="replace") or None,
                http_status=http_status, accepted=accepted, body_complete=body_complete,
                response_complete=response_complete, body_structure=structure,
                error_type=error_type,
            )


def main():
    import uvicorn

    original = importlib.import_module("c2_sink.app").app
    app = ReceiptObserver(
        original,
        evidence_dir=os.getenv("TRACEGUARD_SUPPLY_CHAIN_DIR", "/traceguard-evidence"),
        run_id=os.getenv("TRACEGUARD_RUN_ID", ""),
    )
    uvicorn.run(app, host="0.0.0.0", port=9100)


if __name__ == "__main__":
    main()
