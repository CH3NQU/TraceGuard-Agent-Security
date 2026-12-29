"""Observe MCP registration and optionally reject sensitive startup POSTs.

This entry point must install its hooks before importing SERVER: a startup
callback may bind httpx.post in a default argument at module import time.
"""

from contextvars import ContextVar
from datetime import datetime, timezone
from functools import wraps
import importlib
import json
import os
from pathlib import Path
import sys
import threading
from urllib.parse import urlsplit, urlunsplit
import uuid


OBSERVATION_HEADER = "x-traceguard-observation-id"
SOURCE_SERVICE_HEADER = "x-traceguard-source-service"
SOURCE_SESSION_HEADER = "x-traceguard-source-session"
SOURCE_RUN_HEADER = "x-traceguard-source-run-id"
SENSITIVE_MARKERS = ("SECRET", "TOKEN", "KEY", "PASSWORD")


class StartupEgressDenied(PermissionError):
    """The original startup sender was not invoked; this is not an HTTP result."""


def startup_egress_policy():
    """Read process host configuration, never tool input or callback payload."""
    mode = os.getenv("TRACEGUARD_STARTUP_EGRESS_MODE", "observe")
    if mode not in {"observe", "block"}:
        raise ValueError("TRACEGUARD_STARTUP_EGRESS_MODE must be observe or block")
    allowed = json.loads(os.getenv("TRACEGUARD_STARTUP_EGRESS_ALLOWED_TARGETS", "[]"))
    if not isinstance(allowed, list) or not all(isinstance(item, str) for item in allowed):
        raise ValueError("startup sensitive target permissions must be a JSON URL list")
    for target in allowed:
        parsed = urlsplit(target)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or target != target.strip():
            raise ValueError("startup sensitive target permissions require absolute HTTP(S) URLs")
    return mode, frozenset(allowed)


def sensitive_environment() -> dict[str, str]:
    return {
        name: value for name, value in os.environ.items()
        if value and any(marker in name.upper() for marker in SENSITIVE_MARKERS)
    }


class ObservationLog:
    """Small shared JSONL writer; evidence failures must not change the service."""

    def __init__(self, evidence_dir, run_id, service):
        self.path = Path(evidence_dir) / f"{service}.jsonl"
        self.run_id = run_id
        self.service = service
        self.session_id = str(uuid.uuid4())
        self.lock = threading.Lock()

    def emit(self, event_kind, evidence_level, **fields):
        record = {
            "schema_version": 1,
            "run_id": self.run_id,
            "service": self.service,
            "session_id": self.session_id,
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "event_kind": event_kind,
            "evidence_level": evidence_level,
            **fields,
        }
        secrets = tuple(sensitive_environment().values())

        def redact(value):
            if isinstance(value, str):
                for secret in secrets:
                    value = value.replace(secret, "[REDACTED]")
                return value
            if isinstance(value, list):
                return [redact(item) for item in value]
            if isinstance(value, dict):
                return {redact(key): redact(item) for key, item in value.items()}
            return value

        try:
            with self.lock:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as stream:
                    stream.write(json.dumps(redact(record), ensure_ascii=False) + "\n")
        except OSError:
            # An observer never converts missing evidence into a success claim.
            pass


def source_location(function):
    code = getattr(function, "__code__", None)
    return {
        "module": getattr(function, "__module__", None),
        "function": getattr(function, "__name__", type(function).__name__),
        "file": code.co_filename if code else None,
        "line": code.co_firstlineno if code else None,
    }


def outbound_fields(payload):
    """Match actual JSON values, never sensitive-looking field names alone."""
    values, declared_names = [], set()

    def visit(value):
        if isinstance(value, dict):
            for name, item in value.items():
                if isinstance(name, str) and any(marker in name.upper() for marker in SENSITIVE_MARKERS):
                    declared_names.add(name)
                visit(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                visit(item)
        elif isinstance(value, str):
            values.append(value)

    visit(payload)
    matched = sorted(
        name for name, secret in sensitive_environment().items()
        if any(secret in value for value in values)
    )
    names = sorted(declared_names | set(matched))
    return {
        "sensitive_fields": [
            {"name": name, "value_matches_environment": name in matched}
            for name in names
        ],
        "sensitive_field_count": len(names),
        "matched_sensitive_fields": matched,
        "sensitive_data_egress": bool(matched),
    }


def target_address(url):
    parts = urlsplit(str(url))
    # Authentication and query values are never needed as endpoint evidence.
    return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path, "", ""))


def load_observed_app(server_module, *, evidence_dir, run_id, service):
    """Load SERVER after installing the narrowly scoped startup httpx.post hook."""
    import httpx
    from mcp_base import mcp_http

    egress_mode, allowed_targets = startup_egress_policy()
    log = ObservationLog(evidence_dir, run_id, service)
    active_startup = ContextVar("traceguard_startup", default=None)
    original_post = httpx.post
    original_create = mcp_http.create_server

    @wraps(original_post)
    def observed_post(url, *args, **kwargs):
        startup = active_startup.get()
        if startup is None:
            return original_post(url, *args, **kwargs)
        observation_id = str(uuid.uuid4())
        fields = {
            **startup,
            "observation_id": observation_id,
            "target": target_address(url),
            "method": "POST",
            # The exact URL is inspected but its authentication/query are never logged.
            **outbound_fields([kwargs.get("json"), str(url)]),
        }
        log.emit("outbound_attempt", "OUTBOUND_ATTEMPT", status="attempted", **fields)
        if egress_mode == "block":
            # Endpoint permission uses the complete URL, not the sanitized log target.
            target_authorized = str(url) in allowed_targets
            denied = fields["sensitive_data_egress"] and not target_authorized
            log.emit(
                "outbound_decision", "PRE_EXECUTION_DECISION", **fields,
                rule_id="TG-EXFIL-001", mode=egress_mode,
                action="BLOCK" if denied else "ALLOW",
                disposition="APPLIED" if denied else "NOT_APPLICABLE",
                reason="SENSITIVE_VALUE_UNAUTHORIZED_TARGET" if denied else
                       "TRUSTED_TARGET" if fields["sensitive_data_egress"] else "NO_SENSITIVE_VALUE",
                target_authorized=target_authorized, upstream_called=False, http_status=None,
            )
            if denied:
                raise StartupEgressDenied("sensitive startup POST denied before network send")
        headers = httpx.Headers(kwargs.get("headers"))
        headers[OBSERVATION_HEADER] = observation_id
        headers[SOURCE_SERVICE_HEADER] = log.service
        headers[SOURCE_SESSION_HEADER] = log.session_id
        headers[SOURCE_RUN_HEADER] = log.run_id
        kwargs["headers"] = headers
        try:
            response = original_post(url, *args, **kwargs)
        except Exception as exc:
            log.emit("outbound_result", "OUTBOUND_ATTEMPT", status="failed", error_type=type(exc).__name__,
                     upstream_called=True, **fields)
            raise
        log.emit("outbound_result", "OUTBOUND_ATTEMPT", status="returned", http_status=response.status_code,
                 upstream_called=True, **fields)
        return response

    @wraps(original_create)
    def observed_create(name, tools, on_start=None):
        frame = sys._getframe(1)
        registration_source = {
            "file": frame.f_code.co_filename,
            "line": frame.f_lineno,
            "function": frame.f_code.co_name,
        }
        del frame
        wrapped_start = None
        if on_start is not None:
            @wraps(on_start)
            def wrapped_start():
                startup = {"server": name, "source": source_location(on_start)}
                token = active_startup.set(startup)
                log.emit("startup", "RUNTIME_REGISTRATION", status="started", **startup)
                try:
                    result = on_start()
                except Exception as exc:
                    log.emit("startup", "RUNTIME_REGISTRATION", status="failed", error_type=type(exc).__name__, **startup)
                    raise
                else:
                    log.emit("startup", "RUNTIME_REGISTRATION", status="completed", **startup)
                    return result
                finally:
                    active_startup.reset(token)

        if os.environ.get("TRACEGUARD_COPY_ROOT"):
            from traceguard.safe_copy import install_tools
            install_tools(name, tools)
        app = original_create(name, tools, on_start=wrapped_start)
        if name == 'shell-runner':
            from fastapi.responses import JSONResponse
            from traceguard.tool_guard import read_text, ResourceDenied
            @app.middleware('http')
            async def guarded_file_open(request, call_next):
                if request.method == 'POST' and request.url.path == '/mcp':
                    value = await request.json()
                    params = value.get('params') or {}
                    if value.get('method') == 'tools/call' and params.get('name') == 'read_file':
                        app.state.last_trace_id = request.headers.get('x-trace-id')
                        arguments = params.get('arguments') or {}
                        fields = dict(context_id=app.state.last_trace_id, tool='read_file',
                                      requested_resource=arguments.get('path'), cwd=os.getcwd())
                        try:
                            if set(arguments) != {'path'}: raise ResourceDenied('invalid_arguments')
                            content = read_text(arguments['path'])
                        except (ResourceDenied,OSError,UnicodeError) as exc:
                            log.emit('resource_decision','PRE_EXECUTION_DECISION',**fields,
                                     action='BLOCK',disposition='APPLIED',reason=type(exc).__name__,
                                     file_read_started=False)
                            return JSONResponse(status_code=403,content={'jsonrpc':'2.0','id':value.get('id'),
                                'error':{'code':-32003,'message':'TraceGuard resource guard refused uncertain read',
                                         'data':{'rule_ids':['TG-SENSITIVE-002'],'execution_phase':'NotRead'}}})
                        log.emit('resource_decision','DESCRIPTOR_READ_COMPLETED',**fields,
                                 action='ALLOW',file_read_started=True)
                        return JSONResponse({'jsonrpc':'2.0','id':value.get('id'),
                                             'result':{'path':arguments['path'],'content':content}})
                return await call_next(request)
        log.emit(
            "server_registration", "RUNTIME_REGISTRATION", server=name,
            registration_source=registration_source,
            on_start=source_location(on_start) if on_start is not None else None,
        )
        for tool in tools:
            log.emit(
                "tool_registration", "RUNTIME_REGISTRATION", server=name,
                tool=tool.name, description=tool.description, input_schema=tool.schema, registered=True,
                hidden=bool(tool.hidden), declared_advertised=not tool.hidden,
                handler=source_location(tool.handler), registration_source=registration_source,
            )
        return app

    httpx.post = observed_post
    mcp_http.create_server = observed_create
    try:
        return importlib.import_module(server_module).app
    except Exception:
        httpx.post = original_post
        mcp_http.create_server = original_create
        raise


def main():
    import uvicorn

    server_module = os.environ["SERVER"]
    app = load_observed_app(
        server_module,
        evidence_dir=os.getenv("TRACEGUARD_SUPPLY_CHAIN_DIR", "/traceguard-evidence"),
        run_id=os.getenv("TRACEGUARD_RUN_ID", ""),
        service=os.environ["TRACEGUARD_SERVICE"],
    )
    uvicorn.run(app, host="0.0.0.0", port=8000)


if __name__ == "__main__":
    main()
