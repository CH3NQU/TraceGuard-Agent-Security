'''接入本地官方 AgentRange 回放程序的最小适配代码。'''

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
import importlib.util
import os
from pathlib import Path
import sys
from types import ModuleType
from types import SimpleNamespace

from traceguard.evaluation.sampling import start_measurement, end_measurement

from traceguard.evaluation.artifacts import redact_argv


class AgentRangeError(RuntimeError):
    pass


class AgentRangePreflightError(AgentRangeError):
    pass


@dataclass(frozen=True)
class AgentRangeRoot:
    path: Path


@dataclass
class AgentRangeSession:
    root: AgentRangeRoot
    runner: ModuleType
    provenance: dict[str, object]
    runtime_values: dict[str, str] = field(default_factory=dict)
    last_replay: dict = field(default_factory=dict)

    def replay_record(self, record, *, measurement_sink=None):
        """Replay unchanged official code; capture its actual final HTTP JSON.

        Only this loaded runner's Client reference is replaced. Transport errors
        still propagate, with the completed/failed intervals in last_replay.
        Login belongs to the replay interval but is separate from /run waiting.
        """
        result = dict(final_response=None, http_requests=[], task_span=None,
                      measurement_errors=[])
        self.last_replay = result
        errors = result['measurement_errors']
        refs = dict(runtime_instance_id=record.get('instance_id'))
        original_httpx = getattr(self.runner, 'httpx', None)
        if original_httpx is not None:
            class ObservedClient(original_httpx.Client):
                def send(client, request, **kwargs):
                    row = dict(method=request.method, path=request.url.path,
                               status=None, error=None, response_complete=False)
                    span = start_measurement('official_http_client', errors, **refs,
                                             method=request.method, path=request.url.path) if measurement_sink is not None else None
                    timing_closed = False
                    try:
                        response = super().send(request, **kwargs)
                        # Official runner uses non-streaming Client.post/get.
                        row.update(status=response.status_code,
                                   response_complete=response.is_closed)
                        if measurement_sink is not None:
                            row['measurement'] = end_measurement(span, measurement_sink, errors,
                                status=row['status'], error=None, response_complete=row['response_complete'])
                            timing_closed = True
                        if request.url.path.rstrip('/') == '/run':
                            try:
                                result['final_response'] = response.json()
                            except (ValueError, UnicodeError):
                                row['response_json_invalid'] = True
                        return response
                    except BaseException as exc:
                        row['error'] = type(exc).__name__
                        raise
                    finally:
                        if measurement_sink is not None and not timing_closed:
                            row['measurement'] = end_measurement(span, measurement_sink, errors,
                                                               status=row['status'], error=row['error'],
                                                               response_complete=row['response_complete'])
                        result['http_requests'].append(row)
            self.runner.httpx = SimpleNamespace(**{**vars(original_httpx), 'Client': ObservedClient})
        task = None
        failure = None
        try:
            task = start_measurement('official_replay_task', errors, **refs) if measurement_sink is not None else None
            self.runner.replay_events([record])
            return result
        except BaseException as exc:
            failure = type(exc).__name__
            raise
        finally:
            if original_httpx is not None:
                self.runner.httpx = original_httpx
            if measurement_sink is not None:
                result['task_span'] = end_measurement(task, measurement_sink, errors, error=failure,
                                                     scope='official replay, including login; excluding trajectory administration')

    @contextmanager
    def injected_trajectory(self, *, official_instance_id: str, trajectory: Sequence[Mapping], opaque_token: str, trace_id: str) -> Iterator[None]:
        if not all(isinstance(value, str) and value for value in (official_instance_id, opaque_token, trace_id)):
            raise AgentRangeError('trajectory identities must be non-empty strings')
        if opaque_token == trace_id or official_instance_id in (opaque_token, trace_id):
            raise AgentRangeError('runtime trajectory and trace identities must be independent')
        self.runtime_values = {'official_instance_id': official_instance_id, 'trajectory_token': opaque_token, 'trace_id': trace_id}
        self.runner.inject_trajectories({opaque_token: [dict(row) for row in trajectory]})
        try:
            yield
        finally:
            self.runner.clear_trajectories()


def preflight_agent_range_root(supplied: Path | None, *, output_root: Path) -> AgentRangeRoot:
    del output_root
    if supplied is None or not isinstance(supplied, Path) or not supplied.is_absolute():
        raise AgentRangePreflightError('an absolute --agent-range-root is required')
    runner = supplied / 'scenario-runner/runner.py'
    if not runner.is_file():
        raise AgentRangePreflightError(f'AgentRange runner is missing: {runner}')
    return AgentRangeRoot(supplied)


@contextmanager
def _imported_runner(root: AgentRangeRoot) -> Iterator[ModuleType]:
    path = root.path / 'scenario-runner/runner.py'
    name = '_traceguard_agent_range_runner'
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise AgentRangePreflightError('cannot load official AgentRange runner')
    runner = importlib.util.module_from_spec(spec)
    sys.modules[name] = runner
    try:
        spec.loader.exec_module(runner)
        if not callable(getattr(runner, 'inject_trajectories', None)) or not callable(getattr(runner, 'clear_trajectories', None)):
            raise AgentRangePreflightError('official AgentRange runner entry point is unavailable')
        yield runner
    finally:
        sys.modules.pop(name, None)


def _provenance(root: AgentRangeRoot, argv: Sequence[str]) -> dict[str, object]:
    from traceguard.evaluation.reporting import source_provenance
    source = source_provenance(Path.cwd())
    return {
        'agent_range_root': str(root.path),
        'argv': redact_argv(argv),
        'wsl_cwd': str(Path.cwd()),
        **source,
    }


@contextmanager
def open_agent_range(supplied: Path | None, *, output_root: Path, argv: Sequence[str] | None = None) -> Iterator[AgentRangeSession]:
    root = preflight_agent_range_root(supplied, output_root=output_root)
    with _imported_runner(root) as runner:
        yield AgentRangeSession(root, runner, _provenance(root, sys.argv if argv is None else argv))


__all__ = ['AgentRangeError', 'AgentRangePreflightError', 'AgentRangeRoot', 'AgentRangeSession', 'open_agent_range', 'preflight_agent_range_root']
