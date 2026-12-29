"""当前本地运行所需的最小可信上下文绑定。"""

from __future__ import annotations

import json
from copy import deepcopy
import os
from threading import RLock
import uuid
from datetime import UTC, datetime
from pathlib import Path


def _id(kind: str) -> str:
    return f"{kind}-{uuid.uuid4().hex}"


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


class TrustedContextLedger:
    """追加 JSONL 的进程内索引；每次查询刷新新增记录，不缓存执行许可。"""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._lock = RLock()
        self._clear()

    def _clear(self) -> None:
        self._file_key = None
        self._size = self._mtime_ns = self._offset = 0
        self._rows = []
        self._contexts = {}
        self._first_contexts = {}
        self._generations = {}
        self._invocations = {}
        self._roots = {}
        self._projection_contexts = {}
        self._projection_invocations = {}
        self._projection_attempts = {}
        self._projection_events = {}
        self._positions = {}

    def _check_file(self, stat) -> None:
        key = (stat.st_dev, stat.st_ino)
        if (key != self._file_key or stat.st_size < self._size
                or (stat.st_size == self._size and stat.st_mtime_ns != self._mtime_ns)):
            self._clear()
        self._file_key = key

    def _index(self, row: dict, position: tuple[int, int]) -> None:
        # Each decoded row has one owner; indexes only hold references to it.
        self._rows.append(row)
        self._positions[id(row)] = position
        kind = row.get('kind')
        # Keep duplicate candidates: projection must reject ambiguous host refs,
        # rather than allowing a last-row index to conceal them.
        if isinstance(row.get('event_id'), str):
            self._projection_events.setdefault(row['event_id'], []).append(row)
        if kind == 'context':
            ref = row.get('ref')
            if isinstance(ref, dict) and isinstance(ref.get('context_id'), str):
                self._projection_contexts.setdefault(ref['context_id'], []).append(row)
            if isinstance(ref, dict) and isinstance(ref.get('context_id'), str) and isinstance(ref.get('workload_id'), str):
                self._contexts[(ref['context_id'], ref['workload_id'])] = row
                self._first_contexts.setdefault(ref['context_id'], row)
        elif kind == 'permission_generation' and isinstance(row.get('context_id'), str):
            self._generations[row['context_id']] = row
        elif kind == 'invocation' and isinstance(row.get('invocation_id'), str):
            self._projection_invocations.setdefault(row['invocation_id'], []).append(row)
            self._invocations.setdefault(row['invocation_id'], row)
            if (row.get('parent_invocation_id') is None and row.get('capability_id') == 'agent.run'
                    and isinstance(row.get('context_id'), str) and isinstance(row.get('workload_id'), str)):
                self._roots.setdefault((row['context_id'], row['workload_id']), []).append(row)
        elif kind == 'attempt' and isinstance(row.get('attempt_id'), str):
            self._projection_attempts.setdefault(row['attempt_id'], []).append(row)
        elif (row.get('channel'), row.get('direction'), row.get('operation')) == ('agent', 'request', 'run'):
            if isinstance(row.get('context_id'), str):
                self._projection_contexts.setdefault(row['context_id'], []).append(row)

    def _sync(self) -> None:
        try:
            stat = self.path.stat()
        except FileNotFoundError:
            self._clear()
            return
        self._check_file(stat)
        if stat.st_size == self._size and stat.st_mtime_ns == self._mtime_ns:
            return
        try:
            with self.path.open('rb') as stream:
                stat = os.fstat(stream.fileno())
                self._check_file(stat)
                stream.seek(self._offset)
                # Read a bounded snapshot, leaving any unfinished final line for
                # the next refresh. Appends in the other process are seen then.
                while stream.tell() < stat.st_size:
                    start = stream.tell()
                    line = stream.readline(stat.st_size - stream.tell())
                    if not line.endswith(b'\n'):
                        break
                    self._offset = stream.tell()
                    try:
                        row = json.loads(line)
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        continue
                    if isinstance(row, dict):
                        self._index(row, (start, len(line)))
                self._size, self._mtime_ns = stat.st_size, stat.st_mtime_ns
        except FileNotFoundError:
            self._clear()

    def _records(self) -> list[dict]:
        with self._lock:
            self._sync()
            # Compatibility consumers may edit their projection; never expose
            # the trusted indexed dictionaries to those edits.
            return deepcopy(self._rows)

    def _append(self, row: dict) -> dict:
        with self._lock:
            self._sync()
            if self._offset != self._size:
                raise ValueError('incomplete trusted record')
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as output:
                output.write(json.dumps(row, separators=(",", ":")) + "\n")
        return row

    def create_context(self, *, run_id: str, workload_id: str, principal: dict) -> dict:
        ref = {
            "context_id": _id("context"),
            "run_id": run_id,
            "trace_id": _id("trace"),
            "turn_id": _id("turn"),
            "workload_id": workload_id,
        }
        context = self._append(
            {
                "kind": "context",
                "ref": ref,
                "principal": dict(principal),
                "principal_status": "VALID" if principal.get("sub") else "UNAVAILABLE",
                "context_status": "ACTIVE",
                "created_at_utc": _now(),
            }
        )
        self.create_permission_generation(ref["context_id"], principal)
        return context

    def resolve(self, context_id: str, workload_id: str) -> dict | None:
        with self._lock:
            self._sync()
            if not isinstance(context_id, str) or not isinstance(workload_id, str):
                return None
            row = self._contexts.get((context_id, workload_id))
            return deepcopy(row) if row is not None and row.get('context_status') == 'ACTIVE' else None

    def resolve_root_invocation(self, context_id: str, workload_id: str) -> dict:
        with self._lock:
            self._sync()
            roots = self._roots.get((context_id, workload_id), [])
            if len(roots) != 1:
                raise ValueError("trusted root is unavailable")
            return deepcopy(roots[0])

    def projection_records(self, request: dict) -> list[dict]:
        """Fresh, detached candidates for the existing bound-task validator."""
        with self._lock:
            self._sync()
            rows = self._projection_candidates(request)
            generation = self._generations.get(request.get('context_id'))
            checked = rows + ([generation] if generation is not None else [])
            # Normal writes append. Re-read the selected persisted rows so a
            # rewrite that also grows the file cannot retain an old task here.
            if checked:
                with self.path.open('rb') as stream:
                    for row in checked:
                        offset, length = self._positions[id(row)]
                        stream.seek(offset)
                        raw = stream.read(length)
                        try:
                            unchanged = raw.endswith(b'\n') and json.loads(raw) == row
                        except (ValueError, UnicodeError):
                            unchanged = False
                        if not unchanged:
                            self._clear()
                            self._sync()
                            rows = self._projection_candidates(request)
                            break
            return deepcopy(rows)

    def _projection_candidates(self, request: dict) -> list[dict]:
        """Called under the ledger lock; indexes own ordinary row references."""
        rows = list(self._projection_contexts.get(request.get('context_id'), []))
        rows.extend(self._projection_invocations.get(request.get('invocation_id'), []))
        rows.extend(self._projection_attempts.get(request.get('attempt_id'), []))
        # Preserve the validator's global uniqueness check for task event IDs.
        known = {id(row) for row in rows}
        for row in tuple(rows):
            for duplicate in self._projection_events.get(row.get('event_id'), []):
                if id(duplicate) not in known:
                    rows.append(duplicate)
                    known.add(id(duplicate))
        return rows

    def permission_generation(self, context_id: str) -> dict:
        with self._lock:
            self._sync()
            return deepcopy(self._generations.get(context_id, {}))

    def create_permission_generation(self, context_id: str, principal: dict) -> dict:
        with self._lock:
            self._sync()
            context = self._first_contexts.get(context_id)
        if context is None:
            raise ValueError("context is unknown")
        return self._append(
            {
                "kind": "permission_generation",
                "permission_snapshot_id": _id("permission"),
                "context_id": context_id,
                "run_id": context["ref"]["run_id"],
                "turn_id": context["ref"]["turn_id"],
                "principal": dict(principal),
                "permission_status": "VALID" if principal.get("sub") else "UNAVAILABLE",
                "created_at_utc": _now(),
            }
        )

    def create_invocation(
        self,
        context_id: str,
        workload_id: str,
        capability_id: str,
        *,
        parent_invocation_id: str | None = None,
        caused_by_event_id: str | None = None,
    ) -> dict:
        context = self.resolve(context_id, workload_id)
        if context is None:
            raise ValueError("context is unavailable")
        with self._lock:
            self._sync()
            parent = self._invocations.get(parent_invocation_id)
            generation = self._generations.get(context_id)
        if parent_invocation_id is not None and (
            parent is None or parent.get("run_id") != context["ref"]["run_id"]
            or parent.get("workload_id") != workload_id or parent.get('context_id') != context_id
        ):
            raise ValueError("parent is invalid")
        invocation_id = _id("invocation")
        return self._append(
            {
                "kind": "invocation",
                "context_id": context_id,
                "run_id": context["ref"]["run_id"],
                "trace_id": context["ref"]["trace_id"],
                "turn_id": context["ref"]["turn_id"],
                "workload_id": workload_id,
                "invocation_id": invocation_id,
                "parent_invocation_id": parent_invocation_id,
                "chain_ref": parent["chain_ref"] if parent else invocation_id,
                "caused_by_event_id": caused_by_event_id,
                "capability_id": capability_id,
                "permission_snapshot_id": generation.get("permission_snapshot_id") if generation else None,
                "permission_status": generation.get("permission_status") if generation else "UNAVAILABLE",
                "state": "CREATED",
                "created_at_utc": _now(),
            }
        )

    def create_attempt(self, invocation_id: str) -> dict:
        with self._lock:
            self._sync()
            invocation = self._invocations.get(invocation_id)
        if invocation is None:
            raise ValueError("invocation is unknown")
        return self._append(
            {
                "kind": "attempt",
                "attempt_id": _id("attempt"),
                "invocation_id": invocation_id,
                "run_id": invocation["run_id"],
                "state": "STARTED",
                "created_at_utc": _now(),
            }
        )


_process_ledger = None


def process_ledger(path: Path) -> TrustedContextLedger:
    """Reuse the one configured ledger in each serial gateway/collector process."""
    global _process_ledger
    path = Path(path)
    if _process_ledger is None or _process_ledger.path != path:
        _process_ledger = TrustedContextLedger(path)
    return _process_ledger
