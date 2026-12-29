'''本地评测文件的辅助函数。'''

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
import json
from pathlib import Path

from traceguard.evaluation.generalization import read_appended_jsonl


class ArtifactError(ValueError):
    pass


@dataclass(frozen=True)
class PreparedTruth:
    path: Path
    prepared_at_utc: str


def canonical_json_bytes(value: Mapping[str, object]) -> bytes:
    if not isinstance(value, Mapping):
        raise ArtifactError('canonical JSON value must be an object')
    try:
        return (json.dumps(dict(value), ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()
    except (TypeError, ValueError) as error:
        raise ArtifactError(f'cannot serialize JSON artifact: {error}') from error


def read_jsonl_objects(path: Path) -> list[dict]:
    try:
        return read_appended_jsonl(path, 0)
    except (OSError, UnicodeError, ValueError, RuntimeError) as error:
        raise ArtifactError(f'invalid JSONL artifact {path}: {error}') from error


def prepare_truth_manifest(manifest: Mapping[str, object], store: Path) -> PreparedTruth:
    from traceguard.evaluation.manifests import validate_truth_manifest

    value = validate_truth_manifest(manifest)
    prepared_at_utc = datetime.now(UTC).isoformat().replace('+00:00', 'Z')
    path = store / value['truth_manifest_id'] / value['manifest_version'] / 'truth-manifest.json'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical_json_bytes(value))
    return PreparedTruth(path, prepared_at_utc)


def load_prepared_truth(truth: PreparedTruth) -> dict:
    if not isinstance(truth, PreparedTruth):
        raise ArtifactError('prepared truth reference is required')
    try:
        value = json.loads(truth.path.read_text(encoding='utf-8'))
    except (OSError, UnicodeError, ValueError) as error:
        raise ArtifactError(f'cannot read truth manifest: {truth.path}') from error
    if not isinstance(value, dict):
        raise ArtifactError('truth manifest must be an object')
    return value


def redact_argv(argv: Sequence[str]) -> list[str]:
    names = {'token', 'secret', 'password', 'api-key', 'apikey', 'api_key', 'access-token', 'client-secret', 'authorization'}
    output = []
    redact_next = False
    for argument in argv:
        if redact_next:
            output.append('<redacted>')
            redact_next = False
            continue
        key, separator, _ = argument.partition('=')
        normalized = key.rstrip(':').lstrip('-').lower()
        if argument.lower().startswith('authorization:') and argument.strip().lower() != 'authorization:':
            output.append('Authorization: <redacted>')
        elif normalized in names:
            output.append(key + '=<redacted>' if separator else argument)
            redact_next = not separator
        else:
            output.append(argument)
    return output


__all__ = ['ArtifactError', 'PreparedTruth', 'canonical_json_bytes', 'load_prepared_truth', 'prepare_truth_manifest', 'read_jsonl_objects', 'redact_argv']
