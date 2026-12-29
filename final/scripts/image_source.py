"""Read immutable image configuration and retained local BuildKit source; never build.

Trust boundary: the caller selects the local Docker Engine. Image names, Compose
build paths and OCI self-descriptions cannot bind a source to a pinned image.
"""
import base64
from functools import lru_cache
import hashlib
import json
from pathlib import PurePosixPath
import re
import subprocess


def _docker(*args):
    result = subprocess.run(["docker", *args], capture_output=True, check=True, timeout=15)
    return result.stdout


@lru_cache(maxsize=1)
def _records():
    result = []
    for line in _docker("buildx", "history", "ls", "--format", "json").splitlines():
        row = json.loads(line)
        if row.get("status", "").lower() == "completed":
            ref = row["ref"].rsplit("/", 1)[-1]
            if not re.fullmatch(r"[a-z0-9]+", ref):
                continue
            result.append(json.loads(_docker("buildx", "history", "inspect", "--format", "json", ref)))
    return result


def read_image_source(image):
    """Return Engine facts only; absence/conflict never authorizes a local file."""
    state = {"image_id": image, "status": "INCOMPLETE", "runtime_verified": False}
    if not isinstance(image, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise ValueError('IMAGE_SOURCE_EVIDENCE_INVALID：不可变镜像ID格式错误')
    try:
        inspected = json.loads(_docker("image", "inspect", image))
    except subprocess.CalledProcessError as error:
        if b'No such image' not in (error.stderr or b''):
            raise
        return {**state, 'status': 'UNKNOWN', 'reason': 'IMAGE_NOT_PRESENT_ON_SELECTED_ENGINE'}
    if not isinstance(inspected, list) or len(inspected) != 1 or not isinstance(inspected[0], dict) or inspected[0].get("Id") != image:
        raise ValueError('IMAGE_SOURCE_IDENTITY_CONFLICT：镜像响应身份冲突')
    config = inspected[0].get("Config")
    if not isinstance(config, dict):
        raise ValueError('IMAGE_SOURCE_EVIDENCE_INVALID：镜像配置结构损坏')
    env = config.get("Env", [])
    if env is None:
        env = []
    if not isinstance(env, list) or any(not isinstance(x, str) or "=" not in x for x in env):
        raise ValueError('IMAGE_SOURCE_EVIDENCE_INVALID：镜像环境结构损坏')
    state["environment"] = dict(x.split("=", 1) for x in env)
    try:
        sources = []
        for record in _records():
            attachments = record.get("Attachments", [])
            if record.get("Status") != "completed" or not any(
                a.get("Digest") == image and a.get("Type") in {
                    "application/vnd.oci.image.index.v1+json", "application/vnd.oci.image.manifest.v1+json"
                } for a in attachments
            ):
                continue
            for attachment in attachments:
                if attachment.get("Type") != "https://slsa.dev/provenance/v1":
                    continue
                digest = attachment["Digest"]
                if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
                    continue
                provenance = json.loads(_docker("buildx", "history", "inspect", "attachment", record["Ref"], digest))
                filename = provenance["buildDefinition"]["externalParameters"]["configSource"]["path"]
                path = PurePosixPath(filename)
                if path.is_absolute() or ".." in path.parts or "\\" in filename:
                    continue
                infos = provenance["runDetails"]["metadata"]["buildkit_metadata"]["source"]["infos"]
                for info in infos:
                    if info.get("filename") != filename or info.get("language") != "Dockerfile":
                        continue
                    data = base64.b64decode(info["data"], validate=True)
                    if len(data) > 65536:
                        continue
                    text = data.decode("utf-8")
                    # Existing FROM consumer semantics support one stage only.
                    if len(re.findall(r"(?im)^\s*FROM\s+", text)) != 1:
                        continue
                    sources.append((text, {"record": record["Ref"], "attachment_digest": digest,
                        "source_sha256": hashlib.sha256(data).hexdigest(), "filename": filename,
                        "level": "LOCAL_BUILDKIT_OUTPUT_BOUND_SOURCE"}))
        if sources and len({v[1]["source_sha256"] for v in sources}) == 1:
            state.update(status="SOURCE_BOUND", dockerfile=sources[0][0], provenance=sources[0][1])
        else:
            state["reason"] = "SOURCE_MISSING_OR_CONFLICTING"
    except (OSError, subprocess.SubprocessError):
        state["reason"] = "BUILDKIT_SOURCE_UNAVAILABLE"
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise ValueError('IMAGE_SOURCE_EVIDENCE_INVALID：构建来源证据损坏') from error
    return state


def read_locked_image_source(image, snapshot, api):
    """Trusted package source export + fresh immutable image configuration, no name guess."""
    state = {'image_id': image, 'status': 'INCOMPLETE', 'runtime_verified': False}
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get('images', {}), dict):
        raise ValueError('IMAGE_SOURCE_EVIDENCE_INVALID：镜像来源结构损坏')
    entry = snapshot.get('images', {}).get(image, {})
    if not isinstance(entry, dict):
        raise ValueError('IMAGE_SOURCE_EVIDENCE_INVALID：镜像来源条目损坏')
    source = entry.get('dockerfile')
    if entry and entry.get('image_id') != image:
        raise ValueError('IMAGE_SOURCE_IDENTITY_CONFLICT：来源条目镜像身份冲突')
    bound = entry.get('status') == 'SOURCE_BOUND'
    if bound and not isinstance(entry.get('provenance'), dict):
        raise ValueError('IMAGE_SOURCE_EVIDENCE_INVALID：镜像来源证据结构损坏')
    if bound and (not isinstance(source, str) or hashlib.sha256(source.encode()).hexdigest() != entry['provenance'].get('source_sha256')):
        raise ValueError('IMAGE_SOURCE_IDENTITY_CONFLICT：已绑定来源内容或摘要冲突')
    raw = api._call('GET', '/images/'+image+'/json', allow_missing=True)
    if raw is None:
        state.update(status='UNKNOWN', reason='IMAGE_NOT_PRESENT_ON_SELECTED_ENGINE')
        return state
    actual = json.loads(raw)
    if not isinstance(actual, dict) or actual.get('Id') != image:
        raise ValueError('IMAGE_SOURCE_IDENTITY_CONFLICT：镜像响应身份冲突')
    if not isinstance(actual.get('Config'), dict):
        raise ValueError('IMAGE_SOURCE_EVIDENCE_INVALID：镜像配置结构损坏')
    env = actual.get('Config', {}).get('Env', [])
    if env is None:
        env = []
    if not isinstance(env, list) or any(not isinstance(x, str) or '=' not in x for x in env):
        raise ValueError('IMAGE_SOURCE_EVIDENCE_INVALID：镜像环境结构损坏')
    state['environment'] = dict(x.split('=', 1) for x in env)
    if bound:
        state.update(status='SOURCE_BOUND', dockerfile=source, provenance=entry['provenance'])
    else:
        state['reason'] = 'SOURCE_MISSING_OR_CONFLICTING_IN_EXPLICIT_EXPORT'
    return state
