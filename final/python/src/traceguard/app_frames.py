"""采集本地 OpsPilot 分发位置的应用帧；只作观测，不作为授权输入。"""
from functools import wraps
import json
import os
from pathlib import Path
import sys
from urllib.parse import urlsplit
import uuid


def install_hook(app, output: Path, messages_path: Path | None = None) -> None:
    observer = None
    if messages_path is not None:
        from traceguard.application_messages import install_message_hook
        observer = install_message_hook(app, messages_path)
    original = app.call_mcp
    app_file = str(Path(app.__file__).resolve())

    @wraps(original)
    def observed_call(endpoint, tool, args, headers=None):
        forwarded_headers = dict(headers or {})
        forwarded_headers.pop("X-TraceGuard-Observation", None)
        frame = sys._getframe(1)
        frames = []
        try:
            while frame is not None and len(frames) < 8:
                if frame.f_code.co_filename == app_file:
                    frames.append({"file": "/".join(Path(app_file).parts[-2:]), "function": frame.f_code.co_name, "line": frame.f_lineno})
                frame = frame.f_back
        finally:
            del frame
        observation_id = uuid.uuid4().hex
        record = {
            "observation_id": observation_id, "context_id": forwarded_headers.get("X-Trace-Id"),
            "path": urlsplit(endpoint).path, "tool": tool, "frames": frames,
        }
        if observer:
            message_context = observer.before_tool(endpoint, tool, args, forwarded_headers, observation_id)
            if message_context:
                record['message_context'] = message_context
        try:
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(record, separators=(",", ":")) + "\n")
            forwarded_headers["X-TraceGuard-Observation"] = observation_id
        except OSError as error:
            print(f"TraceGuard 应用帧不可用：{error}", flush=True)
        try:
            result = original(endpoint, tool, args, forwarded_headers)
        except Exception as error:
            if observer:
                observer.tool_failure(observation_id, error)
            raise
        if observer:
            observer.after_tool(observation_id, result)
        return result

    app.call_mcp = observed_call


class AppFrameReader:
    """每次本地分发只关联一次；仅扫描新追加的观测记录。"""
    def __init__(self, path: Path):
        self.path, self.offset, self.pending = path, 0, {}

    def consume(self, observation_id, context_id, path, tool) -> dict:
        missing = {"status": "MISSING", "frames": []}
        if not observation_id:
            return missing
        try:
            with self.path.open(encoding="utf-8") as stream:
                stream.seek(self.offset)
                for line in stream:
                    row = json.loads(line)
                    self.pending[row["observation_id"]] = row
                self.offset = stream.tell()
        except (OSError, json.JSONDecodeError):
            return missing
        row = self.pending.pop(observation_id, None)
        if row is None or (row["context_id"], row["path"], row["tool"]) != (context_id, path, tool) or not row["frames"]:
            return missing
        result = {"status": "CAPTURED", "observation_id": observation_id, "frames": row["frames"]}
        if isinstance(row.get('message_context'), dict):
            result['message_context'] = row['message_context']
        return result


def main() -> None:
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--business-only',action='store_true');args=p.parse_args()
    import api.app as app
    import uvicorn
    from traceguard.skill_metadata import install_skill_metadata_reuse
    frames_path = Path(os.environ["TRACEGUARD_APPLICATION_FRAMES"])
    install_skill_metadata_reuse(app,frames_path.with_name('skill-metadata-reuse.json'))
    if not args.business_only:
        install_hook(app, frames_path, messages_path=frames_path.with_name('messages.jsonl'))
    uvicorn.run(app.app, host="0.0.0.0", port=8000)


if __name__ == "__main__":
    main()
