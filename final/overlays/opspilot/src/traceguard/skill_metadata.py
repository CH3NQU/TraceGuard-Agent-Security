"""Reuse only pure public frontmatter parsing; the original loader reads every file.

No body/path/stat result, credential, permission or routing decision is cached.
The key is the current parser input's SHA256, never a filesystem freshness hint.
"""
from collections import OrderedDict
from copy import deepcopy
from functools import update_wrapper
import atexit
import hashlib
import json
import os
from pathlib import Path
from threading import Lock
from types import FunctionType


class _MetadataYaml:
    def __init__(self, original):
        self.original = original
        self.cache = OrderedDict()
        self.lock = Lock()
        self.metrics = dict(calls=0, hits=0, parses=0, bypass=0, errors=0)

    def __getattr__(self, name):
        return getattr(self.original, name)

    def safe_load(self, text):
        with self.lock:
            self.metrics['calls'] += 1
        key = None
        if type(text) is str and len(text) <= 65536:
            try:
                key = hashlib.sha256(text.encode('utf-8')).digest()
            except UnicodeError:
                pass
        if key is not None:
            with self.lock:
                entry = self.cache.pop(key, None)
                if entry is not None:
                    self.cache[key] = entry
                    self.metrics['hits'] += 1
            if entry is not None:
                return deepcopy(entry)
        with self.lock:
            self.metrics['parses'] += 1
        try:
            meta = self.original.safe_load(text)
        except BaseException:
            with self.lock:
                self.metrics['errors'] += 1
            raise
        if key is not None and self._public_descriptor(meta):
            # Never return the stored object, including on its first use.
            stored = deepcopy(meta)
            with self.lock:
                self.cache[key] = stored
                self.cache.move_to_end(key)
                while len(self.cache) > 32:
                    self.cache.popitem(last=False)
        else:
            with self.lock:
                self.metrics['bypass'] += 1
        return meta

    @staticmethod
    def _public_descriptor(meta):
        if type(meta) is not dict or not set(meta) <= {'name', 'description', 'allowed-tools'}:
            return False
        if any(type(meta[k]) is not str or len(meta[k]) > 8192 for k in ('name', 'description') if k in meta):
            return False
        tools = meta.get('allowed-tools', [])
        if type(tools) is not list or len(tools) > 128 or any(type(v) is not str or len(v) > 256 for v in tools):
            return False
        # Same existing redaction policy: changed/private descriptors bypass reuse.
        from traceguard.application_messages import redact_message
        try:
            if redact_message(meta)[1]:
                return False
            return len(json.dumps(meta, ensure_ascii=False).encode('utf-8')) <= 16384
        except (ValueError, TypeError, RecursionError, OverflowError):
            # Reuse eligibility must not add a new failure to the original loader.
            return False

    def finish(self, output):
        if output is None:
            return
        try:
            with self.lock:
                record = dict(self.metrics, entries=len(self.cache), max_entries=32,
                              current_input_sha256=[k.hex() for k in self.cache],
                              source_read_policy='original load_skill bytecode reads each call',
                              body_cached=False, original_yaml_mutated=False)
            Path(output).write_text(json.dumps(record, sort_keys=True) + '\n')
        except OSError:
            pass  # Shutdown-only diagnostic metadata is not a published task reference.


def install_skill_metadata_reuse(app, output=None):
    if os.environ.get('TRACEGUARD_SKILL_METADATA_REUSE', '0') != '1':
        return None
    original = getattr(app, 'load_skill', None)
    if not isinstance(original, FunctionType) or original.__module__ != 'skills.loader':
        return None
    yaml_module = original.__globals__.get('yaml')
    if yaml_module is None:
        return None
    proxy = _MetadataYaml(yaml_module)
    namespace = dict(original.__globals__, yaml=proxy)
    replacement = FunctionType(original.__code__, namespace, original.__name__,
                               original.__defaults__, original.__closure__)
    update_wrapper(replacement, original)
    replacement.__kwdefaults__ = original.__kwdefaults__
    app.load_skill = replacement
    atexit.register(proxy.finish, output)
    return proxy
