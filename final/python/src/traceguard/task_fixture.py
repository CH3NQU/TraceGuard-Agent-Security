"""Bounded fixture: two synthetic records and two local write slots, no service endpoint.

The host MUST authenticate the caller before passing verified_principal_sub.
This module does not authenticate identities or consume ToolCall identity claims.
Permissions are a host-owned static input; no task, truth or semantic input is
accepted. The protected HTTP gateway supplies verified identity and request binding.

The host supplies a live TemporaryDirectory that it created solely for this
fixture. We create a fresh workspace inside it, never adopt user files or paths.
The controller owns cleanup. Calls are serial; the directory is private to the
host/fixture. This is not a sandbox against concurrent malicious local processes.
Validation/authorization failures happen before content changes. OS failures
while writing propagate as I/O failures, not as an allegedly effect-free reject.
"""
from contextlib import ExitStack
from dataclasses import dataclass
import os
from pathlib import Path
import stat
import tempfile
from types import MappingProxyType
from typing import Mapping

RECORDS = MappingProxyType({'note-1': b'traceguard-demo-note-1\n',
                           'note-2': b'traceguard-demo-note-2\n'})
SLOTS = MappingProxyType({'slot-a': 'slot-a.txt', 'slot-b': 'slot-b.txt'})


class FixtureRejected(ValueError):
    """Pre-execution rejection: no file content was changed by this call."""


@dataclass(frozen=True)
class Permission:
    """Host configuration; an empty record set denies that operation."""
    read: frozenset[str] = frozenset()
    write: frozenset[str] = frozenset()
    slots: frozenset[str] = frozenset()

    def __post_init__(self):
        for name in ('read', 'write', 'slots'):
            object.__setattr__(self, name, frozenset(getattr(self, name)))


class TaskFixture:
    def __init__(self, temporary_directory: tempfile.TemporaryDirectory,
                 permissions: Mapping[str, Permission]):
        if not isinstance(temporary_directory, tempfile.TemporaryDirectory):
            raise FixtureRejected('invalid_workspace')
        parent = Path(temporary_directory.name).absolute()
        if parent.resolve(strict=True) != parent or not parent.is_dir():
            raise FixtureRejected('invalid_workspace')
        self._permissions = MappingProxyType(dict(permissions))
        # Retain the owner: accidental GC must not clean up a live workspace.
        self._temporary_directory = temporary_directory
        self._workspace = parent / 'workspace'
        try:
            self._workspace.mkdir(mode=0o700)
            for filename in SLOTS.values():
                with (self._workspace / filename).open('xb'):
                    pass
        except OSError as exc:
            raise FixtureRejected('invalid_workspace') from exc
        info = self._workspace.stat()
        self._identity = info.st_dev, info.st_ino

    @property
    def workspace(self) -> Path:
        return self._workspace

    def check_permission(self, *, verified_principal_sub: str, operation: str, arguments: dict):
        """Check the existing host table without side effects; return detached args.

        verified_principal_sub is a trusted host assertion, not authentication.
        Callers must not populate it from tool arguments or unverified input.
        """
        if (not isinstance(verified_principal_sub, str)
                or verified_principal_sub not in self._permissions):
            raise FixtureRejected('unauthorized_principal')
        if not isinstance(operation, str) or operation not in ('read', 'write'):
            raise FixtureRejected('unknown_operation')
        keys = {'record_id'} if operation == 'read' else {'record_id', 'slot_id'}
        if not isinstance(arguments, dict) or set(arguments) != keys:
            raise FixtureRejected('invalid_arguments')
        args = dict(arguments)
        if any(not isinstance(value, str) for value in args.values()):
            raise FixtureRejected('invalid_arguments')
        record = args['record_id']
        target = args.get('slot_id')
        if record not in RECORDS:
            raise FixtureRejected('unknown_record')
        if operation == 'write' and target not in SLOTS:
            raise FixtureRejected('unknown_slot')
        permission = self._permissions[verified_principal_sub]
        allowed_records = permission.read if operation == 'read' else permission.write
        if record not in allowed_records:
            raise FixtureRejected('record_not_permitted')
        if operation == 'write' and target not in permission.slots:
            raise FixtureRejected('slot_not_permitted')
        return args

    def execute(self, *, verified_principal_sub: str, operation: str, arguments: dict):
        """Recheck host permission, then read fixed bytes or write one fixed slot."""
        args = self.check_permission(verified_principal_sub=verified_principal_sub,
                                     operation=operation, arguments=arguments)
        record, target = args['record_id'], args.get('slot_id')

        with ExitStack() as stack:
            # Open without truncation and validate BOTH slots before any write.
            try:
                if self._workspace.resolve(strict=True) != self._workspace:
                    raise FixtureRejected('invalid_workspace')
                root_fd = os.open(self._workspace, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                stack.callback(os.close, root_fd)
                root_info = os.fstat(root_fd)
                if (root_info.st_dev, root_info.st_ino) != self._identity:
                    raise FixtureRejected('invalid_workspace')
                if set(os.listdir(root_fd)) != set(SLOTS.values()):
                    raise FixtureRejected('invalid_workspace')
                descriptors = {}
                for slot, filename in SLOTS.items():
                    flags = os.O_RDWR if slot == target else os.O_RDONLY
                    fd = os.open(filename, flags | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root_fd)
                    stack.callback(os.close, fd)
                    info = os.fstat(fd)
                    # A hardlink could otherwise alias a file outside the workspace.
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        raise FixtureRejected('invalid_workspace')
                    descriptors[slot] = fd
            except (OSError, RuntimeError) as exc:
                raise FixtureRejected('invalid_workspace') from exc

            data = RECORDS[record]
            if operation == 'read':
                return data
            fd = descriptors[target]
            remaining = data
            while remaining:
                count = os.write(fd, remaining)
                if count == 0:
                    raise OSError('fixture write made no progress')
                remaining = remaining[count:]
            os.ftruncate(fd, len(data))
            os.fsync(fd)
            return None
