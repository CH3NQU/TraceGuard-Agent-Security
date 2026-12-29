"""Small, order-aware Python source analysis; never imports scanned code.

Supports lexical simple assignments and explicit base64/builtins imports. It is
not a Python interpreter: control flow, closures and reflection remain partial.
"""
import ast
from collections import Counter
from dataclasses import dataclass
from itertools import islice
import os
from pathlib import Path
import stat

MAX_SOURCE_BYTES = 1048576
MAX_SCRIPT_FILES = 64
MAX_SCRIPT_BYTES = 4 * MAX_SOURCE_BYTES


def read_source(path: Path, root: Path, limit=MAX_SOURCE_BYTES) -> str:
    resolved = path.resolve()
    if not resolved.is_relative_to(root.resolve()):
        raise ValueError(f"Static source escapes root: {path}")
    # O_NONBLOCK prevents a special file from hanging before fstat can reject it.
    descriptor = os.open(resolved, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError(f"Static source must be a regular file: {path}")
        if before.st_size > limit:
            raise ValueError(f"Static source byte limit exceeded ({limit}): {path}")
        with os.fdopen(descriptor, "rb", closefd=False) as source:
            data = source.read(limit + 1)
        after = os.fstat(descriptor)
        if len(data) > limit:
            raise ValueError(f"Static source byte limit exceeded ({limit}): {path}")
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError(f"Static source changed during read: {path}")
    finally:
        os.close(descriptor)
    return data.decode("utf-8")


@dataclass(frozen=True)
class _Binding:
    kind: str
    source: ast.AST | None = None
    hops: int = 0


_UNKNOWN = _Binding("unknown")
_BUILTINS = {name: _Binding("executor") for name in ("exec", "eval")}


def _writes(statements):
    """Collect lexical writes without letting a child scope pollute its parent."""
    names = []

    def visit(node):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.append(node.name)
            return
        if isinstance(node, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names.extend(alias.asname or alias.name.split(".")[0] for alias in node.names)
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            names.append(node.id)
        if isinstance(node, ast.ExceptHandler) and node.name:
            names.append(node.name)
        for child in ast.iter_child_nodes(node):
            visit(child)
    for statement in statements:
        visit(statement)
    return names


def analyze_python(tree, path, source):
    flows, dynamic, issues = [], [], []
    module_writes = Counter(_writes(tree.body))
    lines = source.splitlines()

    def location(node):
        prefix = lines[node.lineno - 1].encode("utf-8")[:node.col_offset].decode("utf-8")
        return {"path": path, "line": node.lineno, "column": len(prefix) + 1}

    def issue(node, reason):
        row = {**location(node), "reason": reason}
        if row not in issues:
            issues.append(row)

    def value(node, env):
        if isinstance(node, ast.Name):
            return env.get(node.id, _UNKNOWN)
        if isinstance(node, ast.Attribute):
            base = value(node.value, env)
            if base.kind == "base64_module" and node.attr == "b64decode":
                return _Binding("decoder")
            if base.kind == "builtins_module" and node.attr in {"exec", "eval"}:
                return _Binding("executor")
        if isinstance(node, ast.Call):
            if value(node.func, env).kind == "decoder":
                return _Binding("decoded", node)
            if isinstance(node.func, ast.Attribute) and node.func.attr == "decode":
                return value(node.func.value, env)
        return _UNKNOWN

    def expressions(node, env, scope, uncertain):
        if isinstance(node, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            issue(node, "EXPRESSION_SCOPE_NOT_TRACKED")
            return
        if isinstance(node, ast.NamedExpr):
            issue(node, "EXPRESSION_BINDING_NOT_TRACKED")
            for name in _writes([node]):
                env[name] = _UNKNOWN
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in {"getattr", "globals", "locals", "__import__"}:
                issue(node, "REFLECTION_NOT_TRACKED")
            if value(node.func, env).kind == "executor" and node.args:
                dynamic.append({**location(node), "scope": scope})
                origin = value(node.args[0], env)
                if origin.kind == "decoded":
                    flows.append({"source": location(origin.source), "sink": location(node),
                                  "scope": scope, "confidence": "POSSIBLE" if uncertain else "STATIC_LINK"})
        for child in ast.iter_child_nodes(node):
            expressions(child, env, scope, uncertain)

    def assign(target, binding, env):
        if isinstance(target, ast.Name):
            env[target.id] = binding
        else:
            if isinstance(target, ast.Subscript):
                issue(target, "SUBSCRIPT_BINDING_NOT_TRACKED")
            if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
                env[target.value.id] = _UNKNOWN
                issue(target, "ATTRIBUTE_BINDING_NOT_TRACKED")
            for name in _writes([target]):
                env[name] = _UNKNOWN

    def block(statements, env, scope="<module>", uncertain=False):
        for node in statements:
            issue_count, flow_count = len(issues), len(flows)
            if isinstance(node, ast.Import):
                for alias in node.names:
                    env[alias.asname or alias.name.split(".")[0]] = _Binding(
                        {"base64": "base64_module", "builtins": "builtins_module"}.get(alias.name, "unknown"))
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    kind = "unknown"
                    if not node.level and node.module == "base64" and alias.name == "b64decode":
                        kind = "decoder"
                    if not node.level and node.module == "builtins" and alias.name in {"exec", "eval"}:
                        kind = "executor"
                    if alias.name == "*":
                        issue(node, "STAR_IMPORT_NOT_TRACKED")
                        env.update({name: _UNKNOWN for name in env})
                    else:
                        env[alias.asname or alias.name] = _Binding(kind)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                if node.value is not None:
                    expressions(node.value, env, scope, uncertain)
                    binding = value(node.value, env)
                    if binding.kind == "unknown" and any(
                        isinstance(child, ast.Name) and env.get(child.id, _UNKNOWN).kind == "decoded"
                        for child in ast.walk(node.value)
                    ):
                        issue(node, "VALUE_TRANSFORM_NOT_TRACKED")
                    if isinstance(node.value, ast.Name) and binding.kind == "decoded":
                        if binding.hops >= 1:
                            issue(node, "PROPAGATION_LIMIT")
                            binding = _UNKNOWN
                        else:
                            binding = _Binding("decoded", binding.source, binding.hops + 1)
                    for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                        assign(target, binding, env)
            elif isinstance(node, (ast.AugAssign, ast.Delete)):
                expressions(node, env, scope, uncertain)
                for name in _writes([node]):
                    env[name] = _UNKNOWN
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # Defaults/decorators run in the enclosing lexical scope.
                for expr in [*node.decorator_list, *node.args.defaults, *filter(None, node.args.kw_defaults)]:
                    expressions(expr, env, scope, uncertain)
                local = set(_writes(node.body))
                local.update(arg.arg for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs])
                local.update(arg.arg for arg in (node.args.vararg, node.args.kwarg) if arg)
                inherited = dict(_BUILTINS)
                for name, binding in env.items():
                    if name in local:
                        continue
                    if scope == "<module>" and module_writes[name] <= 1:
                        inherited[name] = binding
                    elif binding.kind != "unknown":
                        inherited[name] = _UNKNOWN
                        # Only report an unsupported capture if this function reads it.
                        if any(isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load) and child.id == name
                               for child in ast.walk(node)):
                            issue(node, "CLOSURE_NOT_TRACKED" if scope != "<module>" else "GLOBAL_BINDING_UNCERTAIN")
                inherited.update({name: _UNKNOWN for name in local})
                block(node.body, inherited, scope + "." + node.name, uncertain)
                env[node.name] = _UNKNOWN
            elif isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.TryStar, ast.With, ast.AsyncWith, ast.Match)):
                issue(node, "CONTROL_FLOW_NOT_TRACKED")
                # Inspect each syntactic branch only as possible, then invalidate writes.
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.expr):
                        expressions(child, dict(env), scope, True)
                for field in ("body", "orelse", "finalbody"):
                    block(getattr(node, field, []), dict(env), scope, True)
                for handler in getattr(node, "handlers", []):
                    block(handler.body, dict(env), scope, True)
                for case in getattr(node, "cases", []):
                    block(case.body, dict(env), scope, True)
                for name in _writes([node]):
                    env[name] = _UNKNOWN
            elif isinstance(node, (ast.Global, ast.Nonlocal, ast.ClassDef)):
                issue(node, "SCOPE_NOT_TRACKED")
                for name in getattr(node, "names", _writes([node])):
                    env[name] = _UNKNOWN
            else:
                expressions(node, env, scope, uncertain)
            if len(issues) > issue_count:
                # An unsupported statement cannot leave a stale definite binding.
                # Keep earlier links and dynamic sinks; later links are possible.
                uncertain = True
                for flow in flows[flow_count:]:
                    flow["confidence"] = "POSSIBLE"
    block(tree.body, dict(_BUILTINS))
    return flows, dynamic, issues


def analyze_scripts(skill_root):
    flows, dynamic, issues = [], [], []
    paths = sorted(islice((skill_root / "scripts").rglob("*.py"), MAX_SCRIPT_FILES + 1))
    if len(paths) > MAX_SCRIPT_FILES:
        raise ValueError(f"Static script file limit exceeded ({MAX_SCRIPT_FILES}): {skill_root}")
    consumed = 0
    for path in paths[:MAX_SCRIPT_FILES]:
        relative = str(path.relative_to(skill_root))
        source = read_source(path, skill_root, min(MAX_SOURCE_BYTES, MAX_SCRIPT_BYTES - consumed))
        consumed += len(source.encode("utf-8"))
        try:
            tree = ast.parse(source, filename=str(path))
            linked, sinks, partial = analyze_python(tree, relative, source)
        except (SyntaxError, ValueError, RecursionError) as error:
            issues.append({"path": relative, "reason": type(error).__name__, "line": getattr(error, "lineno", None)})
            continue
        flows.extend(linked)
        dynamic.extend(sinks)
        issues.extend(partial)
    return {"status": "INCOMPLETE" if issues else "COMPLETE", "scope": "narrow_python_bindings",
            "flows": flows, "dynamic_execution_locations": dynamic, "issues": issues,
            "limits": {"file_bytes": MAX_SOURCE_BYTES, "files": MAX_SCRIPT_FILES, "total_bytes": MAX_SCRIPT_BYTES}}
