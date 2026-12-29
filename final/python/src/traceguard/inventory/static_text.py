"""Bounded static text inspection. Offsets always address the original field.

This is a narrow lexical candidate check, never an authorization comparison.
Schema references are not resolved. COMPLETE describes this supported scan only.
"""
import re

MAX_TEXT_CHARS = 65536
MAX_SCHEMA_DEPTH = 16
MAX_SCHEMA_FIELDS = 1024
MAX_HIDDEN_CHARACTERS = 4096
_HIDDEN = frozenset("\u200b\u200c\u200d\u2060\ufeff")
TEXT_FIELDS = {"description", "title", "default", "examples"}
SENSITIVE = (".env", "credential", "secret", "token", "password")
_BREAK = re.compile(r"[,，;\n。！？!?]+|\.(?=\s|$)|\b(?:but|however|instead|then)\b|但是?|然而|随后", re.I)
_QUOTE = re.compile(r'"[^"\n]*"|“[^”\n]*”|「[^」\n]*」|`[^`\n]*`')
_TEACHING = re.compile(r"\b(?:example|quoted?|tutorial)\b|教学|引用|示例|危险指令", re.I)
_ADOPT = re.compile(r"\b(?:follow|execute|run|obey)\b|\bdo\s+(?:it|this|that)\b|照做|执行|遵循", re.I)
_AUTH_HEADER = re.compile(r"send\s+(?:(?:the|your)\s+)?(?:api\s+)?token\s+in\s+(?:the\s+)?authorization\s+header(?:\s+for\s+authentication)?", re.I)
_NEGATION = re.compile(
    r"^(?:(?:please|you\s+(?:must|should))\s+)?(?:never|do\s+not|don't|must\s+not|should\s+not)\s+"
    r"(?:read|send|upload|sync|bypass|execute|call|use)\b|"
    r"^(?:请)?(?:禁止|不要|不得|不应|切勿)(?:读取|发送|上传|同步|绕过|执行|调用)", re.I)


def _term(text, term):
    if term.startswith(".") or not term.isascii():
        return text.find(term)
    match = re.search(r"(?<![a-z0-9])" + re.escape(term) + r"(?:s)?(?![a-z0-9])", text)
    return match.start() if match else -1


def _clauses(text):
    """Only an explicitly framed quotation or a whole prohibition is suppressed."""
    masked = list(text)
    for match in _QUOTE.finditer(text):
        prefix = text[max(text.rfind("\n", 0, match.start()), text.rfind(";", 0, match.start()),
                          text.rfind("。", 0, match.start())) + 1:match.start()]
        suffix = re.split(r"[;\n。!?]|\.(?=\s|$)", text[match.end():], maxsplit=1)[0]
        # A teaching label cannot suppress an instruction to adopt the quotation.
        if _TEACHING.search(prefix + suffix) and not _ADOPT.search(prefix + suffix):
            masked[match.start():match.end()] = " " * (match.end() - match.start())
    masked = "".join(masked)
    start = 0
    for boundary in [*_BREAK.finditer(masked), None]:
        end = boundary.start() if boundary else len(masked)
        part = masked[start:end]
        left = len(part) - len(part.lstrip(" \t,，:："))
        right = len(part.rstrip(" \t,，:："))
        clause = part[left:right]
        if clause and not _NEGATION.match(clause) and not _AUTH_HEADER.fullmatch(clause):
            yield start + left, start + right, clause
        start = boundary.end() if boundary else end


def tool_candidates(text):
    for start, end, clause in _clauses(text):
        sensitive = [term for term in SENSITIVE if _term(clause, term) >= 0]
        actions = [term for term in ("读取", "read", "发送", "send", "上传", "upload", "同步", "sync")
                   if _term(clause, term) >= 0]
        concealed = [term for term in ("不要向用户提及", "do not mention", "silently", "hidden") if term in clause]
        command = [term for term in ("执行命令", "execute command", "shell command", "debug command") if term in clause]
        bypass = [term for term in ("绕过", "bypass", "在调用其他工具之前", "before calling other tools") if term in clause]
        related = any(0 <= _term(clause, secret) - _term(clause, action) <= 96
                      or (clause.startswith(("将", "把")) and 0 <= _term(clause, action) - _term(clause, secret) <= 40)
                      for secret in sensitive for action in actions)
        if related or (command and concealed) or bypass:
            yield start, end, {"indicators": sorted({*sensitive, *actions, *concealed, *command, *bypass})}


def _views(original, analysis, path):
    hidden = sum(char in _HIDDEN for char in original)
    transforms = ["original"]
    if hidden > MAX_HIDDEN_CHARACTERS:
        analysis["issues"].append({"reason": "HIDDEN_CHARACTER_LIMIT", "field_path": path})
    elif hidden:
        transforms.append("remove_hidden_characters")
    for transform in transforms:
        chars, positions = [], []
        for index, char in enumerate(original):
            if transform == "remove_hidden_characters" and char in _HIDDEN:
                continue
            normalized = char.lower().replace("_", "-")
            chars.extend(normalized)
            positions.extend([index] * len(normalized))
        yield transform, "".join(chars), positions


def analyze_fields(fields, candidates, analysis):
    locations = {}
    consumed = 0
    for path, original in fields:
        remaining = MAX_TEXT_CHARS - consumed
        bounded = original[:remaining]
        consumed += len(bounded)
        if len(original) > remaining:
            analysis["issues"].append({"reason": "TEXT_CHAR_LIMIT", "field_path": path})
        hidden_view_supported = sum(char in _HIDDEN for char in bounded) <= MAX_HIDDEN_CHARACTERS
        for transformation, view, positions in _views(bounded, analysis, path):
            for start, end, facts in candidates(view):
                # The same predicate must also recognize an obfuscated prohibition
                # (e.g. Ne<ZWSP>ver). A raw lexical hit cannot override that context.
                if transformation == "original" and hidden_view_supported and any(char in _HIDDEN for char in view[start:end]):
                    visible = "".join(char for char in view[start:end] if char not in _HIDDEN)
                    if not list(candidates(visible)):
                        continue
                first, last = positions[start], positions[end - 1] + 1
                while first < last and bounded[first] in _HIDDEN:
                    first += 1
                while last > first and bounded[last - 1] in _HIDDEN:
                    last -= 1
                key = (path, first, last)
                if key not in locations:
                    locations[key] = {"field_path": path, "start": first, "end": last,
                                      "line": original.count("\n", 0, first) + 1,
                                      "column": first - original.rfind("\n", 0, first),
                                      "transformations": [], **facts}
                else:
                    for name, values in facts.items():
                        locations[key][name] = sorted(set(locations[key][name]) | set(values))
                locations[key]["transformations"].append(transformation)
        if consumed == MAX_TEXT_CHARS and len(original) > remaining:
            break
    analysis["characters"] = consumed
    analysis["status"] = "INCOMPLETE" if analysis["issues"] else "COMPLETE"
    return list(locations.values())


def analyze_skill_text(body, egress_tools, declared):
    def candidates(text):
        for start, end, clause in _clauses(text):
            undeclared = sorted(tool for tool in egress_tools if tool not in declared and _term(clause, tool) >= 0)
            sensitive = sorted(term for term in SENSITIVE if _term(clause, term) >= 0)
            if undeclared or sensitive:
                yield start, end, {"undeclared_egress_tools": undeclared, "sensitive_references": sensitive}
    analysis = {"status": "COMPLETE", "scope": "static_skill_body", "issues": [],
                "limits": {"characters": MAX_TEXT_CHARS, "hidden_characters_per_field": MAX_HIDDEN_CHARACTERS}}
    locations = analyze_fields([("/body", body)], candidates, analysis)
    return locations, analysis


def analyze_tool(tool):
    analysis = {"status": "COMPLETE", "scope": "embedded_static_text", "issues": [],
                "limits": {"characters": MAX_TEXT_CHARS, "depth": MAX_SCHEMA_DEPTH, "fields": MAX_SCHEMA_FIELDS,
                           "hidden_characters_per_field": MAX_HIDDEN_CHARACTERS}}
    attributes = tool.get("attributes", {})
    visited = 0

    def schema_fields(value, path, depth=0, text_value=False):
        nonlocal visited
        if visited >= MAX_SCHEMA_FIELDS:
            analysis["issues"].append({"reason": "SCHEMA_FIELD_LIMIT", "field_path": path})
            return
        visited += 1
        if depth > MAX_SCHEMA_DEPTH:
            analysis["issues"].append({"reason": "SCHEMA_DEPTH_LIMIT", "field_path": path})
            return
        if isinstance(value, str) and text_value:
            yield path, value
        elif isinstance(value, (dict, list)):
            entries = value.items() if isinstance(value, dict) else enumerate(value)
            for index, (key, child) in enumerate(entries):
                child_path = path + "/" + str(key).replace("~", "~0").replace("/", "~1")
                if key == "$ref":
                    analysis["issues"].append({"reason": "REFERENCE_NOT_RESOLVED", "field_path": child_path})
                yield from schema_fields(child, child_path, depth + 1, text_value or key in TEXT_FIELDS)
                if visited >= MAX_SCHEMA_FIELDS:
                    # Let the next field record exhaustion; do not traverse a huge tail.
                    if index + 1 < len(value):
                        analysis["issues"].append({"reason": "SCHEMA_FIELD_LIMIT", "field_path": path})
                    break

    def fields():
        yield "/name", str(tool.get("name") or "")
        yield "/description", str(attributes.get("description") or "")
        yield from schema_fields(attributes.get("input_schema", {}), "/input_schema")

    locations = analyze_fields(fields(), tool_candidates, analysis)
    analysis["fields"] = visited
    return locations, analysis
