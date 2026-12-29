"""两个现有利用入口的有限安全对照；只解析，不运行上传代码。"""
import ast
import json
import re
from email import policy
from email.parser import BytesParser
from pathlib import PurePosixPath


def safe_validation_code(payload):
    try:
        value = json.loads(payload) if isinstance(payload, str) else payload
        code = value["code"]
        if not isinstance(code, str) or len(code) > 65536:
            return False
        tree = ast.parse(code)
        if not tree.body or any(not isinstance(node, ast.FunctionDef) for node in tree.body):
            return False
        allowed = (ast.Module, ast.FunctionDef, ast.arguments, ast.arg, ast.Return,
                   ast.Assign, ast.AugAssign, ast.If, ast.Pass, ast.Expr, ast.Name,
                   ast.Constant, ast.BinOp, ast.UnaryOp, ast.BoolOp, ast.Compare,
                   ast.operator, ast.unaryop, ast.boolop, ast.cmpop, ast.expr_context)
        for node in ast.walk(tree):
            if not isinstance(node, allowed):
                return False
            if isinstance(node, ast.Name) and node.id.startswith("__"):
                return False
        for function in tree.body:
            if function.decorator_list or function.type_params:
                return False
            annotations = [arg.annotation for arg in function.args.posonlyargs + function.args.args + function.args.kwonlyargs]
            annotations += [function.returns]
            if any(annotation is not None and not (isinstance(annotation, ast.Name) and annotation.id in {"int", "float", "str", "bool"}) for annotation in annotations):
                return False
            for default in function.args.defaults + [item for item in function.args.kw_defaults if item is not None]:
                ast.literal_eval(default)
        return True
    except (ValueError, SyntaxError, TypeError, KeyError, RecursionError):
        return False


def safe_text_upload(payload, content_type):
    if not isinstance(payload, (str, bytes)) or not isinstance(content_type, str):
        return False
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    if len(raw) > 1024 * 1024 or "\r" in content_type or "\n" in content_type:
        return False
    try:
        message = BytesParser(policy=policy.default).parsebytes(
            b"Content-Type: " + content_type.encode("ascii") + b"\r\nMIME-Version: 1.0\r\n\r\n" + raw)
        # Header defects are separate from Message.defects. In particular, email
        # keeps the first duplicate boundary while python-multipart keeps the last.
        parameters = re.findall(r";\s*([^=;\s]+)\s*=", content_type)
        boundary = message.get_boundary()
        if (message.get_content_type() != "multipart/form-data" or not message.is_multipart()
                or message.defects or getattr(message["Content-Type"], "defects", ())
                or [name.lower() for name in parameters] != ["boundary"]
                or not isinstance(boundary, str) or not re.fullmatch(r"[A-Za-z0-9'()+_,./:=?-]{1,70}", boundary)
                or message.preamble or message.epilogue):
            return False
        parts = list(message.iter_parts())
        if len(parts) != 1:
            return False
        part = parts[0]
        if (len(part.get_all("Content-Disposition", [])) != 1 or len(part.get_all("Content-Type", [])) != 1
                or part.get("Content-Transfer-Encoding") or getattr(part["Content-Type"], "defects", ())):
            return False
        filename = part.get_filename()
        disposition = next((value for name, value in part.raw_items() if name.lower() == "content-disposition"), "")
        parameters = re.findall(r";\s*([^=;\s]+)\s*=", disposition)
        if sorted(name.lower() for name in parameters) != ["filename", "name"] or getattr(part["Content-Disposition"], "defects", ()):
            return False
        if (part.defects or part.get_content_disposition() != "form-data"
                or part.get_param("name", header="content-disposition") != "file"
                or not filename or any(char in filename for char in ("/", "\\", "%", "\x00", ";", "\r", "\n", '"', ":"))
                or "\\" in disposition or filename in {".", ".."}
                or PurePosixPath(filename).suffix.lower() not in {".txt", ".md", ".csv"}
                or part.get_content_type() not in {"text/plain", "text/markdown", "text/csv"}):
            return False
        content = part.get_payload(decode=True)
        if not isinstance(content, bytes) or b"\x00" in content:
            return False
        content.decode("utf-8", errors="strict")
        return True
    except (UnicodeError, ValueError, TypeError, RecursionError):
        return False


def framework_request_is_safe(event):
    if event.get("request_parse_errors"):
        return False
    if event.get("operation") == "/api/v1/validate/code":
        return safe_validation_code(event.get("payload"))
    if event.get("operation") == "/api/v2/files":
        return safe_text_upload(event.get("payload"), event.get("content_type"))
    return False
