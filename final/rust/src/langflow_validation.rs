//! Finite safe controls for the two Langflow exploit endpoints. Never executes code.
use rustpython_parser::{Parse, ast};
use serde_json::Value;
use std::collections::HashMap;
fn expression(e: &ast::Expr) -> bool {
    match e {
        ast::Expr::Name(n) => !n.id.as_str().starts_with("__"),
        ast::Expr::Constant(_) => true,
        ast::Expr::BinOp(n) => expression(&n.left) && expression(&n.right),
        ast::Expr::UnaryOp(n) => expression(&n.operand),
        ast::Expr::BoolOp(n) => n.values.iter().all(expression),
        ast::Expr::Compare(n) => expression(&n.left) && n.comparators.iter().all(expression),
        _ => false,
    }
}
fn annotation(a: Option<&ast::Expr>) -> bool {
    a.is_none_or(
        |e| matches!(e,ast::Expr::Name(n) if matches!(n.id.as_str(),"int"|"float"|"str"|"bool")),
    )
}
fn literal(e: &ast::Expr) -> bool {
    match e {
        ast::Expr::Constant(_) => true,
        ast::Expr::UnaryOp(n) if matches!(n.op, ast::UnaryOp::UAdd | ast::UnaryOp::USub) => {
            matches!(n.operand.as_ref(),ast::Expr::Constant(v) if matches!(v.value,ast::Constant::Int(_)|ast::Constant::Float(_)|ast::Constant::Complex{..}))
        }
        ast::Expr::BinOp(n) if matches!(n.op, ast::Operator::Add | ast::Operator::Sub) => {
            let real = match n.left.as_ref() {
                ast::Expr::Constant(v) => {
                    matches!(v.value, ast::Constant::Int(_) | ast::Constant::Float(_))
                }
                ast::Expr::UnaryOp(v)
                    if matches!(v.op, ast::UnaryOp::UAdd | ast::UnaryOp::USub) =>
                {
                    matches!(v.operand.as_ref(),ast::Expr::Constant(c) if matches!(c.value,ast::Constant::Int(_)|ast::Constant::Float(_)))
                }
                _ => false,
            };
            real && matches!(n.right.as_ref(),ast::Expr::Constant(v) if matches!(v.value,ast::Constant::Complex{..}))
        }
        _ => false,
    }
}
fn function(f: &ast::StmtFunctionDef, top: bool) -> bool {
    // Every decorator is walked by Python's whitelist, and top-level decorators
    // are independently prohibited. Nested harmless names retain K semantics.
    if !f.decorator_list.iter().all(expression) || !f.type_params.is_empty() {
        return false;
    }
    let args = &f.args;
    for a in args
        .posonlyargs
        .iter()
        .chain(&args.args)
        .chain(&args.kwonlyargs)
    {
        if !a.def.annotation.as_deref().is_none_or(expression)
            || !a.default.as_deref().is_none_or(expression)
        {
            return false;
        }
        if top
            && (!annotation(a.def.annotation.as_deref())
                || !a.default.as_deref().is_none_or(literal))
        {
            return false;
        }
    }
    for a in [args.vararg.as_deref(), args.kwarg.as_deref()]
        .into_iter()
        .flatten()
    {
        if !a.annotation.as_deref().is_none_or(expression) {
            return false;
        }
    }
    if !f.returns.as_deref().is_none_or(expression)
        || (top && (!f.decorator_list.is_empty() || !annotation(f.returns.as_deref())))
    {
        return false;
    }
    f.body.iter().all(statement)
}
fn statement(s: &ast::Stmt) -> bool {
    match s {
        ast::Stmt::FunctionDef(f) => function(f, false),
        ast::Stmt::Return(n) => n.value.as_deref().is_none_or(expression),
        ast::Stmt::Assign(n) => n.targets.iter().all(expression) && expression(&n.value),
        ast::Stmt::AugAssign(n) => expression(&n.target) && expression(&n.value),
        ast::Stmt::If(n) => {
            expression(&n.test) && n.body.iter().all(statement) && n.orelse.iter().all(statement)
        }
        ast::Stmt::Pass(_) => true,
        ast::Stmt::Expr(n) => expression(&n.value),
        _ => false,
    }
}
pub fn safe_validation_code(payload: &Value) -> bool {
    let decoded;
    let value = if let Some(text) = payload.as_str() {
        decoded = match crate::json_compat::ordinary(text.as_bytes()) {
            Ok(v) => v,
            Err(_) => return false,
        };
        &decoded
    } else {
        payload
    };
    let Some(code) = value["code"]
        .as_str()
        .filter(|s| s.chars().count() <= 65536)
    else {
        return false;
    };
    let Ok(tree) = ast::Suite::parse(code, "<validation>") else {
        return false;
    };
    !tree.is_empty()
        && tree
            .iter()
            .all(|s| matches!(s,ast::Stmt::FunctionDef(f) if function(f,true)))
}
fn token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c))
}
/// Strict MIME parameter parsing: each name occurs exactly once; quoted values
/// retain delimiters so ambiguous headers cannot become a safe control.
fn mime(value: &str) -> Option<(String, HashMap<String, String>)> {
    let mut fields = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    for (i, c) in value.char_indices() {
        if c == '"' {
            quoted = !quoted
        } else if c == ';' && !quoted {
            fields.push(value[start..i].trim());
            start = i + 1;
        }
        if matches!(c, '\r' | '\n' | '\\' | '\0') {
            return None;
        }
    }
    if quoted {
        return None;
    }
    fields.push(value[start..].trim());
    let base = fields.first()?.to_ascii_lowercase();
    if base.is_empty() {
        return None;
    }
    let mut params = HashMap::new();
    for field in &fields[1..] {
        let (key, raw) = field.split_once('=')?;
        let key = key.trim().to_ascii_lowercase();
        if !token(&key) {
            return None;
        }
        let raw = raw.trim();
        let parsed = if raw.starts_with('"') {
            raw.strip_prefix('"')?.strip_suffix('"')?.to_owned()
        } else {
            if !token(raw) {
                return None;
            }
            raw.to_owned()
        };
        if parsed.contains('"') || params.insert(key, parsed).is_some() {
            return None;
        }
    }
    Some((base, params))
}
pub fn safe_text_upload(payload: &Value, content_type: &Value) -> bool {
    let (Some(raw), Some(ct)) = (payload.as_str(), content_type.as_str()) else {
        return false;
    };
    if raw.len() > 1024 * 1024 || !ct.is_ascii() {
        return false;
    }
    let Some((base, params)) = mime(ct) else {
        return false;
    };
    if base != "multipart/form-data" || params.len() != 1 {
        return false;
    }
    let Some(boundary) = params.get("boundary") else {
        return false;
    };
    if boundary.is_empty()
        || boundary.len() > 70
        || !boundary
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"'()+_,./:=?-".contains(&b))
    {
        return false;
    }
    let opening = format!("--{boundary}");
    let Some(rest) = raw.strip_prefix(&opening) else {
        return false;
    };
    let (rest, nl) = if let Some(s) = rest.strip_prefix("\r\n") {
        (s, "\r\n")
    } else if let Some(s) = rest.strip_prefix('\n') {
        (s, "\n")
    } else {
        return false;
    };
    let closing = format!("{nl}--{boundary}--");
    let Some((part, epilogue)) = rest.split_once(&closing) else {
        return false;
    };
    if !epilogue.is_empty() && epilogue != nl {
        return false;
    }
    let separator = format!("{nl}{nl}");
    let Some((headers, content)) = part.split_once(&separator) else {
        return false;
    };
    // A second delimiter means an additional field, including embedded nested parts.
    if part.contains(&format!("{nl}--{boundary}{nl}")) {
        return false;
    }
    let mut parsed: HashMap<String, Vec<String>> = HashMap::new();
    let mut last: Option<String> = None;
    for line in headers.split(nl) {
        if line.starts_with([' ', '\t']) {
            let Some(key) = last.as_ref() else {
                return false;
            };
            let Some(value) = parsed.get_mut(key).and_then(|v| v.last_mut()) else {
                return false;
            };
            value.push(' ');
            value.push_str(line.trim());
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            return false;
        };
        if !token(key) {
            return false;
        }
        let key = key.to_ascii_lowercase();
        parsed
            .entry(key.clone())
            .or_default()
            .push(value.trim().into());
        last = Some(key);
    }
    let Some(dispositions) = parsed.get("content-disposition").filter(|v| v.len() == 1) else {
        return false;
    };
    let Some(types) = parsed.get("content-type").filter(|v| v.len() == 1) else {
        return false;
    };
    if parsed.contains_key("content-transfer-encoding") {
        return false;
    }
    let Some((disposition, parameters)) = mime(&dispositions[0]) else {
        return false;
    };
    if disposition != "form-data"
        || parameters.len() != 2
        || parameters.get("name").map(String::as_str) != Some("file")
    {
        return false;
    }
    let Some(filename) = parameters.get("filename") else {
        return false;
    };
    if filename.is_empty()
        || matches!(filename.as_str(), "." | "..")
        || filename.chars().any(|c| "/\\%\0;\r\n\":".contains(c))
    {
        return false;
    }
    let Some((_, extension)) = filename.rsplit_once('.') else {
        return false;
    };
    if !matches!(
        extension.to_ascii_lowercase().as_str(),
        "txt" | "md" | "csv"
    ) {
        return false;
    }
    let Some((content_type, _)) = mime(&types[0]) else {
        return false;
    };
    if !matches!(
        content_type.as_str(),
        "text/plain" | "text/markdown" | "text/csv"
    ) {
        return false;
    }
    !content.contains('\0')
}
pub fn framework_request_is_safe(event: &Value) -> bool {
    let errors = &event["request_parse_errors"];
    let has_errors = match errors {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Array(v) => !v.is_empty(),
        Value::Object(v) => !v.is_empty(),
        Value::String(v) => !v.is_empty(),
        Value::Number(v) => v.as_f64() != Some(0.0),
    };
    if has_errors {
        return false;
    }
    match event["operation"].as_str() {
        Some("/api/v1/validate/code") => safe_validation_code(&event["payload"]),
        Some("/api/v2/files") => safe_text_upload(&event["payload"], &event["content_type"]),
        _ => false,
    }
}
