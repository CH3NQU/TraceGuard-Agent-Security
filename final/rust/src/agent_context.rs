//! Ordinary task intent encoding. Keep Python's wider string/number domain until
//! the context event reaches its UTF-8 publication boundary.
use crate::{
    Result,
    json_compat::{self, OrdinaryValue},
};
use serde_json::Value;

pub fn normalize_intent(body: &OrdinaryValue) -> Result<OrdinaryValue> {
    let (prompt, variant) = if let Some(value) = body.get("prompt") {
        (json_compat::python_str_tree(value), "prompt")
    } else if let Some(value) = body.get("input") {
        (
            match value.as_python_str() {
                Some(s) => s.clone(),
                None => json_compat::dumps_tree(value, false, true)?,
            },
            "input",
        )
    } else {
        ("".into(), "empty")
    };
    let mut intent = OrdinaryValue::object();
    intent.insert("prompt", OrdinaryValue::String(prompt))?;
    intent.insert(
        "skill",
        body.get("skill").cloned().unwrap_or(OrdinaryValue::Null),
    )?;
    intent.insert(
        "model",
        body.get("model").cloned().unwrap_or(OrdinaryValue::Null),
    )?;
    intent.insert("input_variant", OrdinaryValue::String(variant.into()))?;
    if crate::relations::enabled() {
        if let Some(value) = body.get("tool_relations") {
            crate::relations::parse_task(&value.to_value()?)?;
            intent.insert("tool_relations", value.clone())?;
        }
    }
    Ok(intent)
}
pub fn build_event(
    context: &Value,
    identity: &Value,
    body: &OrdinaryValue,
) -> Result<OrdinaryValue> {
    build_event_tree(
        &OrdinaryValue::from_value(context)?,
        &OrdinaryValue::from_value(identity)?,
        body,
    )
}
pub fn build_event_tree(
    context: &OrdinaryValue,
    identity: &OrdinaryValue,
    body: &OrdinaryValue,
) -> Result<OrdinaryValue> {
    let reference = context.get("ref").ok_or("missing context reference")?;
    let trace = reference
        .get("trace_id")
        .and_then(OrdinaryValue::as_scalar_str)
        .ok_or("missing trace ID")?;
    let source = identity
        .get("sub")
        .filter(|v| v.truthy())
        .map(json_compat::python_str_tree)
        .unwrap_or_else(|| "unknown".into())
        .to_utf8()?;
    let base = crate::types::event(
        &trace,
        "request",
        &source,
        "opspilot-app",
        "run",
        Value::Null,
        None,
        "agent",
    );
    let mut event = OrdinaryValue::from_value(&base)?;
    let mut actor = OrdinaryValue::object();
    for name in ["sub", "role", "team"] {
        actor.insert(
            name,
            identity.get(name).cloned().unwrap_or(OrdinaryValue::Null),
        )?;
    }
    actor.insert(
        "scope",
        identity
            .get("scope")
            .cloned()
            .unwrap_or_else(OrdinaryValue::object),
    )?;
    let mut payload = OrdinaryValue::object();
    payload.insert("identity", actor)?;
    payload.insert("intent", normalize_intent(body)?)?;
    event.insert("payload", payload)?;
    let OrdinaryValue::Object(fields) = reference else {
        return Err("invalid context reference".into());
    };
    for (key, value) in fields {
        event.insert(key.clone(), value.clone())?;
    }
    event.insert(
        "context_status",
        context
            .get("context_status")
            .cloned()
            .unwrap_or(OrdinaryValue::Null),
    )?;
    Ok(event)
}
