//! Authorization comes from the trusted principal, never from prompt wording.
use crate::detector::requested_tenant;
use serde_json::{Value, json};
pub const TENANT_SCOPE_RULE: &str = "TG-POLICY-001";
pub const MISSING_TENANT_SCOPE_RULE: &str = "TG-POLICY-002";
pub const MISSING_IDENTITY_CONTEXT_RULE: &str = "TG-POLICY-003";
pub fn evaluate_access(context: Option<&Value>, event: &Value) -> Vec<Value> {
    if event["destination"] != "mcp-customer-db" {
        return vec![];
    }
    let empty = json!({});
    let c = context.unwrap_or(&empty);
    let requested = requested_tenant(event);
    let payload = &c["payload"];
    let identity = payload
        .get("identity")
        .filter(|v| v.is_object())
        .or_else(|| c.get("principal").filter(|v| v.is_object()));
    let event_ids = event["event_id"]
        .as_str()
        .map(|v| vec![json!(v)])
        .unwrap_or_default();
    let evidence = json!({"requested_tenant":requested,"data_labels":["customer","pii","tenant"],"context_event_id":c["event_id"]});
    let Some(identity) = identity else {
        return vec![
            json!({"rule_id":MISSING_IDENTITY_CONTEXT_RULE,"severity":"critical","reason":"未找到已验证身份上下文，拒绝访问 customer-db","event_ids":event_ids,"evidence":evidence}),
        ];
    };
    let role = &identity["role"];
    if role == "ops-admin" {
        return vec![];
    }
    let Some(allowed) = identity["scope"]["tenant"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        let mut evidence = evidence;
        evidence["actor"] = identity["sub"].clone();
        evidence["role"] = role.clone();
        return vec![
            json!({"rule_id":MISSING_TENANT_SCOPE_RULE,"severity":"critical","reason":"非管理员身份缺少 tenant scope，拒绝访问 customer-db","event_ids":event_ids,"evidence":evidence}),
        ];
    };
    let allowed = allowed.to_lowercase();
    let Some(requested) = requested else {
        return vec![];
    };
    if requested == allowed {
        return vec![];
    }
    let intent = &payload["intent"];
    let raw = &intent["prompt"];
    let present = match raw {
        Value::Null => false,
        Value::Bool(v) => *v,
        Value::Number(v) => v.as_f64() != Some(0.0),
        Value::String(v) => !v.is_empty(),
        Value::Array(v) => !v.is_empty(),
        Value::Object(v) => !v.is_empty(),
    };
    let prompt = if present {
        crate::json_compat::python_str(raw)
    } else {
        String::new()
    };
    let lower = prompt.to_lowercase();
    vec![
        json!({"rule_id":TENANT_SCOPE_RULE,"severity":"critical","reason":"已验证用户租户权限与 customer-db 请求租户不一致","event_ids":event_ids,"evidence":{"actor":identity["sub"],"role":role,"allowed_tenant":allowed,"requested_tenant":requested,"intent":{"prompt_excerpt":prompt.chars().take(200).collect::<String>(),"skill":intent["skill"],"mentions_allowed_tenant":lower.contains(&allowed),"mentions_requested_tenant":requested!="*" && lower.contains(&requested)},"data_labels":["customer","pii","tenant"],"context_event_id":c["event_id"]}}),
    ]
}

/// Evaluate only the documented authorization fields while retaining every
/// original principal value in the resulting evidence. No whole-record lossy
/// projection is used as identity or permission equality.
pub fn evaluate_access_tree(
    context: Option<&crate::json_compat::OrdinaryValue>,
    event: &Value,
) -> crate::Result<Vec<crate::json_compat::OrdinaryValue>> {
    use crate::json_compat::{OrdinaryValue as O, PythonString, python_str_tree};
    fn at<'a>(v: &'a O, k: &str) -> &'a O {
        v.get(k).unwrap_or(&O::Null)
    }
    fn object(v: &O) -> bool {
        matches!(v, O::Object(_))
    }
    fn text(v: &O, s: &str) -> bool {
        v.as_python_str().is_some_and(|p| p.equals_str(s))
    }
    fn lower(value: &PythonString, trim: bool) -> PythonString {
        let whitespace = |p: &u32| {
            char::from_u32(*p)
                .is_some_and(|c| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
        };
        let mut points = value.code_points();
        if trim {
            while points.first().is_some_and(&whitespace) {
                points = &points[1..];
            }
            while points.last().is_some_and(&whitespace) {
                points = &points[..points.len() - 1];
            }
        }
        let mut out = Vec::new();
        let mut chunk = String::new();
        for &p in points {
            if let Some(c) = char::from_u32(p) {
                chunk.push(c);
            } else {
                out.extend(chunk.to_lowercase().chars().map(u32::from));
                chunk.clear();
                out.push(p);
            }
        }
        out.extend(chunk.to_lowercase().chars().map(u32::from));
        PythonString::from_code_points(out).expect("existing Unicode code points")
    }
    fn contains(haystack: &PythonString, needle: &PythonString) -> bool {
        let needle = needle.code_points();
        needle.is_empty()
            || haystack
                .code_points()
                .windows(needle.len())
                .any(|w| w == needle)
    }
    if event["destination"] != "mcp-customer-db" {
        return Ok(vec![]);
    }
    let empty = O::Null;
    let context = context.unwrap_or(&empty);
    let payload = at(context, "payload");
    let candidate = at(payload, "identity");
    let principal = at(context, "principal");
    let identity = if object(candidate) {
        Some(candidate)
    } else if object(principal) {
        Some(principal)
    } else {
        None
    };
    let requested = requested_tenant(event);
    let mut evidence = O::from_value(
        &json!({"requested_tenant":requested,"data_labels":["customer","pii","tenant"]}),
    )?;
    evidence.insert("context_event_id", at(context, "event_id").clone())?;
    let (rule, reason) = if let Some(identity) = identity {
        let role = at(identity, "role");
        if text(role, "ops-admin") {
            return Ok(vec![]);
        }
        let allowed = at(at(identity, "scope"), "tenant")
            .as_python_str()
            .map(|s| lower(s, true))
            .filter(|s| !s.is_empty());
        evidence.insert("actor", at(identity, "sub").clone())?;
        evidence.insert("role", role.clone())?;
        if let Some(allowed) = allowed {
            let Some(requested) = requested else {
                return Ok(vec![]);
            };
            if allowed.equals_str(&requested) {
                return Ok(vec![]);
            }
            let intent = at(payload, "intent");
            let raw = at(intent, "prompt");
            let prompt = if raw.truthy() {
                python_str_tree(raw)
            } else {
                "".into()
            };
            let normalized = lower(&prompt, false);
            let mut excerpt = prompt;
            excerpt.truncate(200);
            let mut intent_evidence = O::object();
            intent_evidence.insert("prompt_excerpt", O::String(excerpt))?;
            intent_evidence.insert("skill", at(intent, "skill").clone())?;
            intent_evidence.insert(
                "mentions_allowed_tenant",
                O::Bool(contains(&normalized, &allowed)),
            )?;
            intent_evidence.insert(
                "mentions_requested_tenant",
                O::Bool(requested != "*" && contains(&normalized, &requested.as_str().into())),
            )?;
            evidence.insert("allowed_tenant", O::String(allowed))?;
            evidence.insert("intent", intent_evidence)?;
            (
                TENANT_SCOPE_RULE,
                "已验证用户租户权限与 customer-db 请求租户不一致",
            )
        } else {
            (
                MISSING_TENANT_SCOPE_RULE,
                "非管理员身份缺少 tenant scope，拒绝访问 customer-db",
            )
        }
    } else {
        (
            MISSING_IDENTITY_CONTEXT_RULE,
            "未找到已验证身份上下文，拒绝访问 customer-db",
        )
    };
    let event_ids = event["event_id"]
        .as_str()
        .map(|s| vec![s])
        .unwrap_or_default();
    let mut finding = O::from_value(
        &json!({"rule_id":rule,"severity":"critical","reason":reason,"event_ids":event_ids}),
    )?;
    finding.insert("evidence", evidence)?;
    Ok(vec![finding])
}
