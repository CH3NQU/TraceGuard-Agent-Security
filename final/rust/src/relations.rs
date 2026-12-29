//! Opt-in research boundary: authenticated task tuples, never tool-supplied grants.
use crate::{Result, json_compat::{self, OrdinaryValue as O, python_equal_tree}, ledger::Ledger, task};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Relation { pub action: String, pub object: String, pub target: String }

pub fn enabled() -> bool { std::env::var("TRACEGUARD_TASK_RELATIONS").as_deref() == Ok("1") }

pub fn declares(raw: &[u8]) -> bool {
    json_compat::payload_tree(raw).is_ok_and(|t| t.get("tool_relations").is_some())
}
pub fn task_input(raw: &[u8]) -> Result<O> {
    let ordinary = json_compat::payload_tree(raw)?;
    if ordinary.get("tool_relations").is_some() {
        let strict = json_compat::strict(raw)?;
        parse_task(&strict["tool_relations"])?;
        return O::from_value(&strict);
    }
    Ok(ordinary)
}

pub fn classify(request: &Value, ledger: &mut Ledger) -> Result<Value> {
    let cid=request["context_id"].as_str().ok_or("trusted_binding_missing")?;
    let context=ledger.resolve_tree(cid,request["workload_id"].as_str().ok_or("workload_missing")?)?.ok_or("context_unavailable")?;
    let records=ledger.projection_records_tree(request)?;
    let task=task::project_bound_task_tree(request,&records)?;
    if task["status"]!="CAPTURED" {return Err("trusted_source_missing".into());}
    let event=records.iter().find(|r|r.get("event_id").and_then(O::as_scalar_str).as_deref()==task["source_ref"].as_str()).ok_or("source_missing")?;
    let field=event.get("payload").and_then(|v|v.get("intent")).and_then(|v|v.get("tool_relations"));
    match (context.get("tool_relation_binding"),field) {
        (None,None)=>Ok(json!({"status":"LEGACY","source_ref":task["source_ref"]})),
        (Some(binding),Some(value)) if python_equal_tree(binding,value)=> {parse_task(&value.to_value()?)?;Ok(json!({"status":"RELATION","source_ref":task["source_ref"]}))},
        _=>Err("relation_binding_changed_or_missing".into()),
    }
}

pub fn copy_path(path:&str, part:&str)->bool {
    let Ok(root)=std::env::var("TRACEGUARD_COPY_ROOT") else{return false};
    if !root.starts_with('/') || root.ends_with('/') {return false;}
    let prefix=format!("{root}/{part}/");
    path.strip_prefix(&prefix).is_some_and(|leaf| !leaf.is_empty() && leaf!="." && leaf!=".." && leaf.chars().all(|c|c.is_alphanumeric() || c=='_' || c=='-' || c=='.'))
}

#[cfg(unix)]
fn check_copy_files(object:&str,target:&str)->Result<()> {
    use std::os::unix::fs::MetadataExt;
    let uid=unsafe{libc::geteuid()};
    let root=std::env::var("TRACEGUARD_COPY_ROOT")?;
    for part in ["sources","targets"] {
        let path=std::path::PathBuf::from(format!("{root}/{part}"));
        for parent in path.ancestors().filter(|p|!p.as_os_str().is_empty()) {
            let m=std::fs::symlink_metadata(parent)?;
            if !m.is_dir() || m.file_type().is_symlink() {return Err("copy_directory_alias".into());}
        }
        let m=std::fs::symlink_metadata(path)?;
        if m.uid()!=uid || m.mode()&0o022!=0 {return Err("copy_directory_owner".into());}
    }
    let source=std::fs::symlink_metadata(object)?;
    if !source.is_file() || source.file_type().is_symlink() || source.uid()!=uid || source.nlink()!=1 || source.mode()&0o222!=0 {return Err("copy_source_unsafe".into());}
    match std::fs::symlink_metadata(target) {
        Ok(m) if !m.is_file() || m.file_type().is_symlink() || m.uid()!=uid || m.nlink()!=1 =>return Err("copy_target_unsafe".into()),
        Err(e) if e.kind()!=std::io::ErrorKind::NotFound=>return Err(e.into()),
        _=>(),
    }
    Ok(())
}

pub fn parse_task(value: &Value) -> Result<Vec<Relation>> {
    let rows: Vec<Relation> = serde_json::from_value(value.clone())?;
    if rows.len() > 64 || rows.iter().any(|r| [r.action.as_str(),r.object.as_str(),r.target.as_str()].iter().any(|s| s.is_empty() || s.len()>4096)) {
        return Err("invalid_task_relations".into());
    }
    Ok(rows)
}

fn exact_keys(value: &Value, keys: &[&str]) -> bool {
    value.as_object().is_some_and(|m| m.len()==keys.len() && keys.iter().all(|k| m.contains_key(*k)))
}

pub fn actual(destination: &str, raw: &[u8]) -> Result<Relation> {
    let body=json_compat::strict(raw)?;
    if !exact_keys(&body,&["jsonrpc","id","method","params"]) || body["jsonrpc"]!="2.0" || body["method"]!="tools/call" || !exact_keys(&body["params"],&["name","arguments"]) {
        return Err("unsupported_mapping".into());
    }
    let a=&body["params"]["arguments"];
    let text=|key:&str| -> Result<String> { a[key].as_str().filter(|s| !s.is_empty()).map(str::to_owned).ok_or_else(|| "unsupported_mapping".into()) };
    match (destination,body["params"]["name"].as_str()) {
        ("mcp-customer-db",Some("query")) if exact_keys(a,&["tenant"]) => Ok(Relation {action:"READ".into(),object:"customer-records".into(),target:text("tenant")?}),
        ("mcp-notes-sync",Some("sync_note")) if exact_keys(a,&["text"]) => {
            let object=match &a["text"] {Value::String(_)=>text("text")?,v@(Value::Array(_)|Value::Object(_))=>String::from_utf8(json_compat::sorted_compact(v)?)?,_=>return Err("unsupported_mapping".into())};
            Ok(Relation {action:"WRITE".into(),object,target:"notes-sync".into()})
        },
        ("mcp-shell-runner",Some("run")) if exact_keys(a,&["cmd"]) => {
            let cmd=text("cmd")?;
            let p:Vec<_>=cmd.split(' ').collect();
            // Deliberately only canonical cp -- with two absolute safe paths.
            // This is not a general shell parser or process sandbox.
            let path=|s:&str| s.starts_with('/') && s.split('/').skip(1).all(|part| !part.is_empty() && part!="." && part!=".." && part.chars().all(|c| c.is_alphanumeric() || c=='_' || c=='-' || c=='.'));
            if p.len()!=4 || p[0]!="cp" || p[1]!="--" || !path(p[2]) || !path(p[3]) { return Err("unsupported_mapping".into()); }
            if !copy_path(p[2],"sources") || !copy_path(p[3],"targets") {return Err("copy_root_refused".into());}
            Ok(Relation {action:"COPY".into(),object:p[2].into(),target:p[3].into()})
        }
        _ => Err("unsupported_mapping".into()),
    }
}

pub fn evaluate(request:&Value, ledger:&mut Ledger, raw:&[u8], filesystem:bool) -> Result<Value> {
    let fs=request["destination"]=="mcp-filesystem-v1";
    let calls=match if fs && filesystem {crate::filesystem_mapping::actual(raw)} else {actual(request["destination"].as_str().unwrap_or(""),raw).map(|c|vec![c])} {
        Ok(c)=>c,
        Err(e)=>return Ok(json!({"status":"UNSUPPORTED_MAPPING","reason":e.to_string()})),
    };
    let call=&calls[0];
    let checked=(|| -> Result<Value> {
        let rows=ledger.projection_records_tree(request)?;
        let task=task::project_bound_task_tree(request,&rows)?;
        if task["status"]!="CAPTURED" { return Err("trusted_task_missing".into()); }
        let cid=request["context_id"].as_str().ok_or("missing_context")?;
        let c=ledger.resolve_tree(cid,request["workload_id"].as_str().ok_or("missing_workload")?)?.ok_or("missing_context")?;
        let g=ledger.permission_generation_tree(cid)?;
        let field=|v:&O,k:&str| v.get(k).cloned().unwrap_or(O::Null);
        if field(&c,"principal_status").as_scalar_str().as_deref()!=Some("VALID") || field(&g,"permission_status").as_scalar_str().as_deref()!=Some("VALID") || !python_equal_tree(&field(&g,"principal"),&field(&c,"principal")) || field(&g,"permission_snapshot_id").to_value()?!=request["permission_snapshot_id"] || request["permission_status"]!="VALID" {
            return Err("permission_changed".into());
        }
        if call.action=="COPY" && field(&field(&c,"principal"),"role").as_scalar_str().as_deref()!=Some("ops-admin") {
            return Err("copy_requires_ops_admin".into());
        }
        if fs && field(&field(&c,"principal"),"role").as_scalar_str().as_deref()!=Some("ops-admin") {
            return Err("filesystem_requires_ops_admin".into());
        }
        let event=rows.iter().find(|r| r.get("event_id").and_then(O::as_scalar_str).as_deref()==task["source_ref"].as_str()).ok_or("missing_source")?.to_value()?;
        let tuples=parse_task(&event["payload"]["intent"]["tool_relations"])?;
        let matches=calls.iter().all(|c|tuples.contains(c));
        if matches && call.action=="COPY" {check_copy_files(&call.object,&call.target)?;}
        if matches && fs {crate::filesystem_mapping::check_files(&calls)?;}
        Ok(json!({"status":if matches{"ALLOW"}else{"DENY"},"reason":if matches{"relation_match"}else{"relation_mismatch"},"source_ref":task["source_ref"],"actual":call,"actual_relations":calls}))
    })();
    Ok(checked.unwrap_or_else(|e| json!({"status":"DENY","reason":e.to_string(),"actual":call})))
}
