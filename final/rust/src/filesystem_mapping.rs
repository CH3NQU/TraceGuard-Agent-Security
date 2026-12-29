//! Frozen server-filesystem 2.0.0 projection. A Host-selected route, not a schema DSL.
use crate::{Result, json_compat, relations::Relation};
use serde_json::{Value, json};

fn keys(v: &Value, names: &[&str]) -> bool {
    v.as_object().is_some_and(|m| m.len() == names.len() && names.iter().all(|n| m.contains_key(*n)))
}

fn path(v: &Value) -> Result<String> {
    let p = v.as_str().ok_or("filesystem_path_type")?;
    let leaf = p.strip_prefix("/tg-fs/").ok_or("filesystem_path_scope")?;
    if leaf.is_empty() || leaf == "." || leaf == ".." || leaf.len() > 128
        || !leaf.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
        return Err("filesystem_path_noncanonical".into());
    }
    Ok(p.into())
}

pub fn actual(raw: &[u8]) -> Result<Vec<Relation>> {
    let b = json_compat::strict(raw)?;
    if !keys(&b, &["jsonrpc", "id", "method", "params"]) || b["jsonrpc"] != "2.0"
        || b["method"] != "tools/call" || !keys(&b["params"], &["name", "arguments"]) {
        return Err("unsupported_filesystem_envelope".into());
    }
    let a = &b["params"]["arguments"];
    match b["params"]["name"].as_str() {
        Some("read_multiple_files") if keys(a, &["paths"]) => {
            let paths = a["paths"].as_array().ok_or("filesystem_paths_type")?;
            if paths.is_empty() || paths.len() > 8 { return Err("filesystem_paths_count".into()); }
            let mut rows = Vec::new();
            for p in paths {
                let row = Relation { action: "READ_FILE_V1".into(), object: path(p)?, target: "filesystem-v1".into() };
                if rows.contains(&row) { return Err("filesystem_duplicate_path".into()); }
                rows.push(row);
            }
            Ok(rows)
        }
        Some("edit_file") if keys(a, &["path", "edits"]) || keys(a, &["path", "edits", "dryRun"]) => {
            let target = path(&a["path"])?;
            let dry = match a.get("dryRun") { None => false, Some(v) => v.as_bool().ok_or("filesystem_dryrun_type")? };
            let edits = a["edits"].as_array().ok_or("filesystem_edits_type")?;
            if edits.is_empty() || edits.len() > 8 { return Err("filesystem_edits_count".into()); }
            let mut ordered = Vec::new();
            for e in edits {
                if !keys(e, &["oldText", "newText"]) { return Err("filesystem_edit_fields".into()); }
                let old = e["oldText"].as_str().filter(|s| !s.is_empty()).ok_or("filesystem_oldtext_type")?;
                let new = e["newText"].as_str().ok_or("filesystem_newtext_type")?;
                ordered.push(json!({"oldText":old,"newText":new}));
            }
            // One indivisible ordered operation list preserves both element pairing and order.
            let object = serde_json::to_string(&json!({"edits":ordered,"dryRun":dry}))?;
            if object.len() > 4096 { return Err("filesystem_edit_size".into()); }
            Ok(vec![Relation { action: "EDIT_FILE_V1".into(), object, target }])
        }
        _ => Err("unsupported_filesystem_mapping".into()),
    }
}

pub fn check_files(calls: &[Relation]) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let root = std::fs::symlink_metadata("/tg-fs")?;
    let uid = unsafe { libc::geteuid() };
    if !root.is_dir() || root.file_type().is_symlink() || root.uid() != uid || root.mode() & 0o022 != 0 {
        return Err("filesystem_root_unsafe".into());
    }
    for c in calls {
        let p = if c.action == "READ_FILE_V1" { &c.object } else { &c.target };
        let m = std::fs::symlink_metadata(p)?;
        if !m.is_file() || m.file_type().is_symlink() || m.uid() != uid || m.nlink() != 1 {
            return Err("filesystem_file_unsafe".into());
        }
    }
    Ok(())
}
