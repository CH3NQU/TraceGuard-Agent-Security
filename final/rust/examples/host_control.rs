//! Offline trusted Host test control. Never imported or invoked by the Agent adapter.
use traceguard_core::{Result,ledger::Ledger};
use serde_json::Value;
use std::{io::Read,path::PathBuf};
fn main()->Result<()> {
 let mut input=String::new();std::io::stdin().read_to_string(&mut input)?;
 let cmd:Value=serde_json::from_str(&input)?;
 let mut ledger=Ledger::new(PathBuf::from(cmd["ledger"].as_str().ok_or("ledger")?));
 let cid=cmd["context_id"].as_str().ok_or("context_id")?;
 let c=ledger.resolve(cid,"opspilot-app")?.ok_or("context")?;
 match cmd["op"].as_str(){
  Some("permission")=>{ledger.create_permission_generation(cid,cmd["principal"].clone())?;},
  Some("expire")=>{let mut c=c;c["context_status"]=Value::String("REVOKED".into());ledger.append(c)?;},
  Some("duplicate_source")=>{
   let rows:Vec<Value>=std::fs::read_to_string(&ledger.path)?.lines().map(serde_json::from_str).collect::<std::result::Result<_,_>>()?;
   let row=rows.into_iter().find(|r|r["context_id"]==cid&&r["channel"]=="agent").ok_or("source")?;ledger.append(row)?;
  },
  Some("strip_marker")=>{let mut c=c;c.as_object_mut().ok_or("context_object")?.remove("tool_relation_binding");ledger.append(c)?;},
  Some("foreign")=>{
   let c=ledger.create_context("foreign-run","foreign-workload",c["principal"].clone())?;
   let id=c["ref"]["context_id"].as_str().ok_or("foreign_id")?;ledger.create_invocation(id,"foreign-workload","agent.run",None,None)?;println!("{id}");
  },
  _=>return Err("unsupported Host control".into())
 }; Ok(())
}
