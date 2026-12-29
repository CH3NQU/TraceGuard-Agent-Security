use serde_json::json;
use traceguard_core::{json_compat::OrdinaryValue as O,relations,ledger::Ledger,gateway,types};

#[test]
fn declaration_detection_and_legacy_ordinary_values() {
 assert!(relations::declares(br#"{"tool_\u0072elations":[],"tool_relations":null}"#));
 assert!(relations::task_input(br#"{"tool_\u0072elations":[],"tool_relations":null}"#).is_err());
 assert!(relations::task_input(br#"{"tool_relations":null}"#).is_err());
 assert!(relations::task_input(br#"{"tool_relations":{"action":"READ"}}"#).is_err());
 assert!(relations::task_input(br#"{"tool_relations":[]}"#).is_ok());
 assert!(!relations::declares(br#"{"prompt":"tool_relations","input":{"tool_relations":[]}}"#));
 let legacy=relations::task_input(br#"{"prompt":"first","prompt":"last","n":NaN}"#).unwrap();
 assert_eq!(legacy.get("prompt").unwrap().as_scalar_str().unwrap(),"last");
}

#[test]
fn trusted_classification_cannot_be_changed_by_rpc_or_deleted_metadata() {
 let d=tempfile::tempdir().unwrap();let mut l=Ledger::new(d.path().join("ledger"));
 for relation in [false,true] {
  let principal=json!({"sub":"root","role":"ops-admin","team":"ops","scope":{}});
  let tuples=json!([{"action":"READ","object":"customer-records","target":"acme"}]);
  let c=l.create_task_context_tree("run","opspilot-app",O::from_value(&principal).unwrap(),if relation{Some(O::from_value(&tuples).unwrap())}else{None}).unwrap().to_value().unwrap();
  let cid=c["ref"]["context_id"].as_str().unwrap();let root=l.create_invocation(cid,"opspilot-app","agent.run",None,None).unwrap();
  let mut source=gateway::build_context_event(&c,&principal,&json!({"prompt":"可信测试"})).unwrap();
  if relation {source["payload"]["intent"]["tool_relations"]=tuples.clone();}
  l.append(source.clone()).unwrap();
  let inv=l.create_invocation(cid,"opspilot-app","mcp.customer_db.query",root["invocation_id"].as_str(),None).unwrap();let attempt=l.create_attempt(inv["invocation_id"].as_str().unwrap()).unwrap();
  let mut request=types::event(c["ref"]["trace_id"].as_str().unwrap(),"request","opspilot-app","mcp-customer-db","query",json!({"method":"tools/call","params":{"name":"query","arguments":{"tenant":"acme","tool_relations":[]}}}),None,"mcp");
  for (k,v) in c["ref"].as_object().unwrap(){request[k]=v.clone();}types::copy_binding(&inv,&mut request);request["attempt_id"]=attempt["attempt_id"].clone();
  assert_eq!(relations::classify(&request,&mut l).unwrap()["status"],if relation{"RELATION"}else{"LEGACY"});
  if relation {
   let mut changed=c.clone();changed.as_object_mut().unwrap().remove("tool_relation_binding");l.append(changed).unwrap();
   assert!(l.resolve(cid,"opspilot-app").is_err());
  }
 }
}
