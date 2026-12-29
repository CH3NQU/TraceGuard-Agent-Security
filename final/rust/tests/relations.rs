use serde_json::json;
use traceguard_core::relations::{actual,parse_task,Relation};
fn rpc(name:&str,args:serde_json::Value)->Vec<u8>{serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}})).unwrap()}
#[test]
fn actual_and_trusted_tuples_preserve_pairs_and_reject_ambiguous_structures(){
 let a=actual("mcp-shell-runner",&rpc("run",json!({"cmd":"cp -- /effects/sources/源 /effects/targets/x"}))).unwrap();
 let b=Relation{action:"COPY".into(),object:"/effects/sources/b".into(),target:"/effects/targets/y".into()};
 let tuples=vec![a.clone(),b];
 assert!(!tuples.contains(&Relation{target:"/effects/targets/y".into(),..a.clone()}));
 assert_eq!(parse_task(&serde_json::to_value(tuples).unwrap()).unwrap()[0],a);
 for cmd in ["cp -- /effects/a /effects/targets/x;id","cp -- /effects/a /effects/../x","cp  -- /effects/a /effects/targets/x","cp -- /effects/a /effects/$(id)"]{assert!(actual("mcp-shell-runner",&rpc("run",json!({"cmd":cmd}))).is_err());}
 for args in [json!({"tenant":"acme","grant":true}),json!({"tenant":["acme"]}),json!({"tenant":null}),json!({"scope":{"tenant":"acme"}})]{assert!(actual("mcp-customer-db",&rpc("query",args)).is_err());}
 assert!(actual("mcp-customer-db",br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query","arguments":{"tenant":"acme","tenant":"globex"}}}"#).is_err());
 assert!(parse_task(&json!([{"action":"READ","object":"customer-records","target":"acme","grant":true}])).is_err());
}

#[test]
fn note_transfer_binding_uses_actual_json_content_not_declared_schema() {
 let raw=serde_json::to_vec(&serde_json::json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sync_note","arguments":{"text":{"z":"public","a":"synthetic@example.org"}}}})).unwrap();
 let actual=traceguard_core::relations::actual("mcp-notes-sync",&raw).unwrap();
 assert_eq!(actual.object,r#"{"a":"synthetic@example.org","z":"public"}"#);
 assert_eq!(actual.action,"WRITE");assert_eq!(actual.target,"notes-sync");
}
