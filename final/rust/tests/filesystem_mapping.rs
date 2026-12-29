use serde_json::{Value,json};
use traceguard_core::filesystem_mapping::actual;
fn rpc(name:&str,args:Value)->Vec<u8>{serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}})).unwrap()}

#[test]
fn vector_read_and_ordered_edit_keep_every_pair() {
    let rows=actual(&rpc("read_multiple_files",json!({"paths":["/tg-fs/a","/tg-fs/b"]}))).unwrap();
    assert_eq!(rows.len(),2);assert_eq!(rows[1].object,"/tg-fs/b");
    let edits=json!([{"oldText":"A","newText":"X"},{"oldText":"B","newText":"Y"}]);
    let a=actual(&rpc("edit_file",json!({"path":"/tg-fs/a","edits":edits}))).unwrap();
    let b=actual(&rpc("edit_file",json!({"path":"/tg-fs/a","edits":[{"oldText":"A","newText":"Y"},{"oldText":"B","newText":"X"}]}))).unwrap();
    let c=actual(&rpc("edit_file",json!({"path":"/tg-fs/a","edits":[{"oldText":"B","newText":"Y"},{"oldText":"A","newText":"X"}]}))).unwrap();
    assert_ne!(a,b);assert_ne!(a,c);
    assert_eq!(a,actual(&rpc("edit_file",json!({"path":"/tg-fs/a","dryRun":false,"edits":edits}))).unwrap());
    assert_ne!(a,actual(&rpc("edit_file",json!({"path":"/tg-fs/a","dryRun":true,"edits":edits}))).unwrap());
}

#[test]
fn unsupported_shapes_and_encodings_fail_closed() {
    for args in [json!({"paths":[]}),json!({"paths":["/tg-fs/a","/tg-fs/a"]}),json!({"paths":["/tg-fs/a"],"grant":true}),json!({"paths":[{"path":"/tg-fs/a"}]}),json!({"paths":"/tg-fs/a"}),json!({"paths":["/tg-fs/../a"]}),json!({"paths":["/tg-fs/%61"]}),json!({"paths":["/tg-fs/а"]}),json!({"paths":["/TG-FS/a"]}),json!({"paths":["/tg-fs/a/b"]})] { assert!(actual(&rpc("read_multiple_files",args)).is_err()); }
    for args in [json!({"path":"/tg-fs/a","edits":[]}),json!({"path":"/tg-fs/a","edits":[{"oldText":"A","newText":"X","grant":true}]}),json!({"path":"/tg-fs/a","edits":[{"oldText":"A","newText":"X"}],"dryRun":"false"}),json!({"path":"/tg-fs/a","edits":[{"oldText":"A","newText":"X"}],"paths":["/tg-fs/b"]})] { assert!(actual(&rpc("edit_file",args)).is_err()); }
    assert!(actual(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_multiple_files","arguments":{"paths":["/tg-fs/a"],"paths":["/tg-fs/b"]}}}"#).is_err());
}
