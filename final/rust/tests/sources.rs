use serde_json::json;
use std::io::Write;
use traceguard_core::sources::FrameReader;

#[test]
fn byte_offsets_survive_unicode_and_observation_is_consumed_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("frames.jsonl");
    let one = json!({"observation_id":"first","context_id":"context-1","path":"/mcp","tool":"query","frames":[{"function":"中文😀"}]});
    let two = json!({"observation_id":"second","context_id":"context-2","path":"/mcp","tool":"query","frames":[{"function":"query"}],"message_context":{"model_call_id":"model-2"}});
    std::fs::write(&path, format!("{}\n{}\n", one, two)).unwrap();
    let mut reader = FrameReader::new(path);
    let captured = reader.consume(Some("second"), Some("context-2"), "/mcp", "query");
    assert_eq!(captured["status"], "CAPTURED");
    assert_eq!(captured["message_context"]["model_call_id"], "model-2");
    reader.revalidate_selected().unwrap();
    assert_eq!(
        reader.consume(Some("second"), Some("context-2"), "/mcp", "query")["status"],
        "MISSING"
    );
}
#[test]
fn partial_append_does_not_publish_a_reference() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("frames.jsonl");
    let row = json!({"observation_id":"one","context_id":"ctx","path":"/mcp","tool":"query","frames":[{"function":"run"}]});
    std::fs::write(&path, row.to_string()).unwrap();
    let mut reader = FrameReader::new(path.clone());
    assert_eq!(
        reader.consume(Some("one"), Some("ctx"), "/mcp", "query")["status"],
        "MISSING"
    );
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"\n")
        .unwrap();
    assert_eq!(
        reader.consume(Some("one"), Some("ctx"), "/mcp", "query")["status"],
        "CAPTURED"
    );
}
#[test]
fn changed_captured_source_is_rejected_before_send() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("frames.jsonl");
    let row = json!({"observation_id":"one","context_id":"ctx","path":"/mcp","tool":"query","frames":[{"function":"run"}]});
    let raw = format!("{row}\n");
    std::fs::write(&path, &raw).unwrap();
    let mut reader = FrameReader::new(path.clone());
    assert_eq!(
        reader.consume(Some("one"), Some("ctx"), "/mcp", "query")["status"],
        "CAPTURED"
    );
    std::fs::write(&path, raw.replace("run", "bad")).unwrap();
    assert!(reader.revalidate_selected().is_err());
}
