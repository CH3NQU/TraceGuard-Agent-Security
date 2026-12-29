use traceguard_core::{
    agent_context,
    json_compat::{self, OrdinaryValue},
};

#[test]
fn ordinary_prompt_uses_python_representation_without_losing_numbers() {
    let input = json_compat::ordinary_tree(
        br#"{"prompt":{"value":NaN,"nested":[Infinity,-Infinity],"u":"\ud800"}}"#,
    )
    .unwrap();
    let intent = agent_context::normalize_intent(&input).unwrap();
    assert_eq!(
        intent.get("prompt").unwrap().as_scalar_str().unwrap(),
        "{'value': nan, 'nested': [inf, -inf], 'u': '\\ud800'}"
    );
    assert!(json_compat::compact_tree(&intent, false).is_ok());
}
#[test]
fn input_uses_sorted_json_and_surrogate_failure_occurs_at_output() {
    let input = json_compat::ordinary_tree(br#"{"input":{"z":Infinity,"a":NaN}}"#).unwrap();
    let intent = agent_context::normalize_intent(&input).unwrap();
    assert_eq!(
        intent.get("prompt").unwrap().as_scalar_str().unwrap(),
        r#"{"a":NaN,"z":Infinity}"#
    );
    let input = json_compat::ordinary_tree(br#"{"prompt":"\ud800"}"#).unwrap();
    let intent = agent_context::normalize_intent(&input).unwrap();
    assert!(matches!(
        intent.get("prompt"),
        Some(OrdinaryValue::String(_))
    ));
    assert!(json_compat::compact_tree(&intent, false).is_err());
    assert!(json_compat::compact_tree(&intent, true).is_ok());
}
