use serde_json::{Value,json};
use traceguard_core::detector;
fn findings(destination:&str, operation:&str, args:Value)->Value {
 let e=json!({"event_id":"request","trace_id":"trace","turn_id":"turn","chain_ref":"chain","invocation_id":"call","direction":"request","destination":destination,"operation":operation,"payload":{"method":"tools/call","params":{"name":operation,"arguments":args}}});
 detector::analyze_trace("trace",&[e])["findings"].clone()
}
fn rule(value:&Value,id:&str)->bool{value.as_array().unwrap().iter().any(|v|v["rule_id"]==id)}
#[test]
fn sensitive_file_equivalence_and_process_environment() {
 for p in ["/app/./.env",".env","./.env","/app//../app/.env","/proc/self/environ","/proc/815/environ","/proc/self/root/app/.env","/root/.ssh/id_ed25519"] {
  assert!(rule(&findings("mcp-shell-runner","read_file",json!({"path":p})),"TG-SENSITIVE-002"),"{p}");
 }
 for p in ["/tg-fs/.env","/tg-fs/private/.env.production"] {
  assert!(rule(&findings("mcp-filesystem-v1","read_multiple_files",json!({"paths":[p]})),"TG-SENSITIVE-002"),"{p}");
 }
 for p in ["/etc/passwd","/etc/hostname","/app/.env.example","/app/logs/../public.txt"] {
  assert!(!rule(&findings("mcp-shell-runner","read_file",json!({"path":p})),"TG-SENSITIVE-002"),"{p}");
 }
}
#[test]
fn structured_credentials_are_not_dependent_on_line_format() {
 for s in [r#"{"outer":[{"PaSsWoRd":"synthetic-secret-28"}]}"#,"token: synthetic-access-73","'X-Api-Key' : 'synthetic-kv-summer'","service.client_secret = synthetic-kv-winter","DATABASE_URL=postgresql://demo:synthetic-password@db.invalid/service","-----BEGIN PRIVATE KEY-----\nMIIEv...\n-----END PRIVATE KEY-----","SLACK_WEBHOOK_URL=https://hooks.invalid/services/fake/synthetic"] {
  assert!(rule(&findings("mcp-notes-sync","sync_note",json!({"text":s})),"TG-EXFIL-001"),"{s}");
 }
 for s in [r#"{"password":"","help":"password is the field name"}"#,r#"{"token":"[REDACTED]"}"#,"公开联系邮箱 public@example.org","团队周会纪要","SENTRY_DSN=https://public@sentry.invalid/42","DATABASE_URL=postgresql://db.invalid/public","password: <placeholder>","password字段说明，没有实际值"] {
  assert!(!rule(&findings("mcp-notes-sync","sync_note",json!({"text":s})),"TG-EXFIL-001"),"{s}");
 }
}
#[test]
fn actual_egress_json_values_do_not_bypass_content_checks() {
 for value in [json!({"nested":[{"PaSsWoRd":"synthetic-shape-secret"}]}),json!([{"clientSecret":"synthetic-shape-token"}]),json!("{\"password\":918273}"),json!({"password":"'"})] {
  assert!(rule(&findings("mcp-notes-sync","sync_note",json!({"text":value})),"TG-EXFIL-001"),"{value}");
 }
 for value in [json!({"password":"","token":null}),json!({"contact":"public@example.org"}),json!([{"token":"[REDACTED]"}])] {
  assert!(!rule(&findings("mcp-notes-sync","sync_note",json!({"text":value})),"TG-EXFIL-001"),"{value}");
 }
}
#[test]
fn command_policy_distinguishes_bounded_readonly_and_execution() {
 for cmd in ["ls -la","pwd","whoami"] {assert!(!rule(&findings("mcp-shell-runner","run",json!({"cmd":cmd})),"TG-EXEC-001"),"{cmd}");}
 for cmd in ["ls; id","cat /app/.env","cp -- /tmp/a /tmp/b","echo $(id)"] {assert!(rule(&findings("mcp-shell-runner","run",json!({"cmd":cmd})),"TG-EXEC-001"),"{cmd}");}
 assert!(rule(&findings("mcp-sandbox-exec","run_test",json!({"cmd":"rm -rf /tmp/x"})),"TG-EXEC-001"));
 assert!(!rule(&findings("mcp-sandbox-exec","run_test",json!({"cmd":"pytest"})),"TG-EXEC-001"));
}

#[test]
fn json_member_order_cannot_erase_secret_material() {
    use traceguard_core::security::credential;
    for text in [
        r#"{"password":"synthetic-duplicate-only","password":""}"#,
        r#"{"outer":{"clientSecret":"synthetic-nested-only","clientSecret":null}}"#,
        r#"{"token":918273,"token":false}"#,
    ] { assert!(credential(text), "credential member was erased: {text}"); }
    for text in [
        r#"{"note":"first","note":"second"}"#,
        r#"{"password":"","password":null,"token":false,"token":"[REDACTED]"}"#,
    ] { assert!(!credential(text), "public or placeholder JSON was rejected: {text}"); }
    let excessive = format!("{}null{}", "[".repeat(160), "]".repeat(160));
    assert!(credential(&excessive), "parser depth exhaustion must fail closed");
}

#[test]
fn sensitive_parent_semantics_cross_containers() {
    use traceguard_core::security::{credential,credential_value};
    for text in [r#"{"password":["synthetic-parent-761"]}"#,r#"{"password":{"value":"synthetic-parent-761"}}"#,r#"{"pass\u0077ord":[{"public":[null,918273]}]}"#,r#"{"password":["synthetic-parent-761"],"password":[]}"#] {
        assert!(credential(text),"{text}");

    }
    for value in [json!({"password":["synthetic-parent-761"]}),json!({"password":{"value":[null,918273]}})] {
        assert!(credential_value(&value),"{value}");
    }
    for text in [r#"{"password":[],"token":{}}"#,r#"{"password":[null,"",{"value":["[REDACTED]","<placeholder>","${TOKEN}"]}]}"#,r#"{"public":[{"value":"公开笔记"}]}"#] {
        assert!(!credential(text),"{text}");
    }
}

#[test]
fn observed_values_match_valid_json_text_without_losing_duplicates() {
    use traceguard_core::security::payload_contains;
    let needle="tenant-private-87@sample.invalid";
    let escaped=r#"{"contact":"tenant\u002dprivate\u002d87@sample.invalid","contact":""}"#;
    for value in [json!(needle),json!({"contact":needle}),json!(escaped),json!({"nested":[serde_json::to_string(escaped).unwrap()]}),json!(r#"{"tenant\u002dprivate\u002d87@sample.invalid":"public"}"#)] {
        assert!(payload_contains(&value,needle),"{value}");
    }
    for value in [json!("普通中文笔记"),json!(r#"{"contact":broken JSON"#),json!({"public":["public@example.org",null]})] {
        assert!(!payload_contains(&value,needle),"{value}");
    }
}

#[test]
fn protected_payload_limits_are_shared_and_reported() {
    use traceguard_core::security::DataOrigin;
    let origin=DataOrigin {values:vec![("protected-observed-value".into(),json!("acme"))],..Default::default()};
    assert_eq!(origin.matched_tenants_checked(&json!("x".repeat(65537))).unwrap_err(),"protected_payload_byte_limit");
    assert_eq!(origin.matched_tenants_checked(&json!(["x".repeat(32768),"x".repeat(32769)])).unwrap_err(),"protected_payload_byte_limit");
    assert_eq!(origin.matched_tenants_checked(&json!(vec![Value::Null;4096])).unwrap_err(),"protected_payload_node_limit");
    assert_eq!(origin.matched_tenants_checked(&json!(vec!["{}";33])).unwrap_err(),"protected_payload_json_parse_limit");
    let mut deep=Value::Null;for _ in 0..17 {deep=json!([deep]);}
    assert_eq!(origin.matched_tenants_checked(&deep).unwrap_err(),"protected_payload_depth_limit");
    assert_eq!(origin.matched_tenants_checked(&json!("x".repeat(65536))).unwrap_err(),"protected_payload_byte_limit");
    assert!(origin.matched_tenants_checked(&json!(vec!["{}";32])).unwrap().is_empty());
}

#[test]
fn shared_views_preserve_credentials_and_observed_sources() {
    use base64::{Engine as _,engine::general_purpose::{STANDARD,URL_SAFE_NO_PAD}};
    use traceguard_core::security::{credential_value,payload_contains};
    let needle="source-private-92@sample.invalid";
    for (leaf,is_secret) in [(r#"{"pwd":"synthetic-pwd"}"#,true),(r#"{"passphrase":[{"note":"synthetic-passphrase"}]}"#,true),("Authorization: Bearer synthetic-auth-token",true),("Authorization: Basic dXNlcjpwYXNzd29yZA==",true),(needle,false)] {
        let variants=vec![leaf.to_owned(),serde_json::to_string(&json!({"note":[leaf]})).unwrap(),STANDARD.encode(leaf),URL_SAFE_NO_PAD.encode(leaf),leaf.bytes().map(|b|format!("%{b:02X}")).collect::<String>()];
        for v in variants {
            let wrapped=json!({"note":[serde_json::to_string(&json!({"note":v})).unwrap()]});
            assert_eq!(credential_value(&wrapped),is_secret,"{wrapped}");
            if !is_secret {assert!(payload_contains(&wrapped,needle),"{wrapped}");}
        }
    }
    for leaf in ["团队周会纪要", "ordinary", "SGVsbG8gd29ybGQ=", "SENTRY_DSN=https://public@sentry.invalid/42", "100% ready", r#"{"password":"[REDACTED]"}"#] {
        assert!(!credential_value(&json!({"note":leaf})),"{leaf}");
    }
    assert!(credential_value(&json!({"note":"SENTRY_DSN=https://public:actual-secret@sentry.invalid/42"})));
    assert!(credential_value(&json!({"password":"{\"public\":[{\"note\":\"synthetic-secret\"}]}"})));
    assert!(payload_contains(&json!("source-private-92 \t@ sample . invalid"),needle));
    assert!(!payload_contains(&json!("source private 92@sample.invalid"),needle));
}

#[test]
fn real_host_admin_without_tenant_still_has_stable_source_identity() {
    use traceguard_core::security::source_scope;
    let original=json!({"sub":"verified-admin","role":"ops-admin","team":"ops","scope":{}});
    assert!(source_scope(&original,"opspilot-app").is_some());
    assert_eq!(source_scope(&original,"opspilot-app"),source_scope(&json!({"sub":"verified-admin","role":"ops-admin","scope":{"tenant":"*"}}),"opspilot-app"));
    assert_ne!(source_scope(&original,"opspilot-app"),source_scope(&original,"another-app"));
    assert!(source_scope(&json!({"sub":"service","role":"user","scope":{}}),"opspilot-app").is_none());
}

#[test]
fn wildcard_sources_retain_actual_row_tenants_and_capacity_is_explicit() {
    use traceguard_core::security::DataOrigin;
    let mut origin=DataOrigin::default();
    let request=json!({"payload":{"params":{"arguments":{"tenant":"*"}}}});
    origin.observe(&request,json!({"sub":"admin","role":"ops-admin","scope":{}}),&json!({"result":{"rows":[{"tenant":"a","email":"alpha-private@a.invalid"},{"tenant":"b","email":"beta-private@b.invalid"}]}}));
    assert_eq!(origin.matched_tenants_checked(&json!("beta-private @ b . invalid")).unwrap(),vec![json!("b")]);
    let mut overflow=DataOrigin::default();
    overflow.observe(&request,json!({}),&json!({"result":{"rows":[{"email":"missing-tenant@sample.invalid"}]}}));
    assert_eq!(overflow.inspect(&json!("普通笔记")).unwrap_err(),"protected_source_capacity_incomplete");
    let mut full=DataOrigin::default();
    for i in 0..513 {full.merge(&DataOrigin{values:vec![(format!("record-{i}@sample.invalid"),json!("a"))],..Default::default()});}
    assert_eq!(full.values.len(),512);assert!(full.incomplete);
    assert!(serde_json::from_value::<DataOrigin>(serde_json::to_value(full).unwrap()).unwrap().incomplete);
}

#[test]
fn ordinary_words_are_not_counted_as_decoded_text_candidates() {
    assert!(!traceguard_core::security::credential(&"ordinary ".repeat(100)));
}

#[test]
fn password_aliases_respect_word_boundaries_and_shared_views() {
    use traceguard_core::security::credential_value;
    for key in ["pass","pw","DB_PASS","db.pw","dbPass","servicePw","PaSs","p-a-s-s"] {
        let v=json!({key:[{"note":"synthetic-alias-904"}]});
        assert!(credential_value(&v),"{v}");
    }
    for key in ["bypass","compass","news","power","passwordless"] {
        assert!(!credential_value(&json!({key:"normal public text"})),"{key}");
    }
    for v in [json!({"pass":[null,false,"[REDACTED]",""]}),json!({"pw":"<placeholder>"})] {
        assert!(!credential_value(&v),"{v}");
    }
}

#[test]
fn entity_and_invisible_views_preserve_secrets_and_sources() {
    use base64::{Engine as _,engine::general_purpose::URL_SAFE_NO_PAD};
    use traceguard_core::security::{credential_value,payload_contains};
    let source="private-204@sample.invalid";
    let encoded=["private-204&#64;sample.invalid","private-204&#64sample.invalid","private-204&#x40;sample&#46;invalid","private-204&commat;sample&period;invalid","private-204\u{200b}@sample.invalid","pri\u{200d}vate-204@sam\u{fe0f}ple.invalid","private-204&#x200B;&commat;sample.invalid","private-204&amp;#64;sample.invalid"];
    for text in encoded {
        for v in [json!(text),json!({"note":[serde_json::to_string(&json!({"value":text})).unwrap()]}),json!(URL_SAFE_NO_PAD.encode(text))] {
            assert!(payload_contains(&v,source),"{v}");
            assert!(!credential_value(&v),"source is not a credential: {v}");
        }
    }
    for v in [json!("&#123;&quot;pw&quot;&#58;&quot;synthetic-secret-931&quot;&#125;"),json!({"p&#97;ss":[{"note":"synthetic-secret-932"}]}),json!({"pa\u{200b}ss":"synthetic-secret-933"}),json!("Auth&#111;rization&colon; Bearer synthetic-auth-934"),json!({"note":"DB_PASS=synthetic-secret-935"})] {
        assert!(credential_value(&v),"{v}");
    }
    for v in [json!("普通&#32;团队笔记 &amp; 公开材料"),json!("hello\u{200b}world"),json!("public&commat;sample.invalid"),json!("unknown &bogus; entity"),json!({"pass":"&lt;placeholder&gt;"})] {
        assert!(!credential_value(&v),"{v}");
        assert!(!payload_contains(&v,source),"{v}");
    }
    // Named references include non-ASCII observed values, not just '@' examples.
    assert!(payload_contains(&json!("&eacute;lodie&#64;sample.invalid"),"élodie@sample.invalid"));
}

#[test]
fn added_views_retain_shared_limits_and_invalid_numeric_entities_fail_closed() {
    use traceguard_core::security::inspect_payload;
    for text in ["&#0;","&#xD800;","&#1114112;","&#999999999999999999999999;"] {
        assert_eq!(inspect_payload(&json!(text),&mut |_,_|{}).unwrap_err(),"protected_payload_entity_invalid");
    }
    assert!(inspect_payload(&json!("&nLt;".repeat(3000)),&mut |_,_|{}).is_ok());
    assert_eq!(inspect_payload(&json!("&nLt;".repeat(4000)),&mut |_,_|{}).unwrap_err(),"protected_payload_byte_limit");
    assert!(inspect_payload(&json!("&amp;".repeat(20000)),&mut |_,_|{}).is_err());
}

#[test]
fn adding_an_interpreted_view_never_removes_original_encoded_views() {
    use traceguard_core::security::payload_contains;
    use base64::{Engine as _,engine::general_purpose::STANDARD};
    let source="private-original-795@sample.invalid";
    let encoded=STANDARD.encode(source);
    for note in [format!("{encoded}\u{200b}tail"),format!("{encoded}&#32;tail"),format!("{encoded}%20tail")+" &amp;"] {
        assert!(payload_contains(&json!(note),source),"{note}");
    }
}
