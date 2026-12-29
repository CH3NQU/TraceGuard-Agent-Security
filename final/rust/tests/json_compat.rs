use serde_json::{Number, Value, json};
use std::str::FromStr;
use traceguard_core::json_compat::{
    compact, compact_ascii, ordinary, payload, python_repr, python_str, sorted_compact, strict,
};
fn utf8(value: Vec<u8>) -> String {
    String::from_utf8(value).unwrap()
}
#[test]
fn ordinary_duplicates_replace_value_without_reordering_keys() {
    let value = ordinary(br#"{"b":1,"a":{"x":1,"x":2},"b":3,"c":4}"#).unwrap();
    assert_eq!(
        utf8(compact(&value).unwrap()),
        r#"{"b":3,"a":{"x":2},"c":4}"#
    );
    assert_eq!(
        utf8(sorted_compact(&value).unwrap()),
        r#"{"a":{"x":2},"b":3,"c":4}"#
    );
}
#[test]
fn strict_rejects_nested_and_escaped_duplicate_keys() {
    for raw in [
        r#"{"a":1,"a":2}"#,
        r#"{"outer":[{"x":1,"\u0078":2}]}"#,
        r#"[{"a":{"z":1,"z":2}}]"#,
    ] {
        assert!(ordinary(raw.as_bytes()).is_ok(), "ordinary {raw}");
        assert!(strict(raw.as_bytes()).is_err(), "strict {raw}");
    }
    let valid = br#"{"a":[1.25,{"b":"scalar"}],"c":true}"#;
    assert_eq!(strict(valid).unwrap(), ordinary(valid).unwrap());
}
#[test]
fn finite_float_rounding_and_python_notation_are_preserved() {
    for (input, expected) in [
        ("0.0", "0.0"),
        ("-0.0", "-0.0"),
        ("-0", "0"),
        ("1e0", "1.0"),
        ("1.00000", "1.0"),
        ("1e-4", "0.0001"),
        ("1e-5", "1e-05"),
        ("1e15", "1000000000000000.0"),
        ("1e16", "1e+16"),
        ("1e20", "1e+20"),
        ("1e23", "1e+23"),
        ("1.5e-5", "1.5e-05"),
        ("-1e-7", "-1e-07"),
        ("1.234567890123456789", "1.2345678901234567"),
        ("9007199254740993.0", "9007199254740992.0"),
        ("9007199254740993", "9007199254740993"),
        ("1e-400", "0.0"),
        ("-1e-400", "-0.0"),
        ("4.9406564584124654e-324", "5e-324"),
        ("1.7976931348623157e308", "1.7976931348623157e+308"),
        ("2.2250738585072014e-308", "2.2250738585072014e-308"),
        ("100.12500", "100.125"),
    ] {
        let parsed = ordinary(input.as_bytes()).unwrap();
        assert_eq!(utf8(compact(&parsed).unwrap()), expected, "{input}");
        assert_eq!(python_str(&parsed), expected, "repr {input}");
        assert_eq!(strict(input.as_bytes()).unwrap(), parsed);
    }
}
#[test]
fn caller_constructed_float_numbers_use_the_same_encoder() {
    assert_eq!(
        utf8(compact(&json!([1e-7_f64, 1e16_f64, -0.0_f64])).unwrap()),
        "[1e-07,1e+16,-0.0]"
    );
    // Arbitrary-precision numbers constructed elsewhere also round float tokens.
    let value = Value::Number(
        Number::from_str("0.1000000000000000055511151231257827021181583404541015625").unwrap(),
    );
    assert_eq!(utf8(compact(&value).unwrap()), "0.1");
}
#[test]
fn arbitrary_integer_stays_exact_up_to_python_default_limit() {
    let long = "9".repeat(4300);
    let value = ordinary(long.as_bytes()).unwrap();
    assert_eq!(utf8(compact(&value).unwrap()), long);
    assert!(ordinary("9".repeat(4301).as_bytes()).is_err());
    let negative = format!("-{}", "8".repeat(200));
    assert_eq!(
        utf8(compact(&ordinary(negative.as_bytes()).unwrap()).unwrap()),
        negative
    );
}
#[test]
fn event_and_ledger_unicode_boundaries_are_distinct() {
    let value = json!({"中文":"😀\u{7f}\u{2028}\u{2029}/\u{1}\n\t\u{8}\u{c}"});
    assert_eq!(
        utf8(compact_ascii(&value).unwrap()),
        r#"{"\u4e2d\u6587":"\ud83d\ude00\u007f\u2028\u2029/\u0001\n\t\b\f"}"#
    );
    let expected = format!(
        "{{\"中文\":\"😀{}{}{}{}\"}}",
        '\u{7f}', '\u{2028}', '\u{2029}', r"/\u0001\n\t\b\f"
    );
    assert_eq!(utf8(compact(&value).unwrap()), expected);
    assert_eq!(ordinary(&compact_ascii(&value).unwrap()).unwrap(), value);
}
#[test]
fn sorted_keys_use_unicode_order_and_nested_sorting() {
    let value = ordinary("{\"😀\":1,\"中\":2,\"a\":{\"z\":0,\"b\":1},\"A\":3}".as_bytes()).unwrap();
    assert_eq!(
        utf8(sorted_compact(&value).unwrap()),
        "{\"A\":3,\"a\":{\"b\":1,\"z\":0},\"中\":2,\"😀\":1}"
    );
}
#[test]
fn python_str_and_repr_keep_container_types_quotes_and_nonprintable_unicode() {
    let value=ordinary(r#"{"items":[null,true,false,1.0,1e-7,"中","it's","both'\"","\u00a0","\u200b","\ue000","\u2028","\udb80\udc00"]}"#.as_bytes()).unwrap();
    assert_eq!(
        python_str(&value),
        "{'items': [None, True, False, 1.0, 1e-07, '中', \"it's\", 'both\\\'\"', '\\xa0', '\\u200b', '\\ue000', '\\u2028', '\\U000f0000']}"
    );
    assert_eq!(python_str(&json!("\n中文")), "\n中文");
    assert_eq!(
        python_repr(&json!("\u{8}\u{c}\n\r\t\0")),
        "'\\x08\\x0c\\n\\r\\t\\x00'"
    );
}
#[test]
fn byte_parser_accepts_python_utf_bom_and_zero_pattern_encodings() {
    let input = "{\"中\":\"😀\",\"x\":1.0}";
    let expected = ordinary(input.as_bytes()).unwrap();
    let mut bom = b"\xef\xbb\xbf".to_vec();
    bom.extend_from_slice(input.as_bytes());
    assert_eq!(ordinary(&bom).unwrap(), expected);
    for little in [false, true] {
        let utf16 = input
            .encode_utf16()
            .flat_map(|v| {
                if little {
                    v.to_le_bytes()
                } else {
                    v.to_be_bytes()
                }
            })
            .collect::<Vec<_>>();
        let utf32 = input
            .chars()
            .flat_map(|v| {
                if little {
                    (v as u32).to_le_bytes()
                } else {
                    (v as u32).to_be_bytes()
                }
            })
            .collect::<Vec<_>>();
        for (bytes, mark) in [
            (
                utf16,
                if little {
                    vec![0xff, 0xfe]
                } else {
                    vec![0xfe, 0xff]
                },
            ),
            (
                utf32,
                if little {
                    vec![0xff, 0xfe, 0, 0]
                } else {
                    vec![0, 0, 0xfe, 0xff]
                },
            ),
        ] {
            assert_eq!(ordinary(&bytes).unwrap(), expected);
            let mut marked = mark;
            marked.extend(bytes);
            assert_eq!(ordinary(&marked).unwrap(), expected);
        }
    }
}
#[test]
fn malformed_json_fallback_does_not_modify_original_bytes() {
    let body = b"\xffnot-json\x00";
    let before = body.to_vec();
    assert_eq!(payload(body), json!({"raw":"�not-json\0"}));
    assert_eq!(body.as_slice(), before);
    for raw in [
        br#"{"x":1} trailing"#.as_slice(),
        br#"{"x":01}"#,
        br#"{"x":"raw
newline"}"#,
    ] {
        assert!(ordinary(raw).is_err());
        assert!(strict(raw).is_err());
    }
}
#[test]
fn nonfinite_and_lone_surrogate_limitations_are_explicit_not_silent_nulls() {
    for raw in [
        "NaN",
        "Infinity",
        "-Infinity",
        "1e400",
        r#""\ud800""#,
        r#"{"x":"\udfff"}"#,
    ] {
        assert!(ordinary(raw.as_bytes()).is_err(), "unsupported {raw}");
        assert!(strict(raw.as_bytes()).is_err());
        assert_eq!(payload(raw.as_bytes()), json!({"raw":raw}));
    }
    assert_eq!(ordinary(br#""\ud83d\ude00""#).unwrap(), json!("😀"));
}
#[test]
fn unchecked_nonfinite_numbers_are_not_closed_under_value_serialization() {
    // serde_json documents this constructor as test-only, not public API. This
    // executable probe guards the conclusion that it cannot safely replace the
    // runtime's ordinary representation while json!/to_value embedding is used.
    for spelling in ["NaN", "Infinity", "-Infinity"] {
        let number = Number::from_string_unchecked(spelling.into());
        assert!(number.as_f64().is_none());
        let value = Value::Number(number);
        assert_eq!(serde_json::to_vec(&value).unwrap(), spelling.as_bytes());
        assert!(serde_json::to_value(&value).is_err());
    }
}

/// Explicit, offline CPython oracle. This test is intentionally ignored while
/// the DATA host is reserved; run after release with --ignored and set the exact
/// frozen-K interpreter path in TRACEGUARD_PYTHON if it is not python3.
#[test]
#[ignore = "requires released host and frozen-K CPython 3.12"]
fn cpython_finite_json_differential() {
    let program = r#"
import json, random, struct, sys, unicodedata, math
assert sys.version_info[:2] == (3, 12), 'use frozen-K CPython 3.12'
rng = random.Random(0x525331)
cases = []
def add(raw):
    value = json.loads(raw)
    if isinstance(value, float) and not math.isfinite(value):
        return
    cases.append({'raw': raw,
                  'compact': json.dumps(value, ensure_ascii=False, separators=(',', ':'), allow_nan=False),
                  'ascii': json.dumps(value, ensure_ascii=True, separators=(',', ':'), allow_nan=False),
                  'sorted': json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False),
                  'str': str(value), 'repr': repr(value)})
for _ in range(4096):
    value = struct.unpack('>d', rng.getrandbits(64).to_bytes(8, 'big'))[0]
    if math.isfinite(value):
        add(json.dumps(value))
for _ in range(2048):
    digits = str(rng.randrange(1, 10)) + ''.join(str(rng.randrange(10)) for _ in range(rng.randrange(1, 40)))
    add(('-' if rng.randrange(2) else '') + digits[0] + '.' + digits[1:] + 'e' + str(rng.randrange(-340, 321)))
for point in [0, 8, 9, 10, 12, 13, 31, 32, 34, 39, 92, 127, 160, 0x200b, 0x2028, 0x2029, 0xe000, 0x1f600, 0xf0000] + [rng.randrange(0x110000) for _ in range(512)]:
    if not 0xd800 <= point <= 0xdfff:
        add(json.dumps({'prompt': ['value', chr(point), None, True, 1.0]}, ensure_ascii=True))
for raw in ['-0', '-0.0', '1e-400', '-1e-400', '{"b":1,"a":0,"b":2}', '{"x":[true,null,1e-5],"a":9007199254740993}', json.dumps("it's"), '9'*4300]:
    add(raw)
print(json.dumps({'python': sys.version, 'unicode': unicodedata.unidata_version, 'cases': cases}, ensure_ascii=True))
"#;
    let result: Value = if let Ok(path) = std::env::var("TRACEGUARD_JSON_FIXTURE") {
        serde_json::from_slice(&std::fs::read(path).expect("read generated CPython fixture"))
            .unwrap()
    } else {
        let interpreter = std::env::var("TRACEGUARD_PYTHON").unwrap_or_else(|_| "python3".into());
        let output = std::process::Command::new(interpreter)
            .args(["-I", "-c", program])
            .output()
            .expect("run CPython reference");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    };
    eprintln!(
        "Python reference: {}; Unicode {}",
        result["python"], result["unicode"]
    );
    if let Some(cases) = result["unsupported_cases"].as_array() {
        for case in cases {
            let raw = case["raw"].as_str().unwrap();
            let tree = ordinary_tree(raw.as_bytes()).unwrap();
            assert!(
                tree.to_value().is_err(),
                "extended domain must not silently project: {raw}"
            );
            for (key, ascii, sorted) in [
                ("compact", false, false),
                ("ascii", true, false),
                ("sorted", false, true),
            ] {
                let encoded = dumps_tree(&tree, ascii, sorted).unwrap();
                let expected = &case["encoded"][key];
                if expected.get("utf8_error").is_some() {
                    assert!(encoded.to_utf8().is_err(), "{key} must fail UTF-8: {raw}");
                    assert_eq!(
                        json!(encoded.code_points()),
                        expected["text_code_points"],
                        "{key} Python text: {raw}"
                    );
                } else {
                    assert_eq!(
                        encoded.to_utf8().unwrap(),
                        expected["text"].as_str().unwrap(),
                        "{key} extended {raw}"
                    );
                }
            }
            assert_eq!(
                json!(python_str_tree(&tree).code_points()),
                case["str_code_points"],
                "extended str {raw}"
            );
            assert_eq!(
                python_repr_tree(&tree).to_utf8().unwrap(),
                case["repr"].as_str().unwrap(),
                "extended repr {raw}"
            );
        }
    }
    for case in result["cases"].as_array().unwrap() {
        let raw = case["raw"].as_str().unwrap();
        let value = ordinary(raw.as_bytes()).unwrap();
        assert_eq!(
            utf8(compact(&value).unwrap()),
            case["compact"].as_str().unwrap(),
            "compact {raw}"
        );
        assert_eq!(
            utf8(compact_ascii(&value).unwrap()),
            case["ascii"].as_str().unwrap(),
            "ascii {raw}"
        );
        assert_eq!(
            utf8(sorted_compact(&value).unwrap()),
            case["sorted"].as_str().unwrap(),
            "sorted {raw}"
        );
        assert_eq!(
            python_str(&value),
            case["str"].as_str().unwrap(),
            "str {raw}"
        );
        assert_eq!(
            python_repr(&value),
            case["repr"].as_str().unwrap(),
            "repr {raw}"
        );
        let tree = ordinary_tree(raw.as_bytes()).unwrap();
        assert_eq!(
            utf8(compact_tree(&tree, false).unwrap()),
            case["compact"].as_str().unwrap(),
            "tree compact {raw}"
        );
        assert_eq!(
            utf8(compact_tree(&tree, true).unwrap()),
            case["ascii"].as_str().unwrap(),
            "tree ascii {raw}"
        );
        assert_eq!(
            utf8(sorted_compact_tree(&tree, false).unwrap()),
            case["sorted"].as_str().unwrap(),
            "tree sorted {raw}"
        );
        assert_eq!(
            python_str_tree(&tree).to_utf8().unwrap(),
            case["str"].as_str().unwrap(),
            "tree str {raw}"
        );
        assert_eq!(
            python_repr_tree(&tree).to_utf8().unwrap(),
            case["repr"].as_str().unwrap(),
            "tree repr {raw}"
        );
    }
}

use traceguard_core::json_compat::{
    OrdinaryValue, PythonString, compact_tree, dumps_tree, ordinary_tree, payload_tree,
    python_repr_tree, python_str_tree, sorted_compact_tree,
};
#[test]
fn ordinary_tree_retains_all_python_special_floats_without_string_placeholders() {
    let tree =
        ordinary_tree(br#"{"n":NaN,"p":Infinity,"m":-Infinity,"o":1e400,"s":"NaN"}"#).unwrap();
    assert!(matches!(tree.get("n"),Some(OrdinaryValue::Float(v)) if v.is_nan()));
    assert!(matches!(tree.get("p"),Some(OrdinaryValue::Float(v)) if *v==f64::INFINITY));
    assert!(matches!(tree.get("m"),Some(OrdinaryValue::Float(v)) if *v==f64::NEG_INFINITY));
    assert!(matches!(tree.get("o"),Some(OrdinaryValue::Float(v)) if *v==f64::INFINITY));
    assert_eq!(
        tree.get("s").unwrap().as_scalar_str().as_deref(),
        Some("NaN")
    );
    assert_eq!(
        utf8(compact_tree(&tree, false).unwrap()),
        r#"{"n":NaN,"p":Infinity,"m":-Infinity,"o":Infinity,"s":"NaN"}"#
    );
    assert_eq!(
        python_str_tree(&tree).to_utf8().unwrap(),
        "{'n': nan, 'p': inf, 'm': -inf, 'o': inf, 's': 'NaN'}"
    );
    assert!(tree.to_value().is_err());
}
#[test]
fn tree_surrogate_parse_dumps_and_utf8_output_are_separate_steps() {
    let tree = ordinary_tree(br#""x\ud800y\udfff""#).unwrap();
    assert_eq!(
        tree.as_python_str().unwrap().code_points(),
        &[0x78, 0xd800, 0x79, 0xdfff]
    );
    assert_eq!(
        utf8(compact_tree(&tree, true).unwrap()),
        r#""x\ud800y\udfff""#
    );
    assert!(
        dumps_tree(&tree, false, false)
            .unwrap()
            .contains_surrogate()
    );
    assert!(compact_tree(&tree, false).is_err());
    assert!(tree.to_value().is_err());
    assert!(python_str_tree(&tree).to_utf8().is_err());
    assert_eq!(
        python_repr_tree(&tree).to_utf8().unwrap(),
        "'x\\ud800y\\udfff'"
    );
}
#[test]
fn payload_tree_never_falls_back_for_valid_nonfinite_or_surrogate_json() {
    assert!(matches!(payload_tree(b"NaN").unwrap(),OrdinaryValue::Float(f) if f.is_nan()));
    assert!(matches!(
        payload_tree(br#""\ud800""#).unwrap(),
        OrdinaryValue::String(_)
    ));
    assert_eq!(
        utf8(compact_tree(&payload_tree(b"invalid").unwrap(), false).unwrap()),
        r#"{"raw":"invalid"}"#
    );
    let collision =
        ordinary_tree(br#"{"raw":"NaN","$serde_json::private::Number":"Infinity","x":"__nan__"}"#)
            .unwrap();
    assert_eq!(
        utf8(compact_tree(&collision, false).unwrap()),
        r#"{"raw":"NaN","$serde_json::private::Number":"Infinity","x":"__nan__"}"#
    );
}
#[test]
fn ordinary_tree_projection_is_explicit_and_checks_only_selected_fields() {
    let tree = ordinary_tree(br#"{"tenant":"acme","ignored":NaN,"unicode":"\ud800"}"#).unwrap();
    assert!(tree.to_value().is_err());
    assert_eq!(
        tree.get("tenant").unwrap().to_value().unwrap(),
        json!("acme")
    );
    assert!(tree.get("ignored").unwrap().to_value().is_err());
    assert!(tree.get("unicode").unwrap().as_scalar_str().is_none());
    let scalar = ordinary_tree(br#"{"a":9007199254740993,"b":[1.0,-0.0,true,null]}"#).unwrap();
    let value = scalar.to_value().unwrap();
    assert_eq!(
        utf8(compact(&value).unwrap()),
        utf8(compact_tree(&scalar, false).unwrap())
    );
    assert_eq!(OrdinaryValue::from_value(&value).unwrap(), scalar);
}
#[test]
fn tree_duplicate_keys_and_codepoint_sort_include_surrogate_keys() {
    let tree = ordinary_tree(br#"{"z":1,"\ud800":2,"a":3,"\ud800":4,"\ud83d\ude00":5}"#).unwrap();
    assert_eq!(
        utf8(compact_tree(&tree, true).unwrap()),
        r#"{"z":1,"\ud800":4,"a":3,"\ud83d\ude00":5}"#
    );
    assert_eq!(
        utf8(sorted_compact_tree(&tree, true).unwrap()),
        r#"{"a":3,"z":1,"\ud800":4,"\ud83d\ude00":5}"#
    );
    assert!(tree.to_value().is_err());
}
#[test]
fn escaped_pairs_combine_but_literal_surrogatepass_codepoints_do_not() {
    let paired = ordinary_tree(br#""\ud83d\ude00""#).unwrap();
    assert_eq!(paired.as_scalar_str().as_deref(), Some("😀"));
    let unpaired = ordinary_tree(br#""\ud800\u0041""#).unwrap();
    assert_eq!(
        unpaired.as_python_str().unwrap().code_points(),
        &[0xd800, 0x41]
    );
    let literal = ordinary_tree(b"\"\xed\xa0\xbd\xed\xb8\x80\"").unwrap();
    assert_eq!(
        literal.as_python_str().unwrap().code_points(),
        &[0xd83d, 0xde00]
    );
    assert!(compact_tree(&literal, false).is_err());
}
#[test]
fn utf16_and_utf32_surrogatepass_match_python_byte_decoding() {
    let utf16 = b"\xff\xfe\x22\x00\x00\xd8\x22\x00";
    let utf32 = b"\xff\xfe\x00\x00\x22\x00\x00\x00\x00\xd8\x00\x00\x22\x00\x00\x00";
    for raw in [utf16.as_slice(), utf32.as_slice()] {
        let tree = ordinary_tree(raw).unwrap();
        assert_eq!(tree.as_python_str().unwrap().code_points(), &[0xd800]);
        assert_eq!(utf8(compact_tree(&tree, true).unwrap()), r#""\ud800""#);
    }
    for raw in [
        b"\"\xc0\x80\"".as_slice(),
        b"\"\xf4\x90\x80\x80\"",
        b"\"\xe0\x80\x80\"",
        b"\xff\xfe\x22",
    ] {
        assert!(ordinary_tree(raw).is_err());
    }
}
#[test]
fn tree_number_grammar_rejects_extensions_python_json_does_not_accept() {
    for raw in [
        "-NaN",
        "+NaN",
        "+Infinity",
        "inf",
        "nan",
        "01",
        "-01",
        "1.",
        "1e",
        "1e+",
        "[1,]",
        "{\"a\":1,}",
        "NaNNaN",
        "{NaN:1}",
        "\u{a0}null",
    ] {
        assert!(ordinary_tree(raw.as_bytes()).is_err(), "{raw}");
    }
    for (raw, expected) in [
        ("-0", "0"),
        ("-1e400", "-Infinity"),
        ("-1e-400", "-0.0"),
        ("1e-5", "1e-05"),
        ("1e15", "1000000000000000.0"),
    ] {
        assert_eq!(
            utf8(compact_tree(&ordinary_tree(raw.as_bytes()).unwrap(), false).unwrap()),
            expected
        );
    }
}
#[test]
fn gateway_prompt_shapes_keep_their_different_surrogate_output_behavior() {
    let body = ordinary_tree(br#"{"prompt":{"nested":"\ud800"}}"#).unwrap();
    assert_eq!(
        python_str_tree(body.get("prompt").unwrap())
            .to_utf8()
            .unwrap(),
        "{'nested': '\\ud800'}"
    );
    let body = ordinary_tree(br#"{"input":{"nested":"\ud800"}}"#).unwrap();
    assert!(
        dumps_tree(body.get("input").unwrap(), false, true)
            .unwrap()
            .to_utf8()
            .is_err()
    );
    let body = ordinary_tree(br#"{"prompt":"safe","ignored":"\ud800"}"#).unwrap();
    assert_eq!(
        python_str_tree(body.get("prompt").unwrap())
            .to_utf8()
            .unwrap(),
        "safe"
    );
}
#[test]
fn tree_mutation_never_coerces_unsupported_values() {
    let mut tree = OrdinaryValue::object();
    tree.insert("payload", ordinary_tree(b"[NaN,Infinity]").unwrap())
        .unwrap();
    tree.insert("name", OrdinaryValue::String("record".into()))
        .unwrap();
    tree.insert("payload", ordinary_tree(b"-Infinity").unwrap())
        .unwrap();
    assert_eq!(
        utf8(compact_tree(&tree, false).unwrap()),
        r#"{"payload":-Infinity,"name":"record"}"#
    );
    assert!(PythonString::from_code_points(vec![0x110000]).is_err());
    let mut prompt = PythonString::from_code_points(vec![0x41, 0xd800, 0x42]).unwrap();
    prompt.truncate(1);
    assert_eq!(prompt.to_utf8().unwrap(), "A");
}

#[test]
fn strict_semantic_json_uses_utf8_str_not_python_bytes_encoding_detection() {
    let mut bom = b"\xef\xbb\xbf".to_vec();
    bom.extend_from_slice(b"{\"x\":1}");
    assert!(ordinary_tree(&bom).is_ok());
    assert!(strict(&bom).is_err());
    let utf16 = "{\"x\":1}"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    assert!(ordinary_tree(&utf16).is_ok());
    assert!(strict(&utf16).is_err());
    let utf32 = "{\"x\":1}"
        .chars()
        .flat_map(|c| (c as u32).to_be_bytes())
        .collect::<Vec<_>>();
    assert!(ordinary_tree(&utf32).is_ok());
    assert!(strict(&utf32).is_err());
    assert_eq!(strict(b"{\"x\":1}").unwrap(), json!({"x":1}));
}
#[test]
fn ordinary_payload_only_falls_back_for_encoding_and_syntax_errors() {
    use traceguard_core::json_compat::{OrdinaryJsonError, OrdinaryJsonErrorKind};
    let error = payload_tree("9".repeat(4301).as_bytes()).unwrap_err();
    assert_eq!(
        error.downcast_ref::<OrdinaryJsonError>().unwrap().kind,
        OrdinaryJsonErrorKind::IntegerLimit
    );
    assert!(payload_tree(b"[1,]").unwrap().get("raw").is_some());
    assert!(payload_tree(b"\xffinvalid").unwrap().get("raw").is_some());
}
#[test]
fn disposable_rule_projection_preserves_strings_but_cannot_cross_typed_boundaries() {
    let tree = ordinary_tree(br#"{"tenant":"acme","other":[NaN,Infinity,"NaN",1.0]}"#).unwrap();
    assert_eq!(
        tree.scalar_rule_projection().unwrap(),
        json!({"tenant":"acme","other":[null,null,"NaN",1.0]})
    );
    assert!(tree.to_value().is_err());
    assert_eq!(
        utf8(compact_tree(&tree, false).unwrap()),
        r#"{"tenant":"acme","other":[NaN,Infinity,"NaN",1.0]}"#
    );
    assert!(
        ordinary_tree(br#"{"cmd":"read /app/.env\ud800"}"#)
            .unwrap()
            .scalar_rule_projection()
            .is_err()
    );
}
#[test]
fn python_json_equality_preserves_principal_facts_without_lossy_numeric_coercion() {
    use traceguard_core::json_compat::python_equal_tree;
    for (a, b, expected) in [
        (
            r#"{"a":1,"b":[true,NaN]}"#,
            r#"{"b":[1,NaN],"a":1.0}"#,
            true,
        ),
        ("NaN", "NaN", false),
        ("Infinity", "Infinity", true),
        ("-Infinity", "Infinity", false),
        ("9007199254740993", "9007199254740993.0", false),
        ("9007199254740992", "9007199254740993.0", true),
        ("100000000000000000000000", "1e23", false),
        ("99999999999999991611392", "1e23", true),
        ("-0.0", "0", true),
        ("true", "1.0", true),
        ("false", "0.0", true),
        (
            r#"{"sub":"user","extra":NaN}"#,
            r#"{"sub":"user","extra":null}"#,
            false,
        ),
    ] {
        assert_eq!(
            python_equal_tree(
                &ordinary_tree(a.as_bytes()).unwrap(),
                &ordinary_tree(b.as_bytes()).unwrap()
            ),
            expected,
            "{a} vs {b}"
        );
    }
}
