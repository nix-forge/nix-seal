use serde_json::{Value, json};

use super::Document;

fn entry(name: &str) -> Value {
    json!({
        "name": name, "file": "/f", "owner": null, "group": "mail", "mode": "0440",
        "restart": ["a.service"], "reload": [],
    })
}

fn valid() -> Value {
    json!({
        "version": 1, "target": "alice@desktop", "manifest": "/m", "signature": "/s",
        "signers": [], "trustedSigners": ["0".repeat(128)], "identity": "/i",
        "root": "/r", "instance": "current",
        "secrets": [entry("a"), entry("b/c")], "templates": [entry("a")],
    })
}

/// The reason for refusing a document, or "" if it is accepted.
fn problem(document: Value) -> String {
    match serde_json::from_value::<Document>(document) {
        Ok(document) => document.check().err().unwrap_or_default(),
        Err(error) => error.to_string(),
    }
}

/// `valid()` with one field replaced; the path is a JSON pointer.
fn with(pointer: &str, value: Value) -> Value {
    let mut document = valid();
    *document.pointer_mut(pointer).unwrap() = value;
    document
}

#[test]
fn reads_every_field() {
    assert_eq!(problem(valid()), "");
    let document: Document = serde_json::from_value(valid()).unwrap();
    let entry = &document.secrets[0];
    assert_eq!(
        (entry.owner.as_deref(), entry.group.as_deref()),
        (None, Some("mail"))
    );
    assert_eq!(entry.mode, 0o440);
    assert_eq!(entry.restart, ["a.service"]);
}

#[test]
fn every_field_is_required_and_no_other_is_known() {
    for (pointer, count) in [("", 11), ("/secrets/0", 7), ("/templates/0", 7)] {
        let object = |document: &mut Value| -> serde_json::Map<String, Value> {
            document
                .pointer(pointer)
                .unwrap()
                .as_object()
                .unwrap()
                .clone()
        };
        let fields = object(&mut valid());
        assert_eq!(fields.len(), count);
        for field in fields.keys() {
            let mut document = valid();
            let map = document
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap();
            map.remove(field);
            assert_eq!(problem(document), format!("missing field `{field}`"));
        }
        let mut document = valid();
        document.pointer_mut(pointer).unwrap()["surprise"] = json!(1);
        assert!(problem(document).starts_with("unknown field `surprise`"));
    }
}

#[test]
fn refuses_unsafe_values() {
    for (pointer, value, expected) in [
        ("/version", json!(2), "version 2 is not supported"),
        ("/instance", json!(""), "instance must be a lowercase word"),
        (
            "/instance",
            json!("a-1"),
            "instance must be a lowercase word",
        ),
        (
            "/instance",
            json!("../x"),
            "instance must be a lowercase word",
        ),
        ("/target", json!("a/b"), "invalid admin or target name"),
        ("/trustedSigners/0", json!("00"), "a fingerprint must be"),
        ("/secrets/0/name", json!("../x"), "invalid secret name"),
        ("/templates/0/name", json!("/etc/x"), "invalid secret name"),
        ("/secrets/0/mode", json!("400"), "a mode must be"),
        ("/secrets/0/mode", json!("4755"), "a mode must be"),
        ("/secrets/0/mode", json!("0048"), "a mode must be"),
        ("/secrets/0/mode", json!("00400"), "a mode must be"),
        ("/secrets/0/restart/0", json!(""), "\"\" is not a unit name"),
        (
            "/secrets/0/restart/0",
            json!("a b"),
            "\"a b\" is not a unit name",
        ),
        (
            "/templates/0/reload",
            json!(["a\nrestart b"]),
            "is not a unit name",
        ),
        (
            "/templates/0/reload",
            json!(["a\u{1}"]),
            "is not a unit name",
        ),
        ("/secrets/1/name", json!("a"), "a is listed twice"),
        (
            "/secrets/1/name",
            json!("a/b/c"),
            "a/b/c lies below another name",
        ),
    ] {
        let text = problem(with(pointer, value));
        assert!(text.contains(expected), "{pointer}: expected {expected}");
    }
    let mut templates = valid();
    templates["templates"] = json!([entry("x/y"), entry("x")]);
    assert_eq!(problem(templates), "x/y lies below another name");
}
