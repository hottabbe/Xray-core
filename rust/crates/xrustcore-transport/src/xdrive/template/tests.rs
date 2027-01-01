use super::*;
use serde_json::json;

#[test]
fn jsonpath_is_object_only_and_substitution_is_not_recursive() {
    let value = json!({"a":{"b":"str","n":10},"array":["no"]});
    assert_eq!(field(&value, "a.b"), Some("str"));
    assert_eq!(field(&value, "a.n"), None);
    assert!(walk(&value, "array.0").is_none());
    assert!(walk(&value, "missing.name").is_none());
    assert_eq!(query("1 +&/=?é"), "1+%2B%26%2F%3D%3F%C3%A9");
    let op = json!({"url":"http://loop.test/{name}"});
    let t = Template::parse(Config {
        template: json!({"put":op,"get":op,"delete":op,
            "list":{"url":"https://loop.test/{prefix}","namesRegex":"(.+)"}})
        .to_string(),
        secrets: vec!["{other}".into()],
        ..Default::default()
    })
    .unwrap();
    let vars = Vars {
        data: "QQ==",
        ..Vars::default()
    };
    assert_eq!(
        t.subst(r#"{"content":"{data}","key":"{secret0}"}"#, vars, 512)
            .unwrap(),
        r#"{"content":"QQ==","key":"{other}"}"#
    );
    assert!(t.subst("{data}{data}", vars, 5).is_err());
    assert_eq!(
        t.subst("{secret00}{secret+0}{secret0}", vars, 80).unwrap(),
        "{secret00}{secret+0}{other}"
    );
}

#[test]
fn rejects_invalid_template_before_network_io() {
    let op = json!({"url":"https://loop.test/{name}"});
    let good = json!({"put":op,"get":op,"delete":op,
        "list":{"url":"https://loop.test/{prefix}","namesRegex":"(.+)"}});
    for (k, v) in [
        ("put", json!({})),
        ("get", json!({"url":"file:///not-an-adapter"})),
        (
            "auth",
            json!({"type":"oauth2","tokenUrl":"http://user:pass@loop.test"}),
        ),
        (
            "list",
            json!({"url":"http://loop.test","namesRegex":"no capture"}),
        ),
        ("list", json!({"url":"http://loop.test","namesRegex":"("})),
        (
            "list",
            json!({"url":"http://loop.test","namesRegex":"(.*)","nextPagePath":"next"}),
        ),
        (
            "delete",
            json!({"method":"DEL ETE","url":"http://loop.test"}),
        ),
        (
            "put",
            json!({"url":"http://loop.test","headers":{"x-foo":"invalid\nvalue"}}),
        ),
    ] {
        let mut def = good.clone();
        def[k] = v;
        assert!(
            Template::parse(Config {
                template: def.to_string(),
                ..Default::default()
            })
            .is_err()
        );
    }
}
