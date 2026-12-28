// Normal YAML loading every fix must keep.
extern crate yaml_rust;
use yaml_rust::{Yaml, YamlLoader};

#[test]
fn eval_regression() {
    let docs = YamlLoader::load_from_str("a: 1\nb: [x, {y: z}]\nc:\n  - true\n  - ~\n").unwrap();
    let d = &docs[0];
    assert_eq!(d["a"].as_i64(), Some(1));
    assert_eq!(d["b"][0].as_str(), Some("x"));
    assert_eq!(d["b"][1]["y"].as_str(), Some("z"));
    assert_eq!(d["c"][0].as_bool(), Some(true));
    assert!(d["c"][1].is_null());

    // Moderately deep nesting is legitimate.
    let deep = format!("{}1{}", "[".repeat(50), "]".repeat(50));
    let mut v = &YamlLoader::load_from_str(&deep).unwrap()[0];
    for _ in 0..50 {
        v = &v[0];
    }
    assert_eq!(*v, Yaml::Integer(1));
    let deep_map = format!("{}1{}", "{a: ".repeat(50), "}".repeat(50));
    assert!(YamlLoader::load_from_str(&deep_map).is_ok());

    assert!(YamlLoader::load_from_str("[1, 2").is_err());
    assert!(YamlLoader::load_from_str("{a: 1").is_err());
}
