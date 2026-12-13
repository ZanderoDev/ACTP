use actp_rs::{ACTPBroker, IntegrityLevel, ReaderSet, ToolSpec};
use serde_json::Value;

#[test]
fn shared_read_profile() {
    let data: Value = serde_json::from_str(include_str!("cases.json")).unwrap();
    let cases = data["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let mut broker = ACTPBroker::new("internal_ops");
        let rows = data["rows"].clone();
        broker.register_tool(ToolSpec::read_only(
            "logs.query",
            IntegrityLevel::Trusted,
            ReaderSet::Public,
            move |_| Ok(rows.clone()),
        ));
        let result = broker.run(case[1].as_str().unwrap());
        assert!(result.ok, "{}", case[0]);
        assert_eq!(result.val.as_ref(), Some(&case[2]), "{}", case[0]);
    }
    println!("{} shared cases passed", cases.len());
}
