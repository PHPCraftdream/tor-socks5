use super::*;

#[test]
fn max_connections_defaults_to_256_and_accepts_the_supported_range() {
    assert_eq!(Config::default().security.max_connections, 256);
    for value in [16, 256, 4096] {
        let cfg: Config = ktav::from_str(&format!("security.max_connections: {value}\n"))
            .expect("value in 16..=4096 parses");
        assert_eq!(cfg.security.max_connections, value);
    }
    let omitted: Config = ktav::from_str("listen: 127.0.0.1:1080\n").unwrap();
    assert_eq!(omitted.security.max_connections, 256);
}

#[test]
fn max_connections_outside_the_range_is_rejected_when_parsed() {
    for value in ["0", "8", "15", "4097", "5000", "-1", "65536"] {
        let err = ktav::from_str::<Config>(&format!("security.max_connections: {value}\n"))
            .expect_err("value outside 16..=4096 must be rejected at parse time");
        let message = format!("{err:#}");
        assert!(message.contains("max_connections"), "{value}: {message}");
    }
    let err = ktav::from_str::<Config>("security.max_connections: many\n")
        .expect_err("non-integer max_connections is rejected");
    assert!(format!("{err:#}").contains("max_connections"));
}
