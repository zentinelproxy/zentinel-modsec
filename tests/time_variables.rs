//! `TIME`, `TIME_EPOCH`, `TIME_DAY`, `TIME_HOUR`, `TIME_MIN`, `TIME_SEC`,
//! `TIME_WDAY`, `TIME_MON`, `TIME_YEAR` and `DURATION`, as libmodsecurity v3
//! gives them (`src/variables/time*.cc`, `duration.cc`): the local time read
//! when the rule runs, in the `strftime` format of each, and the seconds the
//! transaction has taken so far.

use chrono::{Datelike, Local};
use std::time::{SystemTime, UNIX_EPOCH};
use zentinel_modsec::parser::VariableName;
use zentinel_modsec::{ModSecurity, Transaction};

fn headers(rules: &str) -> Transaction {
    let engine = ModSecurity::from_string(&format!("SecRuleEngine DetectionOnly\n{rules}"))
        .expect("rules load");
    let mut tx = engine.new_transaction();
    tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx
}

/// What `name` holds in phase 1.
fn value(name: &str) -> String {
    let tx = headers(&format!(
        r#"SecRule {name} "@rx ^" "id:1,phase:1,pass,setvar:'tx.seen=%{{{name}}}'""#
    ));
    assert_eq!(tx.matched_rules(), ["1"], "{name} has no value");
    let data = &tx.matched_data()[0];
    assert_eq!(data.variable, name);
    data.value.clone()
}

fn digits(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_digit())
}

#[test]
fn the_time_variables_are_implemented() {
    for name in [
        VariableName::Time,
        VariableName::TimeEpoch,
        VariableName::TimeDay,
        VariableName::TimeHour,
        VariableName::TimeMin,
        VariableName::TimeSec,
        VariableName::TimeWday,
        VariableName::TimeMon,
        VariableName::TimeYear,
        VariableName::Duration,
    ] {
        assert!(name.is_implemented(), "{name:?}");
    }
}

#[test]
fn each_time_variable_has_the_format_of_modsecurity() {
    let time = value("TIME");
    let parts: Vec<_> = time.split(':').collect();
    assert_eq!(parts.len(), 3, "{time}");
    assert!(parts.iter().all(|part| digits(part, 2)), "{time}");

    // Two digits each, with a leading zero.
    for (name, max) in [
        ("TIME_DAY", 31),
        ("TIME_HOUR", 23),
        ("TIME_MIN", 59),
        ("TIME_SEC", 60),
    ] {
        let text = value(name);
        assert!(digits(&text, 2), "{name} = {text}");
        assert!(text.parse::<u32>().unwrap() <= max, "{name} = {text}");
    }

    // Monday is 1 and Sunday 7.
    let weekday = value("TIME_WDAY");
    assert!(matches!(
        weekday.as_str(),
        "1" | "2" | "3" | "4" | "5" | "6" | "7"
    ));

    // The month is not padded.
    let month = value("TIME_MON");
    assert!(!month.starts_with('0'), "{month}");
    assert!((1..=12).contains(&month.parse::<u32>().unwrap()), "{month}");

    assert!(digits(&value("TIME_YEAR"), 4));
}

#[test]
fn the_date_is_that_of_the_local_time_zone() {
    let before = Local::now();
    let (year, month, day, weekday) = (
        value("TIME_YEAR"),
        value("TIME_MON"),
        value("TIME_DAY"),
        value("TIME_WDAY"),
    );
    let after = Local::now();
    // Unless the day changed while the rules ran.
    if before.date_naive() == after.date_naive() {
        assert_eq!(year, before.year().to_string());
        assert_eq!(month, before.month().to_string());
        assert_eq!(day, format!("{:02}", before.day()));
        assert_eq!(weekday, before.weekday().number_from_monday().to_string());
    }
}

#[test]
fn time_epoch_is_the_seconds_since_the_unix_epoch() {
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let before = now();
    let epoch: u64 = value("TIME_EPOCH").parse().unwrap();
    assert!((before..=now()).contains(&epoch), "{epoch}");
}

#[test]
fn duration_is_the_seconds_since_the_transaction_began() {
    // Seconds with six decimals, as `std::to_string` writes a double.
    let duration = value("DURATION");
    let (seconds, fraction) = duration.split_once('.').expect("a decimal point");
    assert!(seconds.bytes().all(|b| b.is_ascii_digit()), "{duration}");
    assert!(digits(fraction, 6), "{duration}");
    assert!(duration.parse::<f64>().unwrap() < 60.0, "{duration}");

    // It goes on counting from one phase to the next.
    let engine = ModSecurity::from_string(
        r#"SecRuleEngine DetectionOnly
SecRule DURATION "@rx ^" "id:1,phase:1,pass,setvar:'tx.first=%{DURATION}'"
SecRule DURATION "@rx ^" "id:2,phase:2,pass""#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    tx.process_request_body().unwrap();
    let [first, second] = tx.matched_data() else {
        panic!("two matches");
    };
    let (first, second): (f64, f64) = (first.value.parse().unwrap(), second.value.parse().unwrap());
    assert!(second >= first + 0.02, "{first} then {second}");
}

#[test]
fn a_time_variable_expands_in_a_macro() {
    let tx = headers(
        r#"SecAction "id:1,phase:1,pass,setvar:'tx.year=%{TIME_YEAR}'"
SecRule TX:year "@rx ^[0-9]{4}$" "id:2,phase:1,pass""#,
    );
    assert_eq!(tx.matched_rules(), ["1", "2"]);
}
