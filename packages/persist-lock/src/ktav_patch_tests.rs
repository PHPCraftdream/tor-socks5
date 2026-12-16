use serde::{Deserialize, Serialize};

use super::render_update;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Account {
    name: String,
    enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Doc {
    listen: String,
    port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    note: Option<String>,
    accounts: Vec<Account>,
}

fn account(name: &str, enabled: bool) -> Account {
    Account {
        name: name.to_owned(),
        enabled,
    }
}

fn doc() -> Doc {
    Doc {
        listen: "127.0.0.1".to_owned(),
        port: 8080,
        note: None,
        accounts: vec![account("alice", true), account("bob", false)],
    }
}

/// What a person keeps in the file: comments between the settings.
const HAND_EDITED: &str = "## Main listener, do not touch.\n\
listen: 127.0.0.1\n\
## The port is forwarded on the router.\n\
port: 8080\n\
accounts: [\n\
\t{\n\
\t\tname: alice\n\
\t\tenabled: true\n\
\t}\n\
\t{\n\
\t\tname: bob\n\
\t\tenabled: false\n\
\t}\n\
]\n";

fn parsed(text: &str) -> Doc {
    ktav::from_str(text).expect("the text is a valid document")
}

#[test]
fn a_missing_file_gets_the_header_and_the_canonical_text() {
    let text = render_update(None, &doc(), "## header\n").unwrap();
    assert!(text.starts_with("## header\n"), "{text}");
    assert_eq!(parsed(&text), doc());
}

#[test]
fn an_unchanged_state_leaves_the_file_byte_for_byte() {
    assert_eq!(parsed(HAND_EDITED), doc());
    let text = render_update(Some(HAND_EDITED), &doc(), "## header\n").unwrap();
    assert_eq!(text, HAND_EDITED);
}

#[test]
fn a_changed_value_keeps_the_comments() {
    let mut state = doc();
    state.port = 9090;
    let text = render_update(Some(HAND_EDITED), &state, "## header\n").unwrap();
    assert!(text.contains("## Main listener, do not touch."), "{text}");
    assert!(
        text.contains("## The port is forwarded on the router."),
        "{text}"
    );
    assert!(!text.contains("## header"), "{text}");
    assert_eq!(parsed(&text), state);
}

#[test]
fn a_changed_value_inside_a_record_keeps_the_comments() {
    let mut state = doc();
    state.accounts[1].enabled = true;
    let text = render_update(Some(HAND_EDITED), &state, "").unwrap();
    assert!(
        text.contains("## The port is forwarded on the router."),
        "{text}"
    );
    assert_eq!(parsed(&text), state);
}

#[test]
fn a_new_key_is_added_and_the_comments_stay() {
    let mut state = doc();
    state.note = Some("moved".to_owned());
    let text = render_update(Some(HAND_EDITED), &state, "").unwrap();
    assert!(text.contains("## Main listener, do not touch."), "{text}");
    assert_eq!(parsed(&text), state);
}

#[test]
fn a_removed_key_is_cut_out() {
    let with_note = format!("{HAND_EDITED}note: moved\n");
    assert_eq!(parsed(&with_note).note.as_deref(), Some("moved"));
    let text = render_update(Some(&with_note), &doc(), "").unwrap();
    assert!(text.contains("## Main listener, do not touch."), "{text}");
    assert_eq!(parsed(&text), doc());
}

#[test]
fn a_removed_record_is_cut_out() {
    let mut state = doc();
    state.accounts.remove(0);
    let text = render_update(Some(HAND_EDITED), &state, "").unwrap();
    assert!(text.contains("## Main listener, do not touch."), "{text}");
    assert_eq!(parsed(&text), state);
}

#[test]
fn an_added_record_is_written_even_when_the_array_has_to_be_replaced() {
    let mut state = doc();
    state.accounts.push(account("carol", true));
    let text = render_update(Some(HAND_EDITED), &state, "").unwrap();
    assert_eq!(parsed(&text), state);
}

#[test]
fn an_added_record_next_to_comments_inside_the_array_still_saves() {
    let commented = "listen: 127.0.0.1\n\
port: 8080\n\
accounts: [\n\
\t## the first account\n\
\t{\n\
\t\tname: alice\n\
\t\tenabled: true\n\
\t}\n\
]\n";
    let mut state = doc();
    state.accounts = vec![account("alice", true), account("carol", true)];
    let text = render_update(Some(commented), &state, "## header\n").unwrap();
    assert_eq!(parsed(&text), state);
}

#[test]
fn a_file_that_is_not_a_document_is_replaced() {
    let text = render_update(Some("listen: [\n"), &doc(), "## header\n").unwrap();
    assert!(text.starts_with("## header\n"), "{text}");
    assert_eq!(parsed(&text), doc());
}

#[test]
fn a_document_of_another_shape_is_rewritten_to_the_state() {
    let text = render_update(Some("unrelated: 1\n"), &doc(), "## header\n").unwrap();
    assert_eq!(parsed(&text), doc());
}
