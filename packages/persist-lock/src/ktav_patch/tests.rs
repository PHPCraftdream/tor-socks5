use serde::{Deserialize, Serialize};

use super::{render_update, SYNC_CALLS, SYNC_UNCHANGED};

fn reset_sync_counters() {
    SYNC_CALLS.with(|calls| calls.set(0));
    SYNC_UNCHANGED.with(|count| count.set(0));
}

fn sync_calls() -> usize {
    SYNC_CALLS.with(std::cell::Cell::get)
}

fn sync_unchanged() -> usize {
    SYNC_UNCHANGED.with(std::cell::Cell::get)
}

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
fn a_single_record_is_appended_around_an_outer_comment() {
    let commented = "listen: 127.0.0.1\n\
port: 8080\n\
## the roster lives here\n\
accounts: [\n\
\t## the first account\n\
\t{\n\
\t\tname: alice\n\
\t\tenabled: true\n\
\t}\n\
]\n";
    let mut state = parsed(commented);
    state.accounts.push(account("carol", true));
    let text = render_update(Some(commented), &state, "").unwrap();
    assert!(text.contains("## the roster lives here"), "{text}");
    assert!(text.contains("## the first account"), "{text}");
    assert_eq!(parsed(&text), state);
}

#[test]
fn nonadjacent_records_are_cut_out_and_the_comments_stay() {
    let mut state = doc();
    state.accounts = vec![account("bob", false)];
    let text = render_update(Some(HAND_EDITED), &state, "").unwrap();
    assert!(text.contains("## Main listener, do not touch."), "{text}");
    assert!(text.contains("name: bob"), "{text}");
    assert!(!text.contains("name: alice"), "{text}");
    assert_eq!(parsed(&text), state);
}

#[test]
fn nonadjacent_records_are_cut_out_with_a_comment_inside() {
    let commented = "listen: 127.0.0.1\n\
port: 8080\n\
accounts: [\n\
\t## the first account\n\
\t{\n\
\t\tname: alice\n\
\t\tenabled: true\n\
\t}\n\
\t{\n\
\t\tname: bob\n\
\t\t## the middle account\n\
\t\tenabled: false\n\
\t}\n\
\t{\n\
\t\tname: carol\n\
\t\tenabled: true\n\
\t}\n\
]\n";
    // Drop the first and last records: the cut indices are not adjacent.
    let mut state = parsed(commented);
    state.accounts = vec![account("bob", false)];
    let text = render_update(Some(commented), &state, "").unwrap();
    assert!(text.contains("## the middle account"), "{text}");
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Server {
    host: String,
    port: u16,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Nested {
    name: String,
    server: Server,
    tags: Vec<String>,
}

fn nested() -> Nested {
    Nested {
        name: "edge".to_owned(),
        server: Server {
            host: "127.0.0.1".to_owned(),
            port: 1080,
        },
        tags: vec!["alpha".to_owned(), "beta".to_owned()],
    }
}

/// A nested object written as dotted keys, comments between the settings.
const DOTTED: &str = "## The proxy.\n\
name: edge\n\
## Where it listens.\n\
server.host: 127.0.0.1\n\
server.port: 1080\n\
tags: [\n\
\talpha\n\
\tbeta\n\
]\n";

fn parse_as<T: serde::de::DeserializeOwned>(text: &str) -> T {
    ktav::from_str(text).expect("the text is a valid document")
}

#[test]
fn a_dotted_key_is_edited_in_place() {
    assert_eq!(parse_as::<Nested>(DOTTED), nested());
    let mut state = nested();
    state.server.port = 2080;
    let text = render_update(Some(DOTTED), &state, "").unwrap();
    assert!(text.contains("## The proxy."), "{text}");
    assert!(text.contains("## Where it listens."), "{text}");
    assert_eq!(parse_as::<Nested>(&text), state);
}

#[test]
fn an_element_of_an_array_of_scalars_is_replaced_in_place() {
    let mut state = nested();
    state.tags[1] = "gamma".to_owned();
    let text = render_update(Some(DOTTED), &state, "").unwrap();
    assert!(text.contains("## The proxy."), "{text}");
    assert!(text.contains("gamma") && !text.contains("beta"), "{text}");
    assert_eq!(parse_as::<Nested>(&text), state);
}

#[test]
fn an_element_of_an_array_of_scalars_is_cut_out() {
    let mut state = nested();
    state.tags.remove(0);
    let text = render_update(Some(DOTTED), &state, "").unwrap();
    assert!(text.contains("## The proxy."), "{text}");
    assert_eq!(parse_as::<Nested>(&text), state);
}

#[test]
fn the_order_of_the_keys_in_the_file_does_not_matter() {
    let reordered = "tags: [\n\
\talpha\n\
\tbeta\n\
]\n\
## Where it listens.\n\
server.port: 1080\n\
server.host: 127.0.0.1\n\
name: edge\n";
    assert_eq!(parse_as::<Nested>(reordered), nested());
    let text = render_update(Some(reordered), &nested(), "## header\n").unwrap();
    assert_eq!(text, reordered);
}

#[test]
fn crlf_line_endings_stay() {
    let crlf = HAND_EDITED.replace('\n', "\r\n");
    assert_eq!(parsed(&crlf), doc());
    let mut state = doc();
    state.port = 9090;
    let text = render_update(Some(&crlf), &state, "").unwrap();
    assert!(text.contains("## Main listener, do not touch."), "{text}");
    assert!(
        !text.replace("\r\n", "").contains('\n'),
        "a bare LF crept in: {text:?}"
    );
    assert_eq!(parsed(&text), state);
}

#[test]
fn one_changed_leaf_among_unchanged_ones_enters_sync_only_for_the_change() {
    // Deterministic counterfactual for skipping: the root object, the
    // `accounts` array, the changed record and the changed leaf are the
    // only containers visited on the way to that leaf; every unchanged
    // key and every unchanged array element is filtered out by its
    // parent before a call is made, so nothing is counted as unchanged
    // inside `sync` either.
    reset_sync_counters();
    let mut state = doc();
    state.accounts[0].enabled = false;
    let text = render_update(Some(HAND_EDITED), &state, "").unwrap();
    assert_eq!(sync_calls(), 4, "root, accounts array, record, leaf");
    assert_eq!(sync_unchanged(), 0);
    assert_eq!(parsed(&text), state);

    // Saving the state back unchanged reaches `sync` once and stops there.
    reset_sync_counters();
    let again = render_update(Some(&text), &state, "").unwrap();
    assert_eq!(sync_calls(), 1);
    assert_eq!(sync_unchanged(), 1);
    assert_eq!(again, text);
}

#[test]
fn the_last_record_removed_leaves_an_empty_list() {
    let mut state = doc();
    state.accounts.clear();
    let text = render_update(Some(HAND_EDITED), &state, "").unwrap();
    assert_eq!(parsed(&text), state);
}

#[test]
fn a_comment_inside_a_removed_record_still_yields_the_state() {
    let commented = "listen: 127.0.0.1\n\
port: 8080\n\
accounts: [\n\
\t{\n\
\t\tname: alice\n\
\t\t## the first account\n\
\t\tenabled: true\n\
\t}\n\
\t{\n\
\t\tname: bob\n\
\t\tenabled: false\n\
\t}\n\
]\n";
    assert_eq!(parsed(commented), doc());
    let mut state = doc();
    state.accounts.remove(0);
    let text = render_update(Some(commented), &state, "## header\n").unwrap();
    assert_eq!(parsed(&text), state);
}

#[test]
fn several_changes_at_once_are_all_applied() {
    let mut state = doc();
    state.port = 9090;
    state.note = Some("moved".to_owned());
    state.accounts[0].enabled = false;
    state.accounts.remove(1);
    let text = render_update(Some(HAND_EDITED), &state, "").unwrap();
    assert_eq!(parsed(&text), state);
}

#[test]
fn the_result_of_one_update_is_a_stable_base_for_the_next() {
    let mut state = doc();
    state.port = 9090;
    let first = render_update(Some(HAND_EDITED), &state, "").unwrap();
    let again = render_update(Some(&first), &state, "").unwrap();
    assert_eq!(again, first);
    state.port = 8080;
    let back = render_update(Some(&first), &state, "").unwrap();
    assert_eq!(parsed(&back), state);
    assert!(
        back.contains("## The port is forwarded on the router."),
        "{back}"
    );
}
