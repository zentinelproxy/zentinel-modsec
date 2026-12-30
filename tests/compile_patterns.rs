//! `CompiledRuleset::compile_patterns` compiles every `@rx` pattern a request
//! would otherwise compile, and returns those that cannot be built. Compiling
//! is told apart by what the thread allocates, as it allocates the program.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

mod common;

use zentinel_modsec::ModSecurity;

thread_local! {
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
}

struct CountingAllocator;

// SAFETY: every operation delegates unchanged to the system allocator; the
// thread-local counter neither allocates nor inspects allocated memory.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = ALLOCATED.try_with(|bytes| bytes.set(bytes.get() + layout.size()));
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// Bytes `run` allocates.
fn allocated(run: impl FnOnce()) -> usize {
    let before = ALLOCATED.get();
    run();
    ALLOCATED.get() - before
}

/// The rules that match a request with the argument `a`.
fn matched(engine: &ModSecurity, a: &str) -> Vec<String> {
    let mut tx = engine.new_transaction();
    tx.process_uri(&format!("/?a={a}"), "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.matched_rules().to_vec()
}

fn load(rules: &str) -> ModSecurity {
    ModSecurity::from_string(&format!("SecRuleEngine On\n{rules}")).unwrap()
}

/// The rule ID and pattern of what `compile_patterns` returns.
fn unbuildable(engine: &ModSecurity) -> Vec<(Option<String>, String)> {
    let unbuildable = engine.ruleset().compile_patterns();
    unbuildable
        .into_iter()
        .map(|failure| match failure.error {
            zentinel_modsec::Error::RegexCompile { pattern, .. } => (failure.rule_id, pattern),
            other => panic!("{other}"),
        })
        .collect()
}

/// Valid syntax, but larger than the `regex` crate builds.
const TOO_LARGE: &str = r"\w{0,100000}";

#[test]
fn requests_compile_nothing_after_compile_patterns() {
    let load_chain = || {
        load(
            r#"
SecRule ARGS:a "@rx ^\w{1,200}(?:one|two)$" "id:1,phase:1,pass,chain"
  SecRule ARGS:a "@rx ^[a-z]{1,200}two$" "t:none"
"#,
        )
    };
    let lazy = load_chain();
    let first = allocated(|| assert_eq!(matched(&lazy, "xtwo"), ["1"]));
    drop(lazy);
    let engine = load_chain();
    let compiling = allocated(|| assert!(engine.ruleset().compile_patterns().is_empty()));
    let after = allocated(|| assert_eq!(matched(&engine, "xtwo"), ["1"]));
    assert!(
        first > compiling && compiling > 10 * after,
        "first request {first} bytes, compile_patterns {compiling}, request after it {after}"
    );
    let again = allocated(|| assert!(engine.ruleset().compile_patterns().is_empty()));
    assert_eq!(again, 0);
}

#[test]
fn unbuildable_patterns_are_returned_with_their_rule() {
    let engine = load(&format!(
        r#"
SecRule ARGS:a "@rx {TOO_LARGE}" "id:1,phase:1,pass"
SecRule ARGS:a "@rx attack" "id:2,phase:1,pass,chain"
  SecRule ARGS:a "@rx attack" "chain"
    SecRule ARGS:a "@rx {TOO_LARGE}!" "t:none"
SecRule ARGS:a "@rx attack" "id:3,phase:1,pass"
SecRule ARGS:a "@rx {TOO_LARGE}?" "id:4,phase:2,pass"
"#
    ));
    let expected = [
        (Some("1".to_string()), TOO_LARGE.to_string()),
        (Some("2".to_string()), format!("{TOO_LARGE}!")),
        (Some("4".to_string()), format!("{TOO_LARGE}?")),
    ];
    assert_eq!(unbuildable(&engine), expected);
    assert_eq!(matched(&engine, "attack!"), ["3"]);
    assert_eq!(unbuildable(&engine), expected);
}

#[test]
fn a_returned_pattern_is_not_logged_as_well() {
    let rules = format!(r#"SecRule ARGS:a "@rx {TOO_LARGE}" "id:1,phase:1,pass""#);
    let logged = |log: String| log.matches("could not be compiled").count();
    let lazy = load(&rules);
    let ((), log) = common::capture_log(|| drop(matched(&lazy, "x")));
    assert_eq!(logged(log), 1);
    let engine = load(&rules);
    let ((), log) = common::capture_log(|| {
        assert_eq!(engine.ruleset().compile_patterns().len(), 1);
        matched(&engine, "x");
    });
    assert_eq!(logged(log), 0);
}

#[test]
fn a_pattern_with_a_macro_is_left_to_the_request() {
    // Unbuildable as written, which no request ever compiles
    let engine = load(&format!(
        r#"
SecAction "id:1,phase:1,pass,nolog,setvar:tx.max=9"
SecRule ARGS:a "@rx ^(?:{TOO_LARGE}|x)%{{tx.max}}$" "id:2,phase:1,pass"
SecRule ARGS:a "@rx ^y%{{tx.max}}$" "id:3,phase:1,pass"
"#
    ));
    assert_eq!(unbuildable(&engine), []);
    assert!(matched(&engine, "y9").contains(&"3".to_string()));
}
