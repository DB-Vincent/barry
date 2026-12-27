//! What the model gets back from a command that does not simply finish.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use barry_core::Agent;
use barry_core::config::Config;
use barry_protocol::{ApprovalChoice, Message, StopReason};
use barry_testkit::scripted::Reply;
use barry_testkit::{ScriptedApprover, ScriptedProvider};
use futures::channel::mpsc;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// Run one unsandboxed command and return its tool result.
async fn result_of(command: &str, timeout_secs: u64) -> String {
    let provider = Arc::new(ScriptedProvider::new(vec![
        Reply::Tool {
            name: "bash".to_string(),
            arguments: serde_json::json!({ "command": command, "timeout_secs": timeout_secs }),
        },
        Reply::Text {
            content: "done".to_string(),
        },
    ]));
    let config = Config {
        sandbox_unsandboxed: true,
        ..Config::default()
    };
    let policy = barry_policy::Policy::new(barry_policy::PolicyConfig {
        cwd: std::env::temp_dir().join("barry-test-policy-cwd"),
        home: std::env::temp_dir().join("barry-test-policy-home"),
        extra_writable: vec![],
        read_deny: vec![],
        protected: vec![],
        rules: vec![],
        network: true,
    })
    .unwrap();
    let approver = Arc::new(ScriptedApprover::new(vec![ApprovalChoice::Once]));
    let mut agent = Agent::new(config, provider.clone(), approver, policy).unwrap();
    let (tx, _rx) = mpsc::channel(32);
    let stop = agent.run_turn("go", tx, CancellationToken::new()).await;
    assert_eq!(stop.unwrap(), StopReason::Stop);
    match provider.seen_requests()[1].messages.last().unwrap() {
        Message::Tool { content, .. } => content.clone(),
        other => panic!("expected a tool result, got {other:?}"),
    }
}

/// Given a command prints something and then hangs, when it times out, then
/// the model gets what was printed on both streams.
#[tokio::test]
async fn a_timeout_keeps_the_output_so_far() {
    let result = result_of("echo 3 tests failed; echo a warning >&2; sleep 60", 1).await;
    assert!(result.contains("timed out after 1s"), "{result}");
    assert!(result.contains("stdout: 3 tests failed"), "{result}");
    assert!(result.contains("stderr: a warning"), "{result}");
}

/// Given a command leaves a process in the background, then the result comes
/// at once and says so, and the process survives writing to its output.
#[tokio::test]
async fn a_background_process_does_not_block_the_command() {
    let dir = tempfile::tempdir().unwrap();
    let mark = dir.path().join("alive");
    let command = format!(
        "(sleep 1; echo late; echo later; touch {}) & echo started",
        mark.display()
    );
    let start = std::time::Instant::now();
    let result = result_of(&command, 30).await;
    assert!(start.elapsed().as_millis() < 900, "{:?}", start.elapsed());
    assert!(result.contains("exit_code: 0"), "{result}");
    assert!(result.contains("stdout: started"), "{result}");
    assert!(
        result.contains("still running in the background"),
        "{result}"
    );
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    assert!(mark.exists(), "the process was killed by its own output");
}

/// Given a command that finishes normally, then no such note is added.
#[tokio::test]
async fn a_finished_command_has_no_background_note() {
    let result = result_of("sleep 0.1 & wait; echo done", 30).await;
    assert!(result.contains("stdout: done"), "{result}");
    assert!(!result.contains("background"), "{result}");
}

/// Given barry's runtime ends, then what still runs in the background ends too.
#[test]
fn a_background_process_ends_with_barry() {
    let dir = tempfile::tempdir().unwrap();
    let mark = dir.path().join("alive");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let command = format!("(sleep 1; touch {}) & echo started", mark.display());
    runtime.block_on(result_of(&command, 30));
    drop(runtime);
    std::thread::sleep(std::time::Duration::from_millis(1500));
    assert!(!mark.exists());
}
