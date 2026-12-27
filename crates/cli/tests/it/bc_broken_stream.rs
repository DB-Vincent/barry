//! A reply that breaks off halfway is a failed run, not a short answer.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use barry_testkit::{FakeLlm, Reply};

const TEXT: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"I will now\"}}]}\n\n";
const CALL: &str = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"touch ran\\\"}\"}}]}}]}\n\n";

async fn run(sse: &str) -> (std::process::Output, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let llm = FakeLlm::start(vec![Reply::RawSse { sse: sse.into() }]).await;
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "[sandbox]\nunsandboxed = true\n").unwrap();
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_barry"))
        .env("BARRY_CONFIG", &config)
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env("BARRY_BASE_URL", llm.uri())
        .current_dir(dir.path())
        .args(["-p", "go"])
        .output()
        .await
        .unwrap();
    (out, dir)
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Given the connection closes before a finish reason, then the run fails and
/// says why.
#[tokio::test(flavor = "multi_thread")]
async fn a_reply_that_breaks_off_fails_the_run() {
    let (out, _dir) = run(TEXT).await;
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(stderr(&out).contains("connection closed"), "{out:?}");
}

/// Given a tool call was streamed before the connection closed, then it does
/// not run: its arguments may be incomplete.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_from_a_broken_reply_does_not_run() {
    let (out, dir) = run(CALL).await;
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(!dir.path().join("ran").exists());
}

/// Given the server reports an error inside the stream, then the run fails
/// with the kind of error, and without the server's own text.
#[tokio::test(flavor = "multi_thread")]
async fn an_error_in_the_stream_fails_the_run() {
    let error = "data: {\"error\":{\"type\":\"overloaded_error\",\"message\":\"secret text\"}}\n\ndata: [DONE]\n\n";
    let (out, _dir) = run(&format!("{TEXT}{error}")).await;
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(stderr(&out).contains("overloaded_error"), "{out:?}");
    assert!(!stderr(&out).contains("secret text"), "{out:?}");
}

/// Given a server that never sends `[DONE]`, or one that sends no finish
/// reason, when the reply is otherwise complete, then the run succeeds.
#[tokio::test(flavor = "multi_thread")]
async fn a_complete_reply_needs_only_one_end_marker() {
    let reason = "data: {\"choices\":[{\"finish_reason\":\"stop\"}]}\n\n";
    for end in [reason, "data: [DONE]\n\n", "data: [DONE]"] {
        let (out, _dir) = run(&format!("{TEXT}{end}")).await;
        assert_eq!(out.status.code(), Some(0), "{end}: {out:?}");
    }
}
