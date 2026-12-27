//! A reply that reaches the output limit is continued instead of ending the run.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use barry_testkit::{FakeLlm, Reply};

fn cut(delta: &str) -> Reply {
    Reply::RawSse {
        sse: format!(
            "data: {{\"choices\":[{{\"delta\":{delta}}}]}}\n\ndata: {{\"choices\":[{{\"finish_reason\":\"length\"}}]}}\n\ndata: [DONE]\n\n"
        ),
    }
}

async fn run(replies: Vec<Reply>) -> (std::process::Output, FakeLlm, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let llm = FakeLlm::start(replies).await;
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
    (out, llm, dir)
}

/// Given a text answer is cut off, then the model is asked to continue and
/// both parts are in the output.
#[tokio::test(flavor = "multi_thread")]
async fn a_cut_answer_is_continued() {
    let done = Reply::Text {
        content: "second half".into(),
    };
    let (out, llm, _dir) = run(vec![cut("{\"content\":\"first half, \"}"), done]).await;
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(text.contains("first half, second half"), "{text}");
    let messages = llm.requests()[1]["messages"].as_array().unwrap().clone();
    assert_eq!(messages[2]["content"], "first half, ");
    assert!(
        messages[3]["content"]
            .as_str()
            .unwrap()
            .contains("cut off at the output limit")
    );
}

/// Given a tool call is cut off, then it does not run, and the history the
/// model gets next has no call without a result and no empty message.
#[tokio::test(flavor = "multi_thread")]
async fn a_cut_tool_call_does_not_run() {
    let call = "{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"bash\",\"arguments\":\"{\\\"command\\\":\\\"touch ran\\\"}\"}}]}";
    let done = Reply::Text {
        content: "done".into(),
    };
    let (out, llm, dir) = run(vec![cut(call), done]).await;
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(!dir.path().join("ran").exists());
    let messages = llm.requests()[1]["messages"].as_array().unwrap().clone();
    assert!(messages.iter().all(|m| m["role"] != "assistant"));
}

/// Given every reply is cut off, then the run fails after a few tries.
#[tokio::test(flavor = "multi_thread")]
async fn a_model_that_never_finishes_fails_the_run() {
    let replies = (0..6).map(|_| cut("{\"content\":\"a\"}")).collect();
    let (out, llm, _dir) = run(replies).await;
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(llm.requests().len(), 4);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(err.contains("output limit 4 times"), "{err}");
}
