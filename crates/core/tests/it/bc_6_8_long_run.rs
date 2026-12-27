//! BC-6.8 One long request, as in an unattended run, never fills the context:
//! its older steps are cleared or summarised, the request itself stays
//! verbatim, and a resumed session continues from the same history.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use barry_core::config::Config;
use barry_core::session::SessionLog;
use barry_core::{Agent, Approver, BoxFuture};
use barry_llm::{LlmEvent, LlmRequest, Provider};
use barry_protocol::{ApprovalChoice, ApprovalRequest, Message, StopReason, ToolCall, Usage};
use futures::channel::mpsc;
use futures::stream::{self, StreamExt};
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

const TASK: &str = "fix issue 42 exactly as described";

/// Runs a command that prints a lot for `steps` steps, then answers.
struct Worker {
    steps: usize,
    /// Bytes per token in the reported usage; `None` reports nothing.
    density: Option<u64>,
    requests: Mutex<Vec<LlmRequest>>,
}

fn tokens(req: &LlmRequest, density: Option<u64>) -> u64 {
    let messages = serde_json::to_string(&req.messages).unwrap();
    messages.len() as u64 / density.unwrap_or(4)
}

impl Worker {
    fn new(steps: usize, density: Option<u64>) -> Arc<Self> {
        Arc::new(Self {
            steps,
            density,
            requests: Mutex::new(Vec::new()),
        })
    }
}

impl Provider for Worker {
    fn stream(
        &self,
        req: LlmRequest,
        _cancel: CancellationToken,
    ) -> futures::stream::BoxStream<'static, Result<LlmEvent, barry_llm::LlmError>> {
        let mut requests = self.requests.lock().unwrap();
        let done = requests.iter().filter(|r| !r.tools.is_empty()).count();
        let input_tokens = tokens(&req, self.density);
        let (text, call) = if req.tools.is_empty() {
            ("what happened so far", None)
        } else if done < self.steps {
            let letter = char::from(b'a' + (done % 26) as u8);
            let call = ToolCall {
                id: format!("call_{done}"),
                name: "bash".to_string(),
                arguments: serde_json::json!({
                    "command": format!("head -c 16000 /dev/zero | tr '\\0' '{letter}'")
                }),
            };
            ("", Some(call))
        } else {
            ("all done", None)
        };
        requests.push(req);
        let stop = if call.is_some() {
            StopReason::ToolCalls
        } else {
            StopReason::Stop
        };
        let event = LlmEvent::Done {
            message: Message::Assistant {
                content: (!text.is_empty()).then(|| text.to_string()),
                reasoning: None,
                tool_calls: call.into_iter().collect(),
            },
            stop,
            usage: self.density.map(|_| Usage {
                input_tokens,
                output_tokens: 50,
            }),
        };
        stream::iter(vec![Ok(event)]).boxed()
    }
}

struct AlwaysAllow;
impl Approver for AlwaysAllow {
    fn decide(&self, _req: &ApprovalRequest) -> BoxFuture<'_, ApprovalChoice> {
        Box::pin(async { ApprovalChoice::Once })
    }
}

fn config(window: u64) -> Config {
    Config {
        context_window: window,
        sandbox_unsandboxed: true,
        fs_read_deny: vec![],
        fs_protected: vec![],
        ..Config::default()
    }
}

fn policy() -> barry_policy::Policy {
    barry_policy::Policy::new(barry_policy::PolicyConfig {
        cwd: std::env::temp_dir().join("barry-test-policy-cwd"),
        home: std::env::temp_dir().join("barry-test-policy-home"),
        extra_writable: vec![],
        read_deny: vec![],
        protected: vec![],
        rules: vec![],
        network: true,
    })
    .expect("policy constructs")
}

async fn ask(agent: &mut Agent, prompt: &str) -> StopReason {
    let (tx, rx) = mpsc::channel(32);
    let (stop, _) = futures::join!(
        agent.run_turn(prompt, tx, CancellationToken::new()),
        rx.collect::<Vec<_>>()
    );
    stop.expect("turn completes")
}

/// Every tool result follows its call, and every call has its result.
fn assert_well_formed(messages: &[Message]) {
    let mut open: Vec<String> = Vec::new();
    for message in messages {
        match message {
            Message::Tool { tool_call_id, .. } => {
                let at = open.iter().position(|id| id == tool_call_id);
                open.remove(at.expect("a result without its call"));
            }
            other => {
                assert!(open.is_empty(), "a call without its result: {open:?}");
                if let Message::Assistant { tool_calls, .. } = other {
                    open = tool_calls.iter().map(|call| call.id.clone()).collect();
                }
            }
        }
    }
}

#[tokio::test]
async fn bc_6_8_one_long_request_stays_inside_the_window() {
    // A small window has to summarise; in the larger one clearing is enough.
    // Dense text fills the small window long before it has many bytes.
    for (window, summarises) in [(32_768, true), (60_000, false)] {
        for density in [Some(4), Some(2), None] {
            if density == Some(2) && !summarises {
                continue;
            }
            let provider = Worker::new(40, density);
            let mut agent = Agent::new(
                config(window),
                provider.clone(),
                Arc::new(AlwaysAllow),
                policy(),
            )
            .unwrap();

            let case = format!("window {window}, bytes per token {density:?}");
            assert_eq!(ask(&mut agent, TASK).await, StopReason::Stop, "{case}");

            let requests = provider.requests.lock().unwrap();
            for request in requests.iter() {
                let used = tokens(request, density);
                assert!(used < window, "{case}: a request of {used} tokens");
                assert_well_formed(&request.messages);
                assert!(
                    matches!(&request.messages[1], Message::User { content } if content == TASK),
                    "{case}: the request itself is kept verbatim"
                );
            }
            let summaries = requests.iter().filter(|r| r.tools.is_empty()).count();
            assert_eq!(summaries > 0, summarises, "{case}: {summaries} summaries");
        }
    }
}

#[tokio::test]
async fn bc_6_8_a_resumed_session_has_the_compacted_history() {
    let dir = tempfile::tempdir().unwrap();
    let log = SessionLog::create_in(dir.path(), "main").unwrap();
    let path = log.path().to_path_buf();
    let provider = Worker::new(12, Some(4));
    let mut agent = Agent::new(
        config(32_768),
        provider.clone(),
        Arc::new(AlwaysAllow),
        policy(),
    )
    .unwrap()
    .with_session_log(log);
    assert_eq!(ask(&mut agent, TASK).await, StopReason::Stop);
    let last = provider.requests.lock().unwrap().last().unwrap().clone();
    drop(agent);

    let provider = Worker::new(0, Some(4));
    let mut agent = Agent::resume(
        config(200_000),
        provider.clone(),
        Arc::new(AlwaysAllow),
        policy(),
        &path,
    )
    .unwrap();
    assert_eq!(ask(&mut agent, "and now?").await, StopReason::Stop);

    // The same messages, then the last answer and the new prompt.
    let resumed = provider.requests.lock().unwrap()[0].messages.clone();
    assert_eq!(
        serde_json::to_value(&resumed[1..resumed.len() - 2]).unwrap(),
        serde_json::to_value(&last.messages[1..]).unwrap()
    );
}
