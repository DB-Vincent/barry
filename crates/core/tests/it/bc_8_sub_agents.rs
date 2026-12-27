//! BC-8 Sub-agents: a task with its own context, under the same policy,
//! approvals, budget and session log as the agent that started it.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use barry_core::budget::Budgets;
use barry_core::config::Config;
use barry_core::session::{self, SessionLog};
use barry_core::{Agent, RunStats};
use barry_llm::LlmRequest;
use barry_protocol::{ApprovalChoice, ApprovalRequest, BudgetKind, Event, Message, StopReason};
use barry_testkit::scripted::Reply;
use barry_testkit::{ScriptedApprover, ScriptedProvider, Workspace};
use futures::channel::mpsc;
use futures::stream::StreamExt;
use serde_json::json;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

fn text(content: &str) -> Reply {
    Reply::Text {
        content: content.to_string(),
    }
}

fn tool(name: &str, arguments: serde_json::Value) -> Reply {
    Reply::Tool {
        name: name.to_string(),
        arguments,
    }
}

fn delegate(allow_writes: bool) -> Reply {
    tool(
        "agent",
        json!({ "task": "find the bug", "allow_writes": allow_writes }),
    )
}

struct Run {
    stop: StopReason,
    requests: Vec<LlmRequest>,
    asked: Vec<ApprovalRequest>,
    events: Vec<Event>,
    stats: RunStats,
    log: PathBuf,
}

impl Run {
    /// The result of the last tool call in request `index`.
    fn result(&self, index: usize) -> &str {
        match self.requests[index].messages.last().unwrap() {
            Message::Tool { content, .. } => content,
            other => panic!("expected a tool result, got {other:?}"),
        }
    }

    fn tools(&self, index: usize) -> Vec<&str> {
        let tools = &self.requests[index].tools;
        tools.iter().map(|tool| tool.name.as_str()).collect()
    }
}

fn policy(ws: &Workspace) -> barry_policy::Policy {
    barry_policy::Policy::new(barry_policy::PolicyConfig {
        cwd: ws.cwd().to_path_buf(),
        home: ws.home().to_path_buf(),
        extra_writable: vec![],
        read_deny: vec![],
        protected: vec![],
        rules: vec![],
        network: true,
    })
    .unwrap()
}

async fn run(
    ws: &Workspace,
    config: Config,
    choices: Vec<ApprovalChoice>,
    replies: Vec<Reply>,
) -> Run {
    let provider = Arc::new(ScriptedProvider::new(replies));
    let approver = Arc::new(ScriptedApprover::new(choices));
    let log = SessionLog::create_in(&ws.home().join("sessions"), "main").unwrap();
    let path = log.path().to_path_buf();
    let config = Config {
        sandbox_unsandboxed: true,
        ..config
    };
    let mut agent = Agent::with_paths(
        config,
        provider.clone(),
        approver.clone(),
        policy(ws),
        ws.cwd().to_path_buf(),
        ws.home().to_path_buf(),
    )
    .unwrap()
    .with_session_log(log);
    let (tx, rx) = mpsc::channel(32);
    let (stop, events) = futures::join!(
        agent.run_turn("go", tx, CancellationToken::new()),
        rx.collect::<Vec<_>>()
    );
    Run {
        stop: stop.unwrap(),
        requests: provider.seen_requests(),
        asked: approver.asked(),
        events,
        stats: agent.run_stats().clone(),
        log: path,
    }
}

#[tokio::test]
async fn bc_8_1_only_the_final_answer_reaches_the_parent() {
    let ws = Workspace::new();
    let file = ws.file("notes.txt");
    std::fs::write(&file, "a long detail").unwrap();
    let r = run(
        &ws,
        Config::default(),
        vec![],
        vec![
            delegate(false),
            tool("read", json!({ "path": file })),
            text("the bug is in parse()"),
            text("fixed"),
        ],
    )
    .await;

    assert_eq!(r.stop, StopReason::Stop);
    // The sub-agent starts with only the task and its own instructions.
    let child = &r.requests[1].messages;
    assert_eq!(child.len(), 2);
    assert!(matches!(&child[0], Message::System { content } if content.contains("sub-agent")));
    assert!(matches!(&child[1], Message::User { content } if content == "find the bug"));
    // The parent gets the answer and none of the steps.
    assert!(r.result(3).contains("the bug is in parse()"));
    let parent = serde_json::to_string(&r.requests[3].messages).unwrap();
    assert!(!parent.contains("a long detail"), "{parent}");
    // The person sees what the sub-agent does, but only the parent's text.
    let shown = format!("{:?}", r.events);
    assert!(shown.contains("[sub-agent] read"), "{shown}");
    assert!(!shown.contains("TextDelta(\"the bug"), "{shown}");
    let finished = |e: &&Event| matches!(e, Event::TurnFinished { .. });
    assert_eq!(r.events.iter().filter(finished).count(), 1);
}

#[tokio::test]
async fn bc_8_2_a_sub_agent_has_only_the_tools_it_was_given() {
    let ws = Workspace::new();
    let file = ws.file("new.txt");
    let write = || tool("write", json!({ "path": file, "content": "x" }));
    let replies = |allow| {
        vec![
            delegate(allow),
            write(),
            delegate(false),
            text("answer"),
            text("done"),
        ]
    };

    let r = run(&ws, Config::default(), vec![], replies(false)).await;
    assert!(r.tools(0).contains(&"agent"));
    for name in ["write", "edit", "agent"] {
        assert!(!r.tools(1).contains(&name), "{name}");
    }
    // Calling what was not offered does nothing.
    assert!(r.result(2).contains("unknown tool: write"));
    assert!(r.result(3).contains("unknown tool: agent"));
    assert!(!file.exists());

    let r = run(&ws, Config::default(), vec![], replies(true)).await;
    assert!(r.tools(1).contains(&"write") && r.tools(1).contains(&"edit"));
    assert!(!r.tools(1).contains(&"agent"));
    assert!(r.result(3).contains("unknown tool: agent"));
    assert!(file.exists());
    assert_eq!(r.stats.files_changed.len(), 1, "counted in the run's total");
}

#[tokio::test]
async fn bc_8_3_approvals_are_shared_with_the_parent() {
    let ws = Workspace::new();
    let outside = |name: &str| {
        let path = ws.outside().join(name);
        tool("write", json!({ "path": path, "content": "x" }))
    };
    let r = run(
        &ws,
        Config::default(),
        vec![ApprovalChoice::AlwaysThisSession],
        vec![
            delegate(true),
            outside("a.txt"),
            text("wrote it"),
            // The parent may now write there without asking again.
            outside("b.txt"),
            text("done"),
        ],
    )
    .await;

    assert_eq!(r.asked.len(), 1);
    assert!(r.asked[0].summary.starts_with("[sub-agent] "));
    assert!(ws.outside().join("a.txt").exists() && ws.outside().join("b.txt").exists());
}

#[tokio::test]
async fn bc_8_4_the_turn_limit_is_reported_with_the_last_text() {
    let ws = Workspace::new();
    let config = Config {
        max_turns: 2,
        ..Config::default()
    };
    let list = || tool("ls", json!({ "path": ws.cwd() }));
    let replies = vec![delegate(false), list(), list(), text("done")];
    let r = run(&ws, config, vec![], replies).await;

    assert!(
        r.result(3).contains("[sub-agent stopped: turn limit]"),
        "{}",
        r.result(3)
    );
    // It is not the parent's own limit.
    let notice = |e: &Event| matches!(e, Event::Notice(text) if text.contains("turn limit"));
    assert!(!r.events.iter().any(notice));
}

#[tokio::test]
async fn bc_8_5_the_log_tells_the_agents_apart_and_resumes_as_the_parent() {
    let ws = Workspace::new();
    let replies = vec![
        delegate(false),
        text("first answer"),
        delegate(false),
        text("second answer"),
        text("done"),
    ];
    let r = run(&ws, Config::default(), vec![], replies).await;

    let text_of = std::fs::read_to_string(&r.log).unwrap();
    let ids: Vec<String> = text_of
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .map(|entry| entry["agent_id"].as_str().unwrap().to_string())
        .collect();
    assert!(ids.contains(&"sub-1".to_string()) && ids.contains(&"sub-2".to_string()));
    assert_eq!(ids.last().unwrap(), "main");
    assert_eq!(session::verify(&r.log).unwrap().broken_at, None);

    // As if barry was stopped while the first sub-agent was running.
    let last_sub = ids.iter().position(|id| id == "sub-1").unwrap();
    let cut: Vec<&str> = text_of.lines().take(last_sub + 1).collect();
    let whole = r.log.clone();
    let stopped = ws.home().join("stopped.jsonl");
    std::fs::write(&stopped, cut.join("\n") + "\n").unwrap();
    for (path, main_only) in [(whole, 2), (stopped, 1)] {
        let provider = Arc::new(ScriptedProvider::new(vec![text("ok")]));
        let mut agent = Agent::resume(
            Config::default(),
            provider.clone(),
            Arc::new(ScriptedApprover::none()),
            policy(&ws),
            &path,
        )
        .unwrap();
        let (tx, _rx) = mpsc::channel(32);
        agent
            .run_turn("more", tx, CancellationToken::new())
            .await
            .unwrap();
        let messages = provider.seen_requests()[0].messages.clone();
        let users = messages
            .iter()
            .filter(|m| matches!(m, Message::User { .. }))
            .count();
        assert_eq!(users, 2, "no task of a sub-agent in the history");
        let calls = messages
            .iter()
            .filter(
                |m| matches!(m, Message::Assistant { tool_calls, .. } if !tool_calls.is_empty()),
            )
            .count();
        assert_eq!(calls, main_only);
        let log = std::fs::read_to_string(&path).unwrap();
        assert!(
            log.lines()
                .last()
                .unwrap()
                .contains("\"agent_id\":\"main\"")
        );
    }
}

#[tokio::test]
async fn a_sub_agent_spends_the_budget_of_the_run() {
    let ws = Workspace::new();
    let config = Config {
        budgets: Budgets {
            max_total_tokens: Some(30_000),
            ..Budgets::default()
        },
        ..Config::default()
    };
    // No usage is reported, so the long answer is estimated at 4 bytes each.
    let replies = vec![delegate(false), text(&"x".repeat(150_000)), text("never")];
    let r = run(&ws, config, vec![], replies).await;
    assert_eq!(r.stop, StopReason::BudgetExceeded(BudgetKind::Tokens));
    assert_eq!(r.requests.len(), 2);
}

#[tokio::test]
async fn an_empty_task_starts_nothing() {
    let ws = Workspace::new();
    let replies = vec![tool("agent", json!({ "task": " " })), text("done")];
    let r = run(&ws, Config::default(), vec![], replies).await;
    assert_eq!(r.requests.len(), 2);
    assert!(r.result(1).contains("missing task"));
}
