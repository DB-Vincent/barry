//! The interactive REPL (PLAN 6.9): a minimal line interface in cwd.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use barry_core::config::Config;
use barry_core::session::{self, SessionLog};
use barry_core::{Agent, Approver, BoxFuture};
use barry_policy::Policy;
use barry_protocol::{ApprovalChoice, ApprovalRequest, Event, StopReason};
use futures::channel::mpsc;
use futures::stream::StreamExt;
use rustyline::DefaultEditor;
use rustyline::error::ReadlineError;
use tokio::io::{AsyncBufReadExt, BufReader, Stdin};
use tokio_util::sync::CancellationToken;

use crate::render::Thinking;
use crate::{ProviderConfig, build_provider, parse_provider_config};

/// Answers approvals from the terminal, or from the piped stdin used by
/// acceptance tests (PLAN 6.9: "answers are read from the same input stream").
struct ReplApprover {
    /// The token for the turn in progress, so Ctrl-C can abandon a prompt.
    cancel: Mutex<CancellationToken>,
    /// The same buffered stdin the REPL loop reads, so an answer typed ahead
    /// is not lost between two buffers.
    input: Arc<tokio::sync::Mutex<BufReader<Stdin>>>,
}

impl ReplApprover {
    fn new(input: Arc<tokio::sync::Mutex<BufReader<Stdin>>>) -> Self {
        Self {
            cancel: Mutex::new(CancellationToken::new()),
            input,
        }
    }

    #[allow(clippy::expect_used, reason = "a poisoned lock is unrecoverable")]
    fn set_cancel(&self, cancel: &CancellationToken) {
        *self.cancel.lock().expect("approval lock") = cancel.clone();
    }
}

impl Approver for ReplApprover {
    #[allow(clippy::expect_used, reason = "a poisoned lock is unrecoverable")]
    fn decide(&self, req: &ApprovalRequest) -> BoxFuture<'_, ApprovalChoice> {
        let cancel = self.cancel.lock().expect("approval lock").clone();
        let input = self.input.clone();
        let summary = req.summary.clone();
        Box::pin(async move {
            // Start the prompt on its own line, after any streamed text.
            println!();
            println!("Allow {summary}? [o]nce / [a]lways this session / [d]eny:");
            let _ = std::io::stdout().flush();

            let mut line = String::new();
            tokio::select! {
                _ = cancel.cancelled() => ApprovalChoice::Deny,
                read = async {
                    let mut input = input.lock().await;
                    input.read_line(&mut line).await
                } => {
                    match read {
                        Ok(_) => match line.trim().to_ascii_lowercase().as_str() {
                            "o" | "once" => ApprovalChoice::Once,
                            "a" | "always" | "always this session" => {
                                ApprovalChoice::AlwaysThisSession
                            }
                            // Anything else, including an empty line or EOF, denies.
                            _ => ApprovalChoice::Deny,
                        },
                        Err(_) => ApprovalChoice::Deny,
                    }
                }
            }
        })
    }
}

/// Renders agent events in the line-oriented style of PLAN 6.9.
#[derive(Default)]
struct Renderer {
    wrote_text: bool,
    thinking: Thinking,
}

impl Renderer {
    fn event(&mut self, event: &Event) {
        match event {
            Event::TextDelta(text) => {
                self.thinking.finish();
                print!("{text}");
                let _ = std::io::stdout().flush();
                self.wrote_text = true;
            }
            Event::ReasoningDelta(text) => self.thinking.delta(text),
            Event::ToolStarted { name, display, .. } => {
                self.thinking.finish();
                self.newline();
                println!("● {name}: {}", tool_detail(name, display));
            }
            Event::ToolFinished { ok, display, .. } => {
                self.thinking.finish();
                self.newline();
                let mark = if *ok { "✓" } else { "✗" };
                println!("  {mark} {display}");
            }
            Event::Notice(text) => {
                self.thinking.finish();
                self.newline();
                println!("{text}");
            }
            // The approver prints its own prompt.
            Event::ApprovalNeeded(_) => {}
            Event::TurnStarted | Event::TurnFinished { .. } | Event::RunSummary(_) => {}
            // Event is non-exhaustive: ignore kinds this front end does not know.
            _ => {}
        }
    }

    fn newline(&mut self) {
        if self.wrote_text {
            println!();
            self.wrote_text = false;
        }
    }

    fn finish(&mut self) {
        self.thinking.finish();
        self.newline();
    }
}

/// Turn `bash {"command":"cargo test"}` into `cargo test`.
fn tool_detail(name: &str, display: &str) -> String {
    let detail = display.strip_prefix(name).map_or(display, str::trim_start);
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(detail) {
        let key = match name {
            "bash" => "command",
            "read" | "write" | "edit" => "path",
            _ => "",
        };
        if let Some(text) = value.get(key).and_then(|value| value.as_str()) {
            return text.to_string();
        }
    }
    detail.to_string()
}

pub(crate) async fn run(
    mut cfg: Config,
    model: Option<String>,
    resume: Option<String>,
) -> ExitCode {
    let mut model = model.unwrap_or_else(|| cfg.default_model.clone());
    let profile = cfg.model(&model);
    // The audit log records the model actually used, including --model.
    cfg.default_model = profile.id.clone();
    cfg.context_window = profile.context_window;

    let mut provider_config = match parse_provider_config() {
        Ok(url) => url,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };

    // A policy that cannot be built is a config error: report it and exit 2
    // rather than panicking on the way into the REPL (#44).
    let policy = match Policy::new(barry_policy::PolicyConfig {
        cwd: std::env::current_dir().unwrap_or_default(),
        home: std::env::var("HOME").map(PathBuf::from).unwrap_or_default(),
        extra_writable: vec![],
        read_deny: cfg.fs_read_deny.clone(),
        protected: cfg.fs_protected.clone(),
        rules: cfg.rules.clone(),
        network: cfg.sandbox_network,
    }) {
        Ok(policy) => policy,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(2);
        }
    };

    let input = Arc::new(tokio::sync::Mutex::new(BufReader::new(tokio::io::stdin())));
    let approver = Arc::new(ReplApprover::new(input.clone()));
    let provider = match build_provider(&profile, &provider_config) {
        Ok(provider) => provider,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };
    // For `/model`; the agent takes the config itself.
    let models = cfg.clone();

    let mut agent = match resume {
        Some(spec) => {
            let path = match session::resolve_session(&spec) {
                Ok(path) => path,
                Err(err) => {
                    eprintln!("{err}");
                    return ExitCode::from(2);
                }
            };
            match Agent::resume(cfg, provider, approver.clone(), policy, &path) {
                Ok(agent) => agent,
                Err(err) => {
                    eprintln!("{err}");
                    return ExitCode::from(1);
                }
            }
        }
        None => {
            let mut agent = match Agent::new(cfg, provider, approver.clone(), policy) {
                Ok(agent) => agent,
                Err(err) => {
                    eprintln!("{err}");
                    return ExitCode::from(1);
                }
            };
            // PLAN 6.7: every session is audited. A read-only state directory
            // must not make barry unusable, so a failure only warns.
            match SessionLog::create_default("main") {
                Ok(log) => agent = agent.with_session_log(log),
                Err(err) => eprintln!("warning: session log disabled: {err}"),
            }
            agent
        }
    };

    let interactive = std::io::stdin().is_terminal();
    // rustyline is only usable on a terminal; piped stdin (tests, scripts) is
    // read line by line instead.
    let mut editor = if interactive {
        DefaultEditor::new().ok()
    } else {
        None
    };

    let mut interrupts = 0u32;
    loop {
        let line = if let Some(editor) = editor.as_mut() {
            match editor.readline("barry> ") {
                Ok(line) => {
                    if !line.trim().is_empty() {
                        let _ = editor.add_history_entry(line.as_str());
                    }
                    line
                }
                Err(ReadlineError::Interrupted) => {
                    interrupts += 1;
                    if interrupts >= 2 {
                        break;
                    }
                    println!("(ctrl-c again to exit)");
                    continue;
                }
                Err(ReadlineError::Eof) => break,
                Err(err) => {
                    eprintln!("input error: {err}");
                    break;
                }
            }
        } else {
            let mut line = String::new();
            let read = {
                let mut input = input.lock().await;
                input.read_line(&mut line).await
            };
            match read {
                Ok(0) => break,
                Ok(_) => line,
                Err(err) => {
                    eprintln!("input error: {err}");
                    break;
                }
            }
        };
        interrupts = 0;

        let input = line.trim();
        if input.is_empty() {
            continue;
        }

        if let Some(command) = input.strip_prefix('/') {
            if !handle_command(
                command,
                &mut model,
                &mut agent,
                &mut provider_config,
                &models,
            )
            .await
            {
                break;
            }
            continue;
        }

        let cancel = CancellationToken::new();
        approver.set_cancel(&cancel);
        let signal = tokio::spawn({
            let cancel = cancel.clone();
            async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    cancel.cancel();
                }
            }
        });

        let (tx, mut rx) = mpsc::channel(64);
        let prompt = input.to_string();
        let handle = tokio::spawn(async move {
            let result = agent.run_turn(&prompt, tx, cancel).await;
            (agent, result)
        });

        let mut renderer = Renderer::default();
        while let Some(event) = rx.next().await {
            renderer.event(&event);
        }
        signal.abort();

        match handle.await {
            Ok((returned, result)) => {
                agent = returned;
                renderer.finish();
                match result {
                    Ok(StopReason::Aborted) => println!("cancelled"),
                    Ok(_) => {}
                    Err(err) => eprintln!("error: {err}"),
                }
            }
            Err(err) => {
                eprintln!("agent task failed: {err}");
                return ExitCode::from(1);
            }
        }
    }

    ExitCode::SUCCESS
}

/// Handle a slash command. Returns false when the REPL should exit.
async fn handle_command(
    command: &str,
    model: &mut String,
    agent: &mut Agent,
    provider_config: &mut ProviderConfig,
    models: &Config,
) -> bool {
    // Put back when a switch fails: the agent still has the old provider.
    let previous = provider_config.clone();
    let previous_model = model.clone();
    if command == "auth" || command.starts_with("auth ") {
        match crate::auth::Command::parse_repl(command.strip_prefix("auth").unwrap_or_default()) {
            Some(command) => {
                let code = command.run().await;
                if code != 0 {
                    eprintln!("authentication command exited with status {code}");
                } else if let Some(profile) = command.anthropic_login_profile() {
                    // Signing in selects the provider that was just signed in to.
                    provider_config.use_anthropic(Some(profile));
                    if switch(model, agent, provider_config, models) {
                        println!("provider: anthropic (model: {model})");
                    } else {
                        *provider_config = previous;
                    }
                } else if command.is_codex_login() {
                    provider_config.use_codex();
                    *model = barry_llm::codex::DEFAULT_MODEL.to_string();
                    if switch(model, agent, provider_config, models) {
                        println!(
                            "provider: codex; Codex runs its own tools, Barry's sandbox and policy do not apply to its turns"
                        );
                    } else {
                        *provider_config = previous;
                        *model = previous_model;
                    }
                }
            }
            None => println!("{}", crate::auth::REPL_USAGE),
        }
        return true;
    }
    match command {
        "exit" | "quit" => return false,
        "compact" => {
            // BC-6.7: force compaction of the conversation context.
            match agent.compact().await {
                Ok(true) => println!("compacted conversation context"),
                Ok(false) => println!("nothing to compact"),
                Err(err) => eprintln!("compaction failed: {err}"),
            }
        }
        "grants" => {
            let grants = agent.grants();
            if grants.is_empty() {
                println!("no grants this session");
            } else {
                for grant in grants {
                    println!("grant: {}", grant.display());
                }
            }
        }
        "model" => println!("usage: /model <name>"),
        "provider" => println!("provider: {}", provider_config.name()),
        _ => {
            if let Some(name) = command.strip_prefix("provider ") {
                match name.trim() {
                    "anthropic" => provider_config.use_anthropic(None),
                    "openai" => provider_config.use_openai(),
                    "codex" => {
                        provider_config.use_codex();
                        *model = barry_llm::codex::DEFAULT_MODEL.to_string();
                        println!(
                            "note: Codex runs its own tools; Barry's sandbox and policy do not apply to its turns"
                        );
                    }
                    _ => {
                        println!("usage: /provider [openai|anthropic|codex]");
                        return true;
                    }
                }
                if !switch(model, agent, provider_config, models) {
                    *provider_config = previous;
                    *model = previous_model;
                    return true;
                }
                println!(
                    "provider: {} (model: {model}); use /model to change the model",
                    provider_config.name()
                );
            } else if let Some(name) = command.strip_prefix("model ") {
                let name = name.trim();
                if name.is_empty() {
                    println!("usage: /model <name>");
                } else if switch(name, agent, provider_config, models) {
                    *model = name.to_string();
                    println!("model: {name}");
                }
            } else {
                println!("unknown command: /{command}");
            }
        }
    }
    true
}

/// Point the agent at `name` on the selected provider. Reports a profile that
/// does not fit that provider and returns false, leaving the agent as it was.
fn switch(
    name: &str,
    agent: &mut Agent,
    provider_config: &ProviderConfig,
    models: &Config,
) -> bool {
    let profile = models.model(name);
    match build_provider(&profile, provider_config) {
        Ok(provider) => {
            agent.set_provider(provider, profile.context_window);
            true
        }
        Err(err) => {
            eprintln!("{err}");
            false
        }
    }
}
