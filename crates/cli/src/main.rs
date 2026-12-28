//! The `barry` binary: entry point, headless mode and the REPL.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use barry_sandbox::run_helper_if_invoked;
use clap::Parser;
use futures::channel::mpsc;
use futures::stream::StreamExt;
use tokio_util::sync::CancellationToken;
use url::Url;

use barry_core::approval_file::PolicyFileApprover;
use barry_core::config::{Config, HeadlessApprovals, ModelConfig};
use barry_core::session::{self, SessionLog};
use barry_core::{Agent, Approver, BoxFuture, RunStats};
use barry_llm::{AnthropicProvider, CodexProvider, Compat, OpenAiProvider, Provider, TokenSource};
use barry_policy::Policy;
use barry_protocol::{ApprovalChoice, ApprovalRequest, DecidedBy, Event, RunSummary, StopReason};

/// Default endpoint until PLAN 6.8 (named model profiles) lands in M6.
const DEFAULT_BASE_URL: &str = "http://localhost:11434/v1";

mod auth;
mod exit;
mod render;
mod repl;
mod subscription;

/// Default endpoint for the Anthropic provider.
const DEFAULT_ANTHROPIC_BASE_URL: &str = "https://api.anthropic.com";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Backend {
    OpenAi,
    Anthropic {
        profile: String,
    },
    /// Delegates each turn to the official `codex exec` CLI.
    Codex,
}

/// Provider selection read from the environment.
#[derive(Clone, Debug)]
pub(crate) struct ProviderConfig {
    backend: Backend,
    base_url: Url,
}

impl ProviderConfig {
    /// Switch to the Anthropic provider, using `profile` for credentials.
    /// A custom `BARRY_BASE_URL` belongs to the startup provider, so the
    /// default endpoint is used unless that was already Anthropic.
    pub(crate) fn use_anthropic(&mut self, profile: Option<String>) {
        let profile = profile.unwrap_or_else(|| match &self.backend {
            Backend::Anthropic { profile } => profile.clone(),
            Backend::OpenAi | Backend::Codex => "barry".to_string(),
        });
        if !matches!(self.backend, Backend::Anthropic { .. }) {
            self.base_url = default_url(DEFAULT_ANTHROPIC_BASE_URL);
        }
        self.backend = Backend::Anthropic { profile };
    }

    /// Switch to the Codex CLI provider.
    pub(crate) fn use_codex(&mut self) {
        self.backend = Backend::Codex;
    }

    /// Switch to the OpenAI-compatible provider.
    pub(crate) fn use_openai(&mut self) {
        if !matches!(self.backend, Backend::OpenAi) {
            self.base_url = default_url(DEFAULT_BASE_URL);
        }
        self.backend = Backend::OpenAi;
    }

    /// Short name for display.
    pub(crate) fn name(&self) -> &'static str {
        match self.backend {
            Backend::OpenAi => "openai",
            Backend::Anthropic { .. } => "anthropic",
            Backend::Codex => "codex",
        }
    }
}

#[allow(clippy::expect_used, reason = "constant URL literals")]
fn default_url(raw: &str) -> Url {
    Url::parse(raw).expect("valid default URL")
}

/// Read `BARRY_PROVIDER` (`openai`, the default, or `anthropic`),
/// `BARRY_BASE_URL` and `BARRY_ANTHROPIC_PROFILE` (default `barry`).
pub(crate) fn parse_provider_config() -> Result<ProviderConfig, String> {
    let backend = match std::env::var("BARRY_PROVIDER").ok().as_deref() {
        None | Some("" | "openai") => Backend::OpenAi,
        Some("anthropic") => Backend::Anthropic {
            profile: std::env::var("BARRY_ANTHROPIC_PROFILE")
                .ok()
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| "barry".to_string()),
        },
        Some("codex") => Backend::Codex,
        Some(other) => {
            return Err(format!(
                "config error: invalid BARRY_PROVIDER {other:?}: expected \"openai\", \"anthropic\" or \"codex\""
            ));
        }
    };
    let default_url = match backend {
        Backend::OpenAi | Backend::Codex => DEFAULT_BASE_URL,
        Backend::Anthropic { .. } => DEFAULT_ANTHROPIC_BASE_URL,
    };
    let raw_base_url = std::env::var("BARRY_BASE_URL").unwrap_or_else(|_| default_url.to_string());
    let base_url = Url::parse(&raw_base_url)
        .map_err(|err| format!("config error: invalid BARRY_BASE_URL {raw_base_url:?}: {err}"))?;
    Ok(ProviderConfig { backend, base_url })
}

/// `OPENAI_API_KEY` is sent only over https or to a loopback server, so a
/// plain-http `BARRY_BASE_URL` can never receive it in the clear.
fn openai_key_env(base_url: &Url) -> Option<String> {
    let loopback = matches!(
        base_url.host_str(),
        Some("localhost" | "127.0.0.1" | "[::1]")
    );
    (base_url.scheme() == "https" || loopback).then(|| "OPENAI_API_KEY".to_string())
}

/// Build the provider used by both headless mode and the REPL.
///
/// A profile's own server and key belong to an OpenAI-compatible server. With
/// another provider they are an error, so credentials never go to a host they
/// were not meant for.
pub(crate) fn build_provider(
    model: &ModelConfig,
    config: &ProviderConfig,
) -> Result<Arc<dyn Provider>, String> {
    if config.backend != Backend::OpenAi
        && (model.base_url.is_some() || model.api_key_env.is_some())
    {
        return Err(format!(
            "config error: model {:?} sets base_url or api_key_env, which the {} provider does not use",
            model.id,
            config.name()
        ));
    }
    Ok(match &config.backend {
        Backend::OpenAi => {
            let base_url = match &model.base_url {
                Some(raw) => Url::parse(raw)
                    .map_err(|err| format!("config error: invalid base_url {raw:?}: {err}"))?,
                None => config.base_url.clone(),
            };
            let key_env = model
                .api_key_env
                .clone()
                .or_else(|| openai_key_env(&base_url));
            Arc::new(OpenAiProvider::new(
                model.id.clone(),
                base_url,
                key_env,
                model.max_output_tokens,
                Compat {
                    reasoning_field: Some("reasoning_content".into()),
                    ..Compat::default()
                },
            ))
        }
        Backend::Codex => Arc::new(CodexProvider::new(model.id.clone())),
        Backend::Anthropic { profile } => Arc::new(AnthropicProvider::new(
            model.id.clone(),
            config.base_url.clone(),
            model.max_output_tokens,
            TokenSource::AntCli {
                profile: profile.clone(),
            },
        )),
    })
}

#[derive(Parser, Debug)]
#[command(
    name = "barry",
    version = env!("CARGO_PKG_VERSION"),
    about = "A security-first coding agent harness"
)]
struct Cli {
    /// Run one prompt headless and print the answer, instead of the REPL
    #[arg(short = 'p', long = "prompt")]
    prompt: Option<String>,
    /// Write each event as one JSON object per line (headless only)
    #[arg(long = "json", requires = "prompt")]
    json: bool,
    /// Model id sent to the provider
    #[arg(long = "model")]
    model: Option<String>,
    /// Resume a session from a log file or a UUID/timestamp prefix
    #[arg(long = "resume")]
    resume: Option<String>,
    /// Approve only the actions listed in this TOML file (headless only);
    /// every other action that needs approval is denied
    #[arg(long = "approval-file", requires = "prompt")]
    approval_file: Option<PathBuf>,
    /// Stop a run after this many input plus output tokens
    #[arg(long = "max-tokens")]
    max_tokens: Option<u64>,
    /// Stop a run after this estimated cost in USD (needs token prices in config)
    #[arg(long = "max-cost-usd")]
    max_cost_usd: Option<f64>,
    /// Stop a run after this many wall-clock seconds
    #[arg(long = "max-wall-secs")]
    max_wall_secs: Option<u64>,
    /// Stop a run after this many cumulative seconds of bash commands
    #[arg(long = "max-bash-secs")]
    max_bash_secs: Option<u64>,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(clap::Subcommand, Debug)]
enum Commands {
    /// Authenticate through the official Anthropic or Codex CLI (no model requests)
    Auth {
        #[command(subcommand)]
        command: auth::Command,
    },
    /// Launch a native CLI using its own subscription and security controls
    #[command(long_about = subscription::HELP)]
    Subscription {
        #[command(subcommand)]
        command: subscription::Backend,
    },
    /// Check the policy decision for a command
    Rules {
        #[command(subcommand)]
        command: Option<RulesCommands>,
    },
    /// Inspect session logs
    Log {
        #[command(subcommand)]
        command: LogCommands,
    },
    /// Show the configuration in effect
    Config {
        #[command(subcommand)]
        command: ConfigCommands,
    },
}

#[derive(clap::Subcommand, Debug)]
enum RulesCommands {
    /// Check a command against policy rules
    Check {
        /// The command to check
        command: String,
    },
}

#[derive(clap::Subcommand, Debug)]
enum ConfigCommands {
    /// Print the effective config and the file it came from
    Show,
}

#[derive(clap::Subcommand, Debug)]
enum LogCommands {
    /// Verify the hash chain of a session log
    Verify {
        /// Path to the session log file
        file: PathBuf,
    },
}

/// PLAN 6.9: headless mode never trusts the user with a prompt. Every request
/// is denied; M3 turns that into "requires user approval, which is unavailable
/// in headless mode" for the model (BC-3.10).
struct HeadlessApprover;

impl Approver for HeadlessApprover {
    fn decide(&self, _req: &ApprovalRequest) -> BoxFuture<'_, ApprovalChoice> {
        Box::pin(async { ApprovalChoice::Deny })
    }
}

/// `approvals.headless = "allow"`: approves what would otherwise need a person.
/// Meant for a run inside a sandbox of its own. What a rule denies never gets
/// here, and the OS sandbox, where it is on, is not widened.
struct AllowApprover;

impl AllowApprover {
    fn decide_now(req: &ApprovalRequest) -> (ApprovalChoice, DecidedBy) {
        if req.tool == "bash" && req.grant_path.is_some() {
            return (ApprovalChoice::Deny, DecidedBy::Default);
        }
        (
            ApprovalChoice::Once,
            DecidedBy::Rule("approvals.headless".to_string()),
        )
    }
}

impl Approver for AllowApprover {
    fn decide(&self, req: &ApprovalRequest) -> BoxFuture<'_, ApprovalChoice> {
        let choice = Self::decide_now(req).0;
        Box::pin(async move { choice })
    }

    fn decide_attributed(
        &self,
        req: &ApprovalRequest,
    ) -> BoxFuture<'_, (ApprovalChoice, DecidedBy)> {
        let decision = Self::decide_now(req);
        Box::pin(async move { decision })
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    // If re-executed as the sandbox helper (Linux bwrap target), install the
    // seccomp filter and run the requested command, never returning.
    run_helper_if_invoked();

    // A native CLI launch does not use Barry's configuration or agent.
    let args: Vec<_> = std::env::args_os().collect();
    let subscription_requested = args
        .iter()
        .skip(1)
        .take_while(|arg| arg.as_os_str() != "--")
        .any(|arg| arg == "subscription");
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err) => {
            let code = err.exit_code();
            let _ = err.print();
            if err.use_stderr() && subscription_requested {
                eprintln!(
                    "Native CLI arguments go after --: barry subscription <codex|claude> -- [arguments]"
                );
            }
            return ExitCode::from(code as u8);
        }
    };
    if let Some(Commands::Subscription { command }) = &cli.command {
        if cli.prompt.is_some()
            || cli.json
            || cli.model.is_some()
            || cli.resume.is_some()
            || cli.approval_file.is_some()
            || cli.max_tokens.is_some()
            || cli.max_cost_usd.is_some()
            || cli.max_wall_secs.is_some()
            || cli.max_bash_secs.is_some()
        {
            eprintln!(
                "error: Barry run flags cannot be used with subscription; native CLI arguments go after --"
            );
            return ExitCode::from(exit::CONFIG);
        }
        return command.launch();
    }

    // Authentication is independent of Barry config, providers and agent runs.
    if let Some(Commands::Auth { command }) = &cli.command {
        if cli.prompt.is_some()
            || cli.json
            || cli.model.is_some()
            || cli.resume.is_some()
            || cli.approval_file.is_some()
            || cli.max_tokens.is_some()
            || cli.max_cost_usd.is_some()
            || cli.max_wall_secs.is_some()
            || cli.max_bash_secs.is_some()
        {
            eprintln!("error: Barry run flags cannot be used with auth");
            return ExitCode::from(exit::CONFIG);
        }
        return ExitCode::from(command.run().await);
    }

    // Native Barry modes load config; on error, exit 2 with a clean message.
    let mut cfg = match Config::load() {
        Ok(Some(cfg)) => cfg,
        Ok(None) => Config::default(),
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(exit::CONFIG);
        }
    };

    // From here on barry may run commands for a model. The key variables are
    // only known once the config is loaded.
    if let Err(err) = barry_core::protect_process(&cfg.key_env_names()) {
        eprintln!("warning: commands may be able to read barry's environment: {err}");
    }

    // Flags override the `[budgets]` config section.
    let budgets = &mut cfg.budgets;
    budgets.max_total_tokens = cli.max_tokens.or(budgets.max_total_tokens);
    budgets.max_cost_usd = cli.max_cost_usd.or(budgets.max_cost_usd);
    budgets.max_wall_secs = cli.max_wall_secs.or(budgets.max_wall_secs);
    budgets.max_bash_secs = cli.max_bash_secs.or(budgets.max_bash_secs);
    if let Err(message) = budgets.validate() {
        eprintln!("config error: {message}");
        return ExitCode::from(2);
    }

    if let Some(command) = cli.command {
        return run_command(command, &cfg).await;
    }

    let Some(prompt) = cli.prompt else {
        return repl::run(cfg, cli.model, cli.resume).await;
    };

    run_headless(
        cfg,
        prompt,
        cli.json,
        cli.model,
        cli.resume,
        cli.approval_file,
    )
    .await
}

async fn run_command(command: Commands, cfg: &Config) -> ExitCode {
    match command {
        // Routed before configuration loading in main.
        Commands::Auth { command } => ExitCode::from(command.run().await),
        Commands::Subscription { command } => command.launch(),
        Commands::Log { command } => match command {
            LogCommands::Verify { file } => match session::verify(&file) {
                Ok(report) => match report.broken_at {
                    None => {
                        println!("ok ({} entries)", report.entries);
                        ExitCode::SUCCESS
                    }
                    Some(line) => {
                        println!("broken at line {line}");
                        ExitCode::from(1)
                    }
                },
                Err(err) => {
                    eprintln!("{err}");
                    ExitCode::from(1)
                }
            },
        },
        Commands::Rules { command } => match command {
            Some(RulesCommands::Check { command }) => {
                let policy_cfg = barry_policy::PolicyConfig {
                    cwd: std::env::current_dir().unwrap_or_default(),
                    home: std::env::var("HOME").map(PathBuf::from).unwrap_or_default(),
                    extra_writable: vec![],
                    read_deny: cfg.fs_read_deny.clone(),
                    protected: cfg.fs_protected.clone(),
                    rules: cfg.rules.clone(),
                    network: cfg.sandbox_network,
                };
                let policy = match barry_policy::Policy::new(policy_cfg) {
                    Ok(policy) => policy,
                    // A policy that cannot be built is a config error, not a
                    // reason to panic inside `rules check` (#44).
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::from(2);
                    }
                };
                let (decision, rule_id) =
                    policy.check_bash(&command, &barry_policy::SessionGrants::new());
                match decision {
                    barry_protocol::Decision::Allow => {
                        if let Some(id) = &rule_id {
                            println!("allow (rule: {id})");
                        } else {
                            println!("allow");
                        }
                        ExitCode::SUCCESS
                    }
                    barry_protocol::Decision::Deny { reason } => {
                        if let Some(id) = &rule_id {
                            eprintln!("deny: {reason} (rule: {id})");
                        } else {
                            eprintln!("deny: {reason}");
                        }
                        ExitCode::from(1)
                    }
                    barry_protocol::Decision::Ask { reason } => {
                        if let Some(id) = &rule_id {
                            eprintln!("ask: {reason} (rule: {id})");
                        } else {
                            eprintln!("ask: {reason}");
                        }
                        ExitCode::from(1)
                    }
                    // Decision is non-exhaustive: treat an unknown one as a refusal.
                    _ => {
                        eprintln!("deny: unknown policy decision");
                        ExitCode::from(1)
                    }
                }
            }
            None => {
                eprintln!("error: `rules` requires a subcommand");
                ExitCode::from(exit::CONFIG)
            }
        },
        Commands::Config { command } => match command {
            ConfigCommands::Show => show_config(cfg),
        },
    }
}

/// `barry config show`: print the configuration in effect and the file it came
/// from (#27).
///
/// Values are the merged result, so the built-in defaults are visible even when
/// no file exists - which is the whole point when a user wonders why a read was
/// denied or a network command refused.
fn show_config(cfg: &Config) -> ExitCode {
    let configured = std::env::var("BARRY_CONFIG")
        .ok()
        .map(PathBuf::from)
        .or_else(barry_core::config::default_config_path);

    match configured.as_ref() {
        Some(path) if path.exists() => println!("config_file: {}", path.display()),
        Some(path) => println!(
            "config_file: none, built-in defaults applied (looked at {})",
            path.display()
        ),
        None => println!("config_file: none, built-in defaults applied"),
    }

    println!("default_model: {}", cfg.default_model);
    println!("max_turns: {}", cfg.max_turns);
    println!("context_window: {}", cfg.context_window);
    println!(
        "system_prompt: {}",
        if cfg.system_prompt.is_some() {
            "from the config file"
        } else {
            "built-in"
        }
    );
    println!(
        "approvals.headless: {}",
        if cfg.headless == HeadlessApprovals::Allow {
            "allow"
        } else {
            "deny"
        }
    );
    println!("sandbox.network: {}", cfg.sandbox_network);
    println!("redaction.tool_output: {}", cfg.redact_tool_output);
    println!("fs.read_deny: {}", list_or_none(&cfg.fs_read_deny));
    println!("fs.protected: {}", list_or_none(&cfg.fs_protected));

    for (name, model) in &cfg.models {
        println!(
            "model: {name} -> {} (key from {}, context_window {}, max_output_tokens {})",
            model.id,
            model.api_key_env.as_deref().unwrap_or("none"),
            model.context_window,
            model.max_output_tokens
        );
    }

    if cfg.rules.is_empty() {
        println!("rules: none");
    }
    for rule in &cfg.rules {
        println!(
            "rule: {} {:?} -> {}",
            rule.id,
            rule.r#match,
            decision_name(&rule.decision)
        );
    }

    if cfg.hooks.is_empty() {
        println!("hooks: none");
    }
    for hook in &cfg.hooks {
        println!(
            "hook: {} -> {} (timeout {}s, fail_closed {})",
            hook.matcher,
            hook.command.join(" "),
            hook.timeout_secs,
            hook.fail_closed
        );
    }

    ExitCode::SUCCESS
}

fn list_or_none(items: &[String]) -> String {
    if items.is_empty() {
        "none".to_string()
    } else {
        items.join(", ")
    }
}

fn decision_name(decision: &barry_protocol::Decision) -> &'static str {
    match decision {
        barry_protocol::Decision::Allow => "allow",
        barry_protocol::Decision::Deny { .. } => "deny",
        barry_protocol::Decision::Ask { .. } => "ask",
        // Decision is non-exhaustive: label a variant this code does not know.
        _ => "unknown",
    }
}

async fn run_headless(
    mut cfg: Config,
    prompt: String,
    json: bool,
    model: Option<String>,
    resume: Option<String>,
    approval_file: Option<PathBuf>,
) -> ExitCode {
    // Without an approval file every request is denied, unless the config says
    // otherwise. With one, only the listed actions are approved.
    let approver: Arc<dyn Approver> = match approval_file {
        None if cfg.headless == HeadlessApprovals::Allow => Arc::new(AllowApprover),
        None => Arc::new(HeadlessApprover),
        Some(path) => {
            let cwd = std::env::current_dir().unwrap_or_default();
            match PolicyFileApprover::from_file(&path, &cwd, cfg.fs_protected.clone()) {
                Ok(approver) => Arc::new(approver),
                Err(err) => {
                    eprintln!("{err}");
                    return ExitCode::from(2);
                }
            }
        }
    };
    let model = cfg.model(model.as_deref().unwrap_or(&cfg.default_model));
    // The audit log records the model actually used, including --model.
    cfg.default_model = model.id.clone();
    cfg.context_window = model.context_window;

    // Temporary provider wiring until PLAN 6.8 model profiles (M6): the base
    // URL comes from the environment, with a local-server default.
    let provider_config = match parse_provider_config() {
        Ok(config) => config,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(exit::CONFIG);
        }
    };

    let provider = match build_provider(&model, &provider_config) {
        Ok(provider) => provider,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(exit::CONFIG);
        }
    };

    // Build the sandbox policy from config. Headless mode never trusts
    // project config, so only defaults + config file values apply.
    // A policy that cannot be built is a config error: report it and exit 2
    // rather than panicking halfway through starting a session (#44).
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

    let mut agent = match resume {
        Some(spec) => {
            let path = match session::resolve_session(&spec) {
                Ok(path) => path,
                Err(err) => {
                    eprintln!("{err}");
                    return ExitCode::from(exit::CONFIG);
                }
            };
            match Agent::resume(cfg, provider, approver, policy, &path) {
                Ok(agent) => agent,
                Err(err) => {
                    eprintln!("{err}");
                    return ExitCode::from(1);
                }
            }
        }
        None => {
            let mut agent = match Agent::new(cfg, provider, approver, policy) {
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

    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let handle = tokio::spawn(async move {
        let result = agent.run_turn(&prompt, tx, cancel).await;
        (agent, result)
    });

    let mut turn_limited = false;
    let mut wrote_text = false;
    let mut thinking = render::Thinking::default();
    while let Some(event) = rx.next().await {
        if matches!(&event, Event::Notice(msg) if msg == "turn limit reached") {
            turn_limited = true;
        }

        if !json && let Event::Notice(text) = &event {
            // Why a run stopped early; stdout holds only the answer.
            eprintln!("{text}");
        }

        if json {
            match serde_json::to_string(&event) {
                Ok(line) => println!("{line}"),
                Err(err) => {
                    eprintln!("failed to serialize event: {err}");
                    return ExitCode::from(1);
                }
            }
        } else if let Event::TextDelta(text) = &event {
            thinking.finish();
            print!("{text}");
            let _ = std::io::stdout().flush();
            wrote_text = true;
        } else if let Event::ReasoningDelta(text) = &event {
            thinking.delta(text);
        }
    }

    thinking.finish();
    if wrote_text {
        println!();
    }

    let (stats, outcome) = match handle.await {
        Ok((agent, result)) => (
            agent.run_stats().clone(),
            result.map_err(|err| err.to_string()),
        ),
        Err(err) => (
            RunStats::default(),
            Err(format!("agent task failed: {err}")),
        ),
    };
    let stop = match outcome {
        Ok(stop) => stop,
        Err(message) => {
            eprintln!("{message}");
            StopReason::Error(message)
        }
    };

    // PLAN 6.9 exit codes, extended in `exit`.
    let code = exit::for_run(&stop, turn_limited, stats.denied_actions);

    if json {
        // The last line of `--json` output: what a CI job or orchestrator
        // needs without replaying every event.
        let summary = Event::RunSummary(RunSummary {
            stop_reason: stop,
            exit_code: code,
            turn_limit_reached: turn_limited,
            denied_actions: stats.denied_actions,
            usage: stats.usage,
            files_changed: stats.files_changed.into_iter().collect(),
        });
        match serde_json::to_string(&summary) {
            Ok(line) => println!("{line}"),
            Err(err) => {
                eprintln!("failed to serialize summary: {err}");
                return ExitCode::from(exit::FAILURE);
            }
        }
    }

    ExitCode::from(code)
}
