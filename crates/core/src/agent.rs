//! The turn loop: request, stream, dispatch tools, feed results back.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use barry_llm::{LlmEvent, LlmRequest, Provider};
use barry_policy::{Policy, SessionGrants};
use barry_protocol::{DecidedBy, Decision, Event, Message, StopReason, ToolCall, Usage};
use futures::channel::mpsc;
use futures::sink::SinkExt;
use futures::stream::StreamExt;
use tokio_util::sync::CancellationToken;

use crate::budget::{BudgetTracker, Exceeded};
use crate::config::Config;
use crate::context::truncate::truncate;
use crate::hooks::Hook;
use crate::prompt::{PromptContext, custom_prompt, system_prompt};
use crate::redact::Redactor;
use crate::session::{self, EntryKind, SessionLog, decided_by_label, decision_label};
use crate::tools::agent::{NAME as AGENT_TOOL, SubAgentApprover, instructions};
use crate::tools::{
    ReadState, ToolContext, ToolResult, ToolSet, admit_sub_agent, execute_tool, tool_specs,
};
use crate::{Approver, BoxFuture, CoreError};

/// Wraps a tool result for the model (PLAN 5). Kept here rather than in
/// `tools` because it is a property of the message, not of the tool.
fn wrap_tool_output(tool: &str, ok: bool, content: &str) -> String {
    format!("<tool_output tool=\"{tool}\" ok=\"{ok}\">\n{content}\n</tool_output>")
}

/// What one `run_turn` did, for a final report.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RunStats {
    /// Tool calls refused by policy, a hook, or the approver.
    pub denied_actions: u64,
    /// Absolute paths changed through the write and edit tools, sorted.
    pub files_changed: BTreeSet<PathBuf>,
    /// Token usage summed over the run, when the provider reported any.
    pub usage: Option<Usage>,
}

/// The one-line description shown while a tool runs (#20).
///
/// `write` and `edit` carry whole files in their arguments, and echoing those
/// buries the rest of the session; the path is what the user needs to see. The
/// other tools keep their arguments, which are short.
fn tool_display(call: &ToolCall) -> String {
    if matches!(call.name.as_str(), "write" | "edit")
        && let Some(path) = call.arguments.get("path").and_then(|p| p.as_str())
    {
        return format!("{} {path}", call.name);
    }
    format!("{} {}", call.name, call.arguments)
}

/// The user message that asks for a summary (PLAN 6.4, step 2).
const SUMMARISE_PROMPT: &str = "Summarise the conversation so far for continuing the task: goals, \
    decisions, files changed, current state, open problems. Be concise.";

/// How many of the newest user turns compaction leaves untouched (#21).
///
/// Summarising them away would drop the request being answered and the tool
/// results it depends on, leaving the model to answer something it can no
/// longer see.
const KEEP_RECENT_TURNS: usize = 2;

/// The start of the message that stands in for summarised messages.
pub(crate) const SUMMARY_HEADING: &str = "[Summary of earlier conversation]";

/// The message that replaces summarised messages, in a run and on resume.
pub(crate) fn summary_message(summary: &str) -> Message {
    Message::User {
        content: format!("{SUMMARY_HEADING}\n{summary}"),
    }
}

/// The part of `tokens` that `bytes` out of `total_bytes` stand for.
fn share(tokens: u64, bytes: u64, total_bytes: u64) -> u64 {
    tokens.saturating_mul(bytes) / total_bytes.max(1)
}

/// The user message sent after a reply reached the output limit.
const CONTINUE_PROMPT: &str = "Your reply was cut off at the output limit. Continue where it \
    stopped. A tool call that was cut off did not run: make it again, in smaller parts.";

/// Cut-off replies in a row before the run fails. A model that cannot finish a
/// reply in this many tries will not finish it in more.
const MAX_CUT_OFF_REPLIES: u32 = 3;

/// Model requests a sub-agent may make (PLAN 6.6).
const SUB_AGENT_TURNS: u64 = 20;

/// The notice of a run that used all its turns.
const TURN_LIMIT_NOTICE: &str = "turn limit reached";

/// The longest answer a sub-agent hands back, in bytes.
const MAX_SUB_AGENT_ANSWER: usize = 30_000;

/// What `maybe_compact` did to the context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompactOutcome {
    /// The estimate is under the threshold; nothing to do.
    Fits,
    /// The history was reduced and the request can be sent.
    Compacted,
    /// The context is over the threshold and cannot be reduced any further.
    ContextFull,
}

/// The main agent that drives the turn loop.
///
/// `history` outlives a single turn: the M2 REPL and BC-2.9 both need the
/// next request to carry what happened in the previous one (notably the
/// "interrupted by user" tool result of a cancelled command). The system
/// prompt is not stored; it is prepended to every request.
pub struct Agent {
    pub(crate) cfg: Config,
    provider: Arc<dyn Provider>,
    pub(crate) approver: Arc<dyn Approver>,
    /// Always present (#30): a missing policy used to mean "unsandboxed bash,
    /// unrestricted writes", which is not a mode any run should reach by
    /// accident. Immutable after construction.
    policy: Policy,
    /// Approvals given during this session, passed alongside the policy.
    grants: SessionGrants,
    /// `sandbox.unsandboxed = true`: bash runs without the OS sandbox (#30).
    unsandboxed: bool,
    /// Variables with barry's own API keys, kept from unsandboxed commands.
    key_env: Vec<String>,
    history: Vec<Message>,
    /// Working directory this agent works in (#28), captured once instead of
    /// asking the process during a turn.
    cwd: PathBuf,
    /// Built once so every request carries the same prefix (PLAN 5.2).
    system_prompt: String,
    /// Context window (tokens) used for compaction heuristics.
    context_window: u64,
    /// Where the request being answered is in `history`. Compaction inside a
    /// turn keeps it verbatim.
    turn_start: usize,
    /// Usage the provider reported for the last response (#23).
    last_usage: Option<Usage>,
    /// Input tokens the provider reported for the last response (#23).
    last_input_tokens: u64,
    /// Output tokens the provider reported for the last response.
    last_output_tokens: u64,
    /// History size at the moment that response arrived.
    bytes_at_response: u64,
    /// Audit log, when a session is being recorded (PLAN 6.7).
    session: Option<SessionLog>,
    /// Whether a session-log write failure has already been reported.
    session_warned: bool,
    /// Masks secrets in tool output before it reaches the model (#17).
    redactor: Redactor,
    /// Compiled `PreToolUse` hooks (PLAN 6.5).
    hooks: Vec<Hook>,
    /// Totals for the latest `run_turn`.
    stats: RunStats,
    /// Budget totals for the current `run_turn`.
    budget: BudgetTracker,
    /// Files the model has read or written, for the `edit` stale check.
    reads: ReadState,
    /// The tools offered to the model, and the only ones it can call.
    tools: ToolSet,
    /// Sub-agents started so far, to number them in the session log.
    sub_agents: u32,
    /// For a sub-agent with a session log: the id of the agent that lent it.
    lender_id: Option<String>,
}

impl Agent {
    /// Build an agent for the process's working directory and home.
    ///
    /// This is the only place that asks the process for either (#28).
    /// Everything afterwards works from the values stored on the agent, so
    /// several agents in one process - sub-agents later, or tests with
    /// different workspaces - do not share whatever directory the process
    /// happens to be in.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if a configured hook fails to compile.
    pub fn new(
        cfg: crate::config::Config,
        provider: Arc<dyn Provider>,
        approver: Arc<dyn Approver>,
        policy: Policy,
    ) -> Result<Self, CoreError> {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let home = std::env::var("HOME").map_or_else(|_| PathBuf::from("."), PathBuf::from);
        Self::with_paths(cfg, provider, approver, policy, cwd, home)
    }

    /// Build an agent for an explicit working directory and home (#28).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if a configured hook fails to compile.
    pub fn with_paths(
        cfg: crate::config::Config,
        provider: Arc<dyn Provider>,
        approver: Arc<dyn Approver>,
        policy: Policy,
        cwd: PathBuf,
        home: PathBuf,
    ) -> Result<Self, CoreError> {
        let date = crate::prompt::today();

        // PLAN 6.3: assemble the AGENTS.md and skills sections for the prompt.
        let git_root = find_git_root(&cwd);
        let agents_md_section = crate::context::instructions_section(&git_root, &cwd);
        let global_skills = home.join(".config/barry/skills");
        let project_skills = git_root.join(".barry/skills");
        let skills_section = crate::context::skills_section(&global_skills, &project_skills);

        let facts = PromptContext {
            cwd: &cwd,
            os: std::env::consts::OS,
            date: &date,
            agents_md_section: &agents_md_section,
            skills_section: &skills_section,
        };
        let system_prompt = match &cfg.system_prompt {
            Some(own) => custom_prompt(own, &facts),
            None => system_prompt(&facts),
        };

        cfg.budgets.validate().map_err(CoreError::Config)?;
        let budget = BudgetTracker::new(cfg.budgets.clone());
        let context_window = cfg.context_window;
        let unsandboxed = cfg.sandbox_unsandboxed;
        let key_env = cfg.key_env_names();
        let hooks: Vec<Hook> = cfg
            .hooks
            .iter()
            .cloned()
            .map(Hook::new)
            .collect::<Result<Vec<Hook>, CoreError>>()?;
        Ok(Self {
            cfg,
            provider,
            approver,
            policy,
            grants: SessionGrants::new(),
            unsandboxed,
            key_env,
            cwd,
            history: Vec::new(),
            system_prompt,
            context_window,
            turn_start: 0,
            last_usage: None,
            last_input_tokens: 0,
            last_output_tokens: 0,
            bytes_at_response: 0,
            session: None,
            session_warned: false,
            redactor: Redactor::from_env(),
            hooks,
            stats: RunStats::default(),
            budget,
            reads: ReadState::default(),
            tools: ToolSet::Main,
            sub_agents: 0,
            lender_id: None,
        })
    }

    /// Attach an audit log and record `session_start` (PLAN 6.7).
    #[must_use]
    pub fn with_session_log(mut self, mut log: SessionLog) -> Self {
        if let Err(err) = log.append(EntryKind::SessionStart {
            cwd: self.cwd.display().to_string(),
            model: self.cfg.default_model.clone(),
            barry_version: env!("CARGO_PKG_VERSION").to_string(),
            policy_sha256: session::policy_fingerprint(&self.policy),
        }) {
            self.session_warned = true;
            eprintln!("warning: session log write failed: {err}");
        }
        // #30: running without the OS sandbox is a decision, so the audit
        // trail names it rather than leaving it to be inferred from a missing
        // policy hash.
        if self.unsandboxed {
            eprintln!("warning: sandbox.unsandboxed = true: bash runs without the OS sandbox");
            if let Err(err) = log.append(EntryKind::Notice {
                text: "sandbox disabled by config: bash runs without the OS sandbox".to_string(),
            }) {
                self.session_warned = true;
                eprintln!("warning: session log write failed: {err}");
            }
        }
        self.session = Some(log);
        self
    }

    /// Rebuild an agent from a session log (BC-5.5, PLAN 6.7).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Session`] if the log cannot be read, fails hash-chain
    /// verification, or cannot be reopened for appending.
    pub fn resume(
        cfg: crate::config::Config,
        provider: Arc<dyn Provider>,
        approver: Arc<dyn Approver>,
        policy: Policy,
        session_file: &Path,
    ) -> Result<Self, CoreError> {
        // Never extend a chain that does not verify: the audit trail is the
        // point of resuming from it.
        let report = session::verify(session_file)?;
        if let Some(line) = report.broken_at {
            return Err(CoreError::SessionBroken { line });
        }
        let history = session::replay_history(session_file)?;
        let log = SessionLog::open_append(session_file)?;

        let mut agent = Self::new(cfg, provider, approver, policy)?;
        agent.history = history;
        agent.session = Some(log);
        Ok(agent)
    }

    /// Append one entry, warning once if the log becomes unwritable. The turn
    /// continues: a full disk must not block the user's work, but it must not
    /// be silent either.
    fn log(&mut self, kind: EntryKind) {
        let Some(session) = self.session.as_mut() else {
            return;
        };
        if let Err(err) = session.append(kind)
            && !self.session_warned
        {
            self.session_warned = true;
            eprintln!("warning: session log write failed: {err}");
        }
    }

    /// Record the decision for a call the agent never handed to `execute_tool`
    /// (a cancelled call). Executed calls log their own decision before
    /// running (BC-5.1).
    fn log_decision(&mut self, call: &ToolCall, decision: Decision, decided_by: DecidedBy) {
        self.log(EntryKind::ToolDecision {
            call_id: call.id.clone(),
            tool: call.name.clone(),
            input: call.arguments.clone(),
            decision: decision_label(&decision),
            decided_by: decided_by_label(&decided_by),
        });
    }

    /// Record the outcome after a tool finishes.
    /// The content a tool result contributes to the model (#17).
    ///
    /// Tool output can carry credentials - `cat .env`, a grep over a config
    /// file - and the provider may be remote. Redaction is opt-in, so the
    /// default keeps BC-5.3: the model sees the real output, while the session
    /// log is redacted either way.
    fn model_tool_content(&self, result: &ToolResult) -> String {
        if self.cfg.redact_tool_output {
            self.redactor.redact(&result.content)
        } else {
            result.content.clone()
        }
    }

    fn log_result(&mut self, call: &ToolCall, result: &ToolResult) {
        self.log(EntryKind::ToolResult {
            call_id: call.id.clone(),
            ok: result.ok,
            bytes: result.content.len(),
            exit_code: result.exit_code,
        });
    }

    /// Total bytes of readable content in the conversation history.
    fn history_bytes(&self) -> u64 {
        self.history.iter().map(message_bytes).sum()
    }

    /// Token estimate for compaction (PLAN 6.4, #23).
    ///
    /// The provider reports how many tokens the last request actually cost, so
    /// that number is used and only the messages added since fall back to the
    /// bytes / 4 heuristic. Without a report the whole history is estimated.
    fn estimate_tokens(&self) -> u64 {
        let reported = self.last_input_tokens + self.last_output_tokens;
        if reported == 0 {
            return self.history_bytes() / 4;
        }
        let added = self.history_bytes().saturating_sub(self.bytes_at_response);
        reported + added / 4
    }

    /// Compaction threshold: context window minus a safety reserve.
    fn compaction_threshold(&self) -> u64 {
        self.context_window
            .saturating_sub(crate::config::CONTEXT_RESERVE)
    }

    /// Replace the content of older Tool messages with a clearance marker,
    /// keeping the newest ~20,000 tokens of tool output (PLAN 6.4, step 1).
    fn clear_old_tool_outputs(&mut self) {
        const KEEP_TOKENS: u64 = 20_000;
        let tool_indices: Vec<(usize, u64)> = self
            .history
            .iter()
            .enumerate()
            .filter_map(|(i, m)| match m {
                Message::Tool { content, .. } => Some((i, content.len() as u64)),
                _ => None,
            })
            .collect();
        let tool_tokens: u64 = tool_indices.iter().map(|(_, b)| b / 4).sum();
        if tool_tokens <= KEEP_TOKENS {
            return;
        }
        let before = (self.estimate_tokens(), self.history_bytes());
        let mut remaining = tool_tokens;
        for (i, bytes) in tool_indices {
            if remaining <= KEEP_TOKENS {
                break;
            }
            remaining -= bytes / 4;
            if let Message::Tool { content, .. } = &mut self.history[i] {
                *content = "[output cleared to save context]".to_string();
                self.log(EntryKind::Notice {
                    text: "cleared old tool output to save context".to_string(),
                });
            }
        }
        self.rebase_estimate(before);
    }

    /// Correct the token estimate after the history was rewritten. The
    /// provider's last report still counts what is gone now, so without this
    /// nothing would seem to have been freed until the next response.
    fn rebase_estimate(&mut self, (tokens, bytes): (u64, u64)) {
        let now = self.history_bytes();
        let freed = share(
            tokens,
            bytes.saturating_sub(now),
            bytes + self.fixed_bytes(),
        );
        self.last_input_tokens = tokens.saturating_sub(freed) + now.saturating_sub(bytes) / 4;
        self.last_output_tokens = 0;
        self.bytes_at_response = now;
    }

    /// Bytes of every request that are not in the history.
    fn fixed_bytes(&self) -> u64 {
        let tools = serde_json::to_string(&tool_specs(self.tools)).map_or(0, |specs| specs.len());
        (self.system_prompt.len() + tools) as u64
    }

    /// Run compaction before building an LLM request (PLAN 6.4).
    ///
    /// Order matters: clearing old tool output is free, a summarisation request
    /// costs a model round trip, and once neither can bring the estimate under
    /// the threshold the turn must stop rather than send a request that will
    /// overflow (#22).
    async fn maybe_compact(
        &mut self,
        cancel: &CancellationToken,
    ) -> Result<CompactOutcome, CoreError> {
        if self.estimate_tokens() <= self.compaction_threshold() {
            return Ok(CompactOutcome::Fits);
        }

        // Step 1: clear old tool outputs.
        self.clear_old_tool_outputs();
        if self.estimate_tokens() <= self.compaction_threshold() {
            return Ok(CompactOutcome::Compacted);
        }

        // Steps 2-3: summarise, but only what is older than the turns the
        // model still needs (#21). When that is not enough, one long request
        // fills the context by itself: summarise its older steps too.
        let older_turns = 0..self.compaction_split(KEEP_RECENT_TURNS);
        if self.summarise(older_turns, cancel).await?
            && self.estimate_tokens() <= self.compaction_threshold()
        {
            return Ok(CompactOutcome::Compacted);
        }
        let older_steps = self.older_steps();
        if self.summarise(older_steps, cancel).await?
            && self.estimate_tokens() <= self.compaction_threshold()
        {
            return Ok(CompactOutcome::Compacted);
        }
        // Nothing old enough to summarise, no summary came back, or it did not
        // free enough: there is no safe way to shrink the context further.
        // Every compaction is followed by a model step, so `max_turns` and the
        // budgets bound how many a run can make (#22).
        Ok(CompactOutcome::ContextFull)
    }

    /// The steps of the current request that a summary can replace: everything
    /// after the request itself, up to the newest steps. Those stay verbatim,
    /// as many as fit in half the threshold and always at least one.
    fn older_steps(&self) -> std::ops::Range<usize> {
        let first = self.turn_start + 1;
        // Measured in the tokens the provider counts: code and non-English
        // text take far more of them than one per four bytes.
        let total_tokens = self.estimate_tokens();
        let total_bytes = self.history_bytes() + self.fixed_bytes();
        let keep_tokens = self.compaction_threshold() / 2;
        let mut cut = self.history.len();
        let mut bytes = 0;
        for i in (first..self.history.len()).rev() {
            bytes += message_bytes(&self.history[i]);
            // Cutting anywhere else would part a tool call from its result.
            if !matches!(self.history[i], Message::Assistant { .. }) {
                continue;
            }
            if cut < self.history.len() && share(total_tokens, bytes, total_bytes) > keep_tokens {
                break;
            }
            cut = i;
        }
        // Summarising only the previous summary again would free nothing.
        if cut <= first + 1 {
            return first..first;
        }
        first..cut
    }

    /// Where the summarised region ends: the index of the `keep_turns`-th most
    /// recent user turn, or 0 when the history has fewer turns than that.
    ///
    /// Cutting at a user message keeps every assistant tool call with its
    /// results, as PLAN 6.4 requires, and keeps the request being answered and
    /// its pending tool calls verbatim.
    fn compaction_split(&self, keep_turns: usize) -> usize {
        if keep_turns == 0 {
            return self.history.len();
        }
        let starts: Vec<usize> = self
            .history
            .iter()
            .enumerate()
            .filter(|(_, m)| matches!(m, Message::User { .. }))
            .map(|(i, _)| i)
            .collect();
        if starts.len() <= keep_turns {
            return 0;
        }
        starts[starts.len() - keep_turns].min(self.turn_start)
    }

    /// Send one non-streaming summarisation request and replace the messages
    /// in `range` with a single summary message (PLAN 6.4, step 3). The model
    /// also sees what comes before the range, so it knows the request.
    ///
    /// Returns false when there was nothing old enough to summarise or the
    /// provider returned an empty summary: an empty answer must never wipe the
    /// context (#21).
    async fn summarise(
        &mut self,
        range: std::ops::Range<usize>,
        cancel: &CancellationToken,
    ) -> Result<bool, CoreError> {
        if range.is_empty() {
            return Ok(false);
        }

        let mut messages: Vec<Message> = vec![Message::System {
            content: self.system_prompt.clone(),
        }];
        messages.extend(self.history[..range.end].iter().cloned());
        messages.push(Message::User {
            content: SUMMARISE_PROMPT.to_string(),
        });

        let req = LlmRequest {
            messages,
            tools: vec![],
        };
        // Ctrl-C interrupts compaction like any other request (#21).
        let mut stream = self.provider.stream(req, cancel.clone());
        let mut summary = String::new();
        while let Some(event) = stream.next().await {
            let event = event?;
            if let LlmEvent::Done { message, stop, .. } = event {
                // Half a summary must not replace the conversation.
                if let StopReason::Error(message) = stop {
                    return Err(CoreError::Provider(message));
                }
                if let Message::User { content } | Message::Tool { content, .. } = message {
                    summary = content;
                } else if let Message::Assistant {
                    content: Some(text),
                    ..
                } = message
                {
                    summary = text;
                }
                break;
            }
        }

        if summary.trim().is_empty() {
            self.log(EntryKind::Notice {
                text: "compaction skipped: the summary was empty".to_string(),
            });
            return Ok(false);
        }

        // PLAN 6.6: raw messages stay in the log; record what was compacted.
        self.log(EntryKind::Compaction {
            removed_seq_range: [range.start as u64, range.end as u64],
            summary: summary.clone(),
        });
        let before = (self.estimate_tokens(), self.history_bytes());
        if range.end <= self.turn_start {
            self.turn_start = self.turn_start + 1 - range.len();
        }
        self.history.splice(range, [summary_message(&summary)]);
        self.rebase_estimate(before);

        self.log(EntryKind::Notice {
            text: "summarised earlier conversation to save context".to_string(),
        });
        Ok(true)
    }

    /// Force compaction of the conversation context (PLAN 6.7 `/compact`).
    ///
    /// An explicit request summarises the whole history, including the current
    /// turn, because the user asked for the context to be reduced. Returns
    /// `true` when the history was replaced.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the summarisation request fails or the session
    /// log cannot be written.
    pub async fn compact(&mut self) -> Result<bool, CoreError> {
        if self.history.is_empty() {
            return Ok(false);
        }
        self.summarise(0..self.history.len(), &CancellationToken::new())
            .await
    }

    /// End the run because a budget ran out: tell the user, record it, and
    /// finish the turn with a distinct stop reason.
    async fn stop_for_budget(
        &mut self,
        exceeded: Exceeded,
        events: &mut mpsc::Sender<Event>,
    ) -> Result<StopReason, CoreError> {
        events
            .send(Event::Notice(exceeded.message.clone()))
            .await
            .map_err(|_| CoreError::ChannelClosed)?;
        self.log(EntryKind::Notice {
            text: exceeded.message,
        });
        let stop = StopReason::BudgetExceeded(exceeded.kind);
        events
            .send(Event::TurnFinished {
                stop: stop.clone(),
                usage: Some(self.budget.usage()),
            })
            .await
            .map_err(|_| CoreError::ChannelClosed)?;
        Ok(stop)
    }

    /// Run one user turn: call the model and execute its tool calls until it stops.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Provider`] if the model stream or a tool executor
    /// fails, [`CoreError::ChannelClosed`] if the event receiver is dropped, and
    /// [`CoreError`] if context compaction fails.
    pub async fn run_turn(
        &mut self,
        user_input: &str,
        events: mpsc::Sender<Event>,
        cancel: CancellationToken,
    ) -> Result<StopReason, CoreError> {
        self.budget = BudgetTracker::new(self.cfg.budgets.clone());
        self.stats = RunStats::default();
        self.run_request(user_input, events, cancel).await
    }

    /// Hand a task to a sub-agent and return its answer (PLAN 6.6).
    ///
    /// The sub-agent borrows what must stay shared: the approvals given this
    /// session, the budget, the totals and the session log, where its entries
    /// carry its own id. It has its own history, so only the answer costs this
    /// agent context. Boxed because an agent runs inside an agent here.
    fn run_sub_agent<'a>(
        &'a mut self,
        call: &'a ToolCall,
        events: &'a mut mpsc::Sender<Event>,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, Result<ToolResult, CoreError>> {
        Box::pin(async move {
            let mut ctx = ToolContext {
                policy: &self.policy,
                grants: &mut self.grants,
                unsandboxed: self.unsandboxed,
                key_env: &self.key_env,
                approver: &self.approver,
                cancel,
                cwd: &self.cwd,
                hooks: &self.hooks,
                tools: self.tools,
                reads: &mut self.reads,
            };
            let arguments = match admit_sub_agent(call, &mut ctx, self.session.as_mut()).await? {
                Ok(arguments) => arguments,
                Err(result) => return Ok(result),
            };
            let task = arguments
                .get("task")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            if task.trim().is_empty() {
                let message = "agent failed: missing task".to_string();
                return Ok(ToolResult::new(false, message.clone(), message));
            }
            let allow_writes = arguments
                .get("allow_writes")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);

            self.sub_agents += 1;
            let id = format!("sub-{}", self.sub_agents);
            let mut child = self.lend_to_sub_agent(&id, allow_writes);
            let (tx, mut rx) = mpsc::channel(32);
            let mut turn_limited = false;
            let forward = async {
                while let Some(event) = rx.next().await {
                    let event = match event {
                        // Its text is for this agent, and its turns are not
                        // this run's turns: only show what it does.
                        Event::ToolStarted {
                            id: call,
                            name,
                            display,
                        } => Event::ToolStarted {
                            id: format!("{id}/{call}"),
                            name,
                            display: format!("[sub-agent] {display}"),
                        },
                        Event::ToolFinished {
                            id: call,
                            ok,
                            display,
                        } => Event::ToolFinished {
                            id: format!("{id}/{call}"),
                            ok,
                            display: format!("[sub-agent] {display}"),
                        },
                        Event::Notice(text) => {
                            turn_limited |= text == TURN_LIMIT_NOTICE;
                            continue;
                        }
                        _ => continue,
                    };
                    // A closed channel fails this agent's own next event.
                    let _ = events.send(event).await;
                }
            };
            let (stop, ()) = futures::join!(child.run_request(task, tx, cancel.clone()), forward);
            let answer = child.last_text();
            self.take_back(child);

            let stopped = match stop {
                Ok(StopReason::Stop) if turn_limited => "turn limit".to_string(),
                Ok(StopReason::Stop) => {
                    let answer = truncate(&answer, MAX_SUB_AGENT_ANSWER).into_owned();
                    return Ok(ToolResult::new(true, answer, format!("{id} finished")));
                }
                Ok(StopReason::Aborted) => return Ok(ToolResult::interrupted()),
                Ok(StopReason::ContextFull) => "context full".to_string(),
                Ok(StopReason::BudgetExceeded(_)) => "run budget exceeded".to_string(),
                Ok(other) => format!("{other:?}"),
                Err(err) => err.to_string(),
            };
            let content = format!("[sub-agent stopped: {stopped}]\n{answer}");
            Ok(ToolResult::new(
                false,
                truncate(content.trim_end(), MAX_SUB_AGENT_ANSWER).into_owned(),
                format!("{id} stopped: {stopped}"),
            ))
        })
    }

    /// Build a sub-agent that holds this agent's shared state until
    /// [`Self::take_back`].
    fn lend_to_sub_agent(&mut self, id: &str, allow_writes: bool) -> Self {
        let mut session = self.session.take();
        let lender_id = session.as_mut().map(|log| log.set_agent_id(id));
        Self {
            cfg: Config {
                max_turns: self.cfg.max_turns.min(SUB_AGENT_TURNS),
                ..self.cfg.clone()
            },
            provider: self.provider.clone(),
            approver: Arc::new(SubAgentApprover(self.approver.clone())),
            policy: self.policy.clone(),
            grants: std::mem::take(&mut self.grants),
            unsandboxed: self.unsandboxed,
            key_env: self.key_env.clone(),
            cwd: self.cwd.clone(),
            history: Vec::new(),
            system_prompt: format!("{}\n\n{}", self.system_prompt, instructions(allow_writes)),
            context_window: self.context_window,
            turn_start: 0,
            last_usage: None,
            last_input_tokens: 0,
            last_output_tokens: 0,
            bytes_at_response: 0,
            session,
            session_warned: self.session_warned,
            redactor: Redactor::from_env(),
            hooks: std::mem::take(&mut self.hooks),
            stats: std::mem::take(&mut self.stats),
            budget: std::mem::replace(
                &mut self.budget,
                BudgetTracker::new(self.cfg.budgets.clone()),
            ),
            reads: ReadState::default(),
            tools: ToolSet::SubAgent { allow_writes },
            sub_agents: 0,
            lender_id,
        }
    }

    fn take_back(&mut self, child: Self) {
        self.session = child.session;
        if let (Some(log), Some(id)) = (&mut self.session, &child.lender_id) {
            log.set_agent_id(id);
        }
        self.session_warned = child.session_warned;
        self.grants = child.grants;
        self.hooks = child.hooks;
        self.stats = child.stats;
        self.budget = child.budget;
    }

    /// The last text the model wrote.
    fn last_text(&self) -> String {
        self.history
            .iter()
            .rev()
            .find_map(|message| match message {
                Message::Assistant {
                    content: Some(text),
                    ..
                } => Some(text.clone()),
                _ => None,
            })
            .unwrap_or_default()
    }

    /// The turn loop for one request, within the current budget and totals.
    async fn run_request(
        &mut self,
        user_input: &str,
        mut events: mpsc::Sender<Event>,
        cancel: CancellationToken,
    ) -> Result<StopReason, CoreError> {
        let user_message = Message::User {
            content: user_input.to_string(),
        };
        self.turn_start = self.history.len();
        self.history.push(user_message.clone());
        self.log(EntryKind::Message {
            message: user_message,
        });

        let tools = tool_specs(self.tools);

        let mut cut_off_replies = 0;
        for _turn in 0..self.cfg.max_turns {
            if let Some(exceeded) = self.budget.exceeded() {
                return self.stop_for_budget(exceeded, &mut events).await;
            }
            events
                .send(Event::TurnStarted)
                .await
                .map_err(|_| CoreError::ChannelClosed)?;

            // PLAN 6.4: compact the context before building the request. A
            // context that cannot be reduced stops the turn here: sending the
            // request would only overflow (#22).
            if self.maybe_compact(&cancel).await? == CompactOutcome::ContextFull {
                let notice = "context full".to_string();
                events
                    .send(Event::Notice(notice.clone()))
                    .await
                    .map_err(|_| CoreError::ChannelClosed)?;
                self.log(EntryKind::Notice { text: notice });
                events
                    .send(Event::TurnFinished {
                        stop: StopReason::ContextFull,
                        usage: self.last_usage.clone(),
                    })
                    .await
                    .map_err(|_| CoreError::ChannelClosed)?;
                return Ok(StopReason::ContextFull);
            }

            let mut messages = Vec::with_capacity(self.history.len() + 1);
            messages.push(Message::System {
                content: self.system_prompt.clone(),
            });
            messages.extend(self.history.iter().cloned());

            // Used to estimate usage when the provider does not report it.
            let request_bytes: u64 = messages.iter().map(message_bytes).sum();
            let req = LlmRequest {
                messages,
                tools: tools.clone(),
            };
            let mut stream = self.provider.stream(req, cancel.clone());

            while let Some(event) = stream.next().await {
                let event = event?;

                match event {
                    LlmEvent::TextDelta(s) => {
                        events
                            .send(Event::TextDelta(s))
                            .await
                            .map_err(|_| CoreError::ChannelClosed)?;
                    }
                    LlmEvent::ReasoningDelta(s) => {
                        events
                            .send(Event::ReasoningDelta(s))
                            .await
                            .map_err(|_| CoreError::ChannelClosed)?;
                    }
                    LlmEvent::Done {
                        mut message,
                        stop,
                        usage,
                    } => {
                        let mut has_text = true;
                        if stop == StopReason::Length
                            && let Message::Assistant {
                                content,
                                tool_calls,
                                ..
                            } = &mut message
                        {
                            // Calls without results make the history invalid,
                            // and the last one may miss half its arguments.
                            tool_calls.clear();
                            has_text = content.is_some();
                        }
                        if let Some(usage) = &usage {
                            let total = self.stats.usage.get_or_insert(Usage {
                                input_tokens: 0,
                                output_tokens: 0,
                            });
                            total.input_tokens =
                                total.input_tokens.saturating_add(usage.input_tokens);
                            total.output_tokens =
                                total.output_tokens.saturating_add(usage.output_tokens);
                        }
                        // Prefer the provider's numbers; otherwise estimate at
                        // 4 bytes per token so a budget still applies.
                        self.budget.add_usage(&usage.clone().unwrap_or(Usage {
                            input_tokens: request_bytes / 4,
                            output_tokens: message_bytes(&message) / 4,
                        }));
                        // Servers refuse an assistant message with nothing in it.
                        if has_text {
                            self.history.push(message.clone());
                            self.log(EntryKind::Message {
                                message: message.clone(),
                            });
                        }
                        // A reported usage replaces the byte estimate for
                        // everything up to this response (#23).
                        if let Some(usage) = usage.clone() {
                            self.last_input_tokens = usage.input_tokens;
                            self.last_output_tokens = usage.output_tokens;
                            self.bytes_at_response = self.history_bytes();
                        }
                        self.last_usage = usage;

                        if stop == StopReason::Length {
                            cut_off_replies += 1;
                        } else {
                            cut_off_replies = 0;
                        }
                        match stop {
                            StopReason::Length if cut_off_replies > MAX_CUT_OFF_REPLIES => {
                                return Err(CoreError::Provider(format!(
                                    "the reply reached the output limit {cut_off_replies} times in a row"
                                )));
                            }
                            StopReason::Length => {
                                let notice =
                                    "reply reached the output limit; asking the model to continue"
                                        .to_string();
                                events
                                    .send(Event::Notice(notice.clone()))
                                    .await
                                    .map_err(|_| CoreError::ChannelClosed)?;
                                self.log(EntryKind::Notice { text: notice });
                                let message = Message::User {
                                    content: CONTINUE_PROMPT.to_string(),
                                };
                                self.history.push(message.clone());
                                self.log(EntryKind::Message { message });
                            }
                            StopReason::Stop => {
                                events
                                    .send(Event::TurnFinished {
                                        stop,
                                        usage: self.last_usage.clone(),
                                    })
                                    .await
                                    .map_err(|_| CoreError::ChannelClosed)?;
                                return Ok(StopReason::Stop);
                            }
                            StopReason::ToolCalls => {
                                let tool_calls = match &message {
                                    Message::Assistant { tool_calls, .. } => tool_calls.clone(),
                                    _ => Vec::new(),
                                };
                                let mut budget_hit: Option<Exceeded> = None;
                                for call in &tool_calls {
                                    if budget_hit.is_none() {
                                        budget_hit = self.budget.exceeded();
                                    }
                                    // Once a cancel lands or a budget runs out, the
                                    // remaining calls are not executed, but each still
                                    // gets a Tool message: the model rejects a reply
                                    // whose call ids are not all answered, so the
                                    // history must stay well formed.
                                    if cancel.is_cancelled() || budget_hit.is_some() {
                                        let (why, decided_by) = if cancel.is_cancelled() {
                                            ("interrupted by user", DecidedBy::User)
                                        } else {
                                            ("not run: run budget exceeded", DecidedBy::Default)
                                        };
                                        events
                                            .send(Event::ToolFinished {
                                                id: call.id.clone(),
                                                ok: false,
                                                display: why.to_string(),
                                            })
                                            .await
                                            .map_err(|_| CoreError::ChannelClosed)?;
                                        let interrupted = ToolResult::interrupted();
                                        self.log_decision(
                                            call,
                                            Decision::Deny {
                                                reason: why.to_string(),
                                            },
                                            decided_by,
                                        );
                                        self.log_result(call, &interrupted);
                                        let tool_message = Message::Tool {
                                            tool_call_id: call.id.clone(),
                                            content: wrap_tool_output(&call.name, false, why),
                                            ok: false,
                                        };
                                        self.history.push(tool_message.clone());
                                        self.log(EntryKind::Message {
                                            message: tool_message,
                                        });
                                        continue;
                                    }

                                    let display = tool_display(call);
                                    events
                                        .send(Event::ToolStarted {
                                            id: call.id.clone(),
                                            name: call.name.clone(),
                                            display,
                                        })
                                        .await
                                        .map_err(|_| CoreError::ChannelClosed)?;

                                    // A tool error is a result, not a turn failure.
                                    let result = if call.name == AGENT_TOOL
                                        && self.tools == ToolSet::Main
                                    {
                                        self.run_sub_agent(call, &mut events, &cancel).await
                                    } else {
                                        let mut ctx = ToolContext {
                                            policy: &mut self.policy,
                                            grants: &mut self.grants,
                                            unsandboxed: self.unsandboxed,
                                            key_env: &self.key_env,
                                            approver: &self.approver,
                                            cancel: &cancel,
                                            cwd: &self.cwd,
                                            hooks: &self.hooks,
                                            tools: self.tools,
                                            reads: &mut self.reads,
                                        };
                                        execute_tool(call, &mut ctx, self.session.as_mut()).await
                                    }
                                    .unwrap_or_else(|err| ToolResult::internal_error(&err));
                                    self.budget.add_bash(result.bash_time);
                                    if result.denied {
                                        self.stats.denied_actions += 1;
                                    }
                                    if let Some(path) = &result.changed {
                                        self.stats.files_changed.insert(path.clone());
                                    }

                                    events
                                        .send(Event::ToolFinished {
                                            id: call.id.clone(),
                                            ok: result.ok,
                                            display: result.display.clone(),
                                        })
                                        .await
                                        .map_err(|_| CoreError::ChannelClosed)?;

                                    self.log_result(call, &result);

                                    // PLAN 5: every result is wrapped, so the model can
                                    // tell tool output apart from conversation text.
                                    let tool_message = Message::Tool {
                                        tool_call_id: call.id.clone(),
                                        content: wrap_tool_output(
                                            &call.name,
                                            result.ok,
                                            &self.model_tool_content(&result),
                                        ),
                                        ok: result.ok,
                                    };
                                    self.history.push(tool_message.clone());
                                    self.log(EntryKind::Message {
                                        message: tool_message,
                                    });
                                }

                                if cancel.is_cancelled() {
                                    events
                                        .send(Event::TurnFinished {
                                            stop: StopReason::Aborted,
                                            usage: self.last_usage.clone(),
                                        })
                                        .await
                                        .map_err(|_| CoreError::ChannelClosed)?;
                                    return Ok(StopReason::Aborted);
                                }
                                if let Some(exceeded) =
                                    budget_hit.or_else(|| self.budget.exceeded())
                                {
                                    return self.stop_for_budget(exceeded, &mut events).await;
                                }
                                // loop continues: call LLM again with tool results
                            }
                            StopReason::Aborted => {
                                events
                                    .send(Event::TurnFinished {
                                        stop,
                                        usage: self.last_usage.clone(),
                                    })
                                    .await
                                    .map_err(|_| CoreError::ChannelClosed)?;
                                return Ok(StopReason::Aborted);
                            }
                            StopReason::Error(message) => {
                                return Err(CoreError::Provider(message));
                            }
                            _ => return Err(CoreError::Provider("unexpected stop reason".into())),
                        }
                    }
                    // Unknown event kinds (LlmEvent is non-exhaustive) are ignored.
                    _ => {}
                }

                if cancel.is_cancelled() {
                    return Ok(StopReason::Aborted);
                }
            }
        }

        // PLAN 5: the limit is a normal stop with a notice, not an error.
        // The CLI turns this notice into exit code 3 (BC-2.10).
        let notice = TURN_LIMIT_NOTICE.to_string();
        events
            .send(Event::Notice(notice.clone()))
            .await
            .map_err(|_| CoreError::ChannelClosed)?;
        self.log(EntryKind::Notice { text: notice });
        events
            .send(Event::TurnFinished {
                stop: StopReason::Stop,
                usage: self.last_usage.clone(),
            })
            .await
            .map_err(|_| CoreError::ChannelClosed)?;
        Ok(StopReason::Stop)
    }

    /// Totals for the latest `run_turn`: denials, changed files, usage.
    #[must_use]
    pub fn run_stats(&self) -> &RunStats {
        &self.stats
    }

    /// The audit log path, when this agent is recording a session.
    pub fn session_path(&self) -> Option<&Path> {
        self.session.as_ref().map(SessionLog::path)
    }

    /// Directories granted this session (PLAN 6.9 `/grants`).
    #[must_use]
    pub fn grants(&self) -> Vec<std::path::PathBuf> {
        self.grants.dirs().to_vec()
    }

    /// Replace the provider after `/model` changes the model id. History and
    /// the system prompt stay as they are.
    pub fn set_provider(&mut self, provider: Arc<dyn Provider>, context_window: u64) {
        self.provider = provider;
        self.context_window = context_window;
    }
}

/// Readable bytes of one message (content plus tool-call arguments).
fn message_bytes(m: &Message) -> u64 {
    match m {
        Message::System { content } => content.len() as u64,
        Message::User { content } => content.len() as u64,
        Message::Assistant {
            content,
            reasoning,
            tool_calls,
        } => {
            let mut n = content.as_ref().map_or(0, std::string::String::len);
            n += reasoning.as_ref().map_or(0, std::string::String::len);
            n += tool_calls
                .iter()
                .map(|c| c.arguments.to_string().len())
                .sum::<usize>();
            n as u64
        }
        Message::Tool { content, .. } => content.len() as u64,
    }
}

/// The nearest ancestor of `cwd` containing a `.git` directory, or `cwd`
/// itself when there is none (PLAN 6.3).
fn find_git_root(cwd: &Path) -> PathBuf {
    let mut path = cwd.to_path_buf();
    loop {
        if path.join(".git").is_dir() {
            return path;
        }
        match path.parent() {
            Some(parent) => path = parent.to_path_buf(),
            None => return cwd.to_path_buf(),
        }
    }
}
