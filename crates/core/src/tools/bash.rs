//! The `bash` tool: policy check, optional OS sandbox, denial-retry.

use std::time::Duration;

use barry_policy::{Policy, SessionGrants};
use barry_protocol::{ApprovalChoice, ApprovalRequest, DecidedBy, Decision, ToolSpec};
use barry_sandbox::{self as sandbox, SandboxSpec};
use futures::future::BoxFuture;
use serde_json::json;
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;

use super::{
    Tool, ToolCtx, ToolResult, denial_message, record_decision, record_grant, record_prefix,
};
use crate::CoreError;
use crate::bounded::{STREAM_LIMIT, StreamCapture};
use crate::session::SessionLog;

pub(super) struct BashTool;

impl Tool for BashTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "bash".to_string(),
            description: "Run a bash command".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "description": "The command to run"
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 600,
                        "description": "Timeout in seconds (default 120)"
                    }
                },
                "required": ["command"]
            }),
        }
    }

    fn execute<'a>(&'a self, ctx: ToolCtx<'a>) -> BoxFuture<'a, Result<ToolResult, CoreError>> {
        Box::pin(run(ctx))
    }
}

async fn run(ctx: ToolCtx<'_>) -> Result<ToolResult, CoreError> {
    let command = ctx.str_arg("command");
    let command = command.as_str();
    // Resolve default and bounds at the boundary; the worker takes a
    // plain u64 and needs no Option.
    let timeout_secs = ctx
        .arguments
        .get("timeout_secs")
        .and_then(serde_json::Value::as_u64)
        .map_or(120, |secs| secs.clamp(1, 600));
    let ToolCtx {
        call,
        policy,
        grants,
        unsandboxed,
        key_env,
        approver,
        cancel,
        mut log,
        ..
    } = ctx;
    let mut run_ctx = RunCtx {
        policy,
        grants,
        unsandboxed,
        key_env,
        approver,
        cancel,
    };

    // Policy check: deny > grant > ask > allow. The policy decides even when
    // the OS sandbox is off (#30): dropping the sandbox must not also drop the
    // deny rules and approvals.
    let (decision, rule_id) = run_ctx.policy.check_bash(command, run_ctx.grants);
    let decided_by = match rule_id.as_deref() {
        // A session prefix grant is a user decision, not a rule id.
        Some(grant) if grant.starts_with("grant: ") => DecidedBy::User,
        Some(id) => DecidedBy::Rule(id.to_string()),
        None => DecidedBy::Default,
    };
    match decision {
        Decision::Deny { reason } => {
            record_decision(
                &mut log,
                call,
                &Decision::Deny {
                    reason: reason.clone(),
                },
                &decided_by,
            )?;
            Ok(ToolResult::new(
                false,
                format!("bash denied: {reason}"),
                "bash denied".to_string(),
            )
            .denied())
        }
        Decision::Ask { reason } => {
            let req = ApprovalRequest {
                id: call.id.clone(),
                tool: "bash".to_string(),
                summary: format!("bash: {command}"),
                reason: reason.clone(),
                grant_path: None,
                command: Some(command.to_string()),
                path: None,
            };
            let (choice, source) = run_ctx.approver.decide_attributed(&req).await;
            match choice {
                ApprovalChoice::Deny => {
                    let message = denial_message(&source);
                    record_decision(
                        &mut log,
                        call,
                        &Decision::Deny {
                            reason: message.to_string(),
                        },
                        &source,
                    )?;
                    Ok(ToolResult::new(false, message.to_string(), message.to_string()).denied())
                }
                // "Once" runs this one command and records nothing:
                // approving on demand must not silently approve every
                // later command that starts with the same word.
                ApprovalChoice::Once => {
                    record_decision(&mut log, call, &Decision::Allow, &source)?;
                    run_bash(
                        &mut run_ctx,
                        command,
                        timeout_secs,
                        call.id.clone(),
                        &mut log,
                    )
                    .await
                }
                ApprovalChoice::AlwaysThisSession => {
                    // A user approval grants the first two argv tokens as a
                    // session prefix. A rule approval covers this command
                    // only, so it never widens what later commands may do.
                    let prefix = session_prefix(command).filter(|_| source == DecidedBy::User);
                    if let Some(prefix) = &prefix {
                        run_ctx.grants.approve_prefix(prefix.clone());
                        record_prefix(&mut log, &prefix.join(" "))?;
                    }
                    record_decision(&mut log, call, &Decision::Allow, &source)?;
                    run_bash(
                        &mut run_ctx,
                        command,
                        timeout_secs,
                        call.id.clone(),
                        &mut log,
                    )
                    .await
                }
            }
        }
        Decision::Allow => {
            record_decision(&mut log, call, &Decision::Allow, &decided_by)?;
            run_bash(
                &mut run_ctx,
                command,
                timeout_secs,
                call.id.clone(),
                &mut log,
            )
            .await
        }
        // Decision is non-exhaustive: fail closed on a variant this code does
        // not know.
        _ => {
            record_decision(
                &mut log,
                call,
                &Decision::Deny {
                    reason: "unknown policy decision".to_string(),
                },
                &decided_by,
            )?;
            Ok(ToolResult::new(
                false,
                "bash denied: unknown policy decision".to_string(),
                "bash denied".to_string(),
            )
            .denied())
        }
    }
}

/// The parts of the call context that running a command needs.
struct RunCtx<'a> {
    policy: &'a Policy,
    grants: &'a mut SessionGrants,
    unsandboxed: bool,
    key_env: &'a [String],
    approver: &'a std::sync::Arc<dyn crate::Approver>,
    cancel: &'a CancellationToken,
}

/// The argv prefix "always this session" grants for a command: the first two
/// tokens, or the first when there is only one (PLAN 6.1.3).
fn session_prefix(command: &str) -> Option<Vec<String>> {
    let prefix: Vec<String> = command
        .split_whitespace()
        .take(2)
        .map(str::to_string)
        .collect();
    if prefix.is_empty() {
        None
    } else {
        Some(prefix)
    }
}

/// Sends SIGKILL to a whole process group. The child is spawned with
/// `process_group(0)`, so `-<pid>` reaches the shell and everything it started.
fn kill_process_group(pid: u32) {
    let Some(pid) = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
    else {
        return;
    };
    // The group may already be gone; nothing useful to do on failure.
    let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
}

/// Returns `true` if a tool result indicates the sandbox blocked the command.
///
/// The command must have failed (ok:false, non-zero exit) with a message only
/// the sandbox produces: "Operation not permitted" for a seccomp denial,
/// "Read-only file system" or "Permission denied" for a mount denial.
///
/// "No such file or directory" is deliberately not one of those. A plain
/// `cat missing.txt` prints exactly that, and treating it as a denial asked the
/// user to grant a directory because of a typo (#20). It counts only when the
/// command writes and its redirect target names a directory, which is how a
/// write outside the writable roots fails.
fn sandbox_denied(result: &ToolResult, command: &str) -> bool {
    if result.ok
        || !result.content.contains("exit_code:")
        || result.content.starts_with("exit_code: 0")
    {
        return false;
    }

    if result.content.contains("Operation not permitted")
        || result.content.contains("Read-only file system")
        || result.content.contains("Permission denied")
    {
        return true;
    }

    result.content.contains("No such file or directory")
        && sandbox_denied_dir(result, command).is_some()
}

/// Extracts the directory path that the sandbox denied access to.
/// Looks for a shell redirect target (`>`, `>>`, `2>`) in the command and
/// returns its parent directory, e.g. `echo x > ../outside/f` → `../outside`.
fn sandbox_denied_dir(_result: &ToolResult, command: &str) -> Option<std::path::PathBuf> {
    let parts: Vec<&str> = command.split_whitespace().collect();
    for (i, raw) in parts.iter().enumerate() {
        let part = *raw;
        let target = if let Some(rest) = part.strip_prefix(">>") {
            if rest.is_empty() {
                parts.get(i + 1).copied()
            } else {
                Some(rest)
            }
        } else if let Some(rest) = part.strip_prefix("2>") {
            if rest.is_empty() {
                parts.get(i + 1).copied()
            } else {
                Some(rest)
            }
        } else if let Some(rest) = part.strip_prefix('>') {
            if rest.is_empty() {
                parts.get(i + 1).copied()
            } else {
                Some(rest)
            }
        } else {
            None
        };

        if let Some(target) = target {
            let path = std::path::Path::new(target);
            return path.parent().map(std::path::Path::to_path_buf);
        }
    }
    None
}

/// Run bash directly, without the OS sandbox (#30).
///
/// Only reachable when the config says `sandbox.unsandboxed = true`, which the
/// session log records at startup. Never a fallback for a missing policy or
/// for a sandbox that failed to start: those fail closed.
async fn run_bash_direct(
    command: &str,
    timeout_secs: u64,
    key_env: &[String],
    cancel: &CancellationToken,
) -> Result<ToolResult, CoreError> {
    let mut cmd = tokio::process::Command::new("/bin/sh");
    cmd.arg("-c").arg(command);
    // The sandbox passes an allow-list; here only barry's own keys are held
    // back, because a command may need any other variable.
    for name in key_env {
        cmd.env_remove(name);
    }
    run_bash_command(cmd, timeout_secs, cancel).await
}

/// Run bash inside the OS sandbox.
async fn execute_bash_sandboxed(
    spec: SandboxSpec,
    command: &str,
    timeout_secs: u64,
    cancel: &CancellationToken,
) -> Result<ToolResult, CoreError> {
    let cmd = sandbox::command(&spec, command).map_err(CoreError::Sandbox)?;
    run_bash_command(cmd, timeout_secs, cancel).await
}

/// Read one pipe into `capture`, killing the process group once the stream
/// has produced more than the capture limit (#19).
///
/// Nothing past the limit would ever reach the model, so draining the rest can
/// only cost time and memory.
async fn drain_bounded<R>(
    reader: &mut R,
    capture: &mut StreamCapture,
    pid: u32,
) -> std::io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut chunk = [0u8; 8 * 1024];
    loop {
        let read = reader.read(&mut chunk).await?;
        if read == 0 {
            return Ok(());
        }
        if !capture.push(&chunk[..read]) {
            kill_process_group(pid);
            return Ok(());
        }
    }
}

/// How long the pipes may stay open after the shell exited.
const BACKGROUND_GRACE: Duration = Duration::from_millis(300);

const BACKGROUND_NOTE: &str = "\n[a process it started is still running in the background; what it \
    prints from now on is not captured, so redirect it to a file to read it]";

/// Run a command and record how long it took.
async fn run_bash_command(
    cmd: tokio::process::Command,
    timeout_secs: u64,
    cancel: &CancellationToken,
) -> Result<ToolResult, CoreError> {
    let start = std::time::Instant::now();
    let mut result = run_bash_command_inner(cmd, timeout_secs, cancel).await?;
    result.bash_time = start.elapsed();
    Ok(result)
}

/// Common execution logic: spawn, race cancel vs timeout vs completion.
///
/// Both pipes are drained as the command writes, so memory stays bounded no
/// matter how much it prints (#19).
async fn run_bash_command_inner(
    cmd: tokio::process::Command,
    timeout_secs: u64,
    cancel: &CancellationToken,
) -> Result<ToolResult, CoreError> {
    let mut cmd = cmd;
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .process_group(0);

    let mut child = cmd.spawn().map_err(CoreError::Io)?;

    let child_id = child.id().unwrap_or(0);

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| CoreError::Provider("no stdout pipe".to_string()))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| CoreError::Provider("no stderr pipe".to_string()))?;

    let mut out_capture = StreamCapture::new(STREAM_LIMIT);
    let mut err_capture = StreamCapture::new(STREAM_LIMIT);

    // Whether something the command started still runs after it finished.
    let mut background = false;

    let wait = async {
        // Both pipes must be read concurrently: a command that fills the pipe
        // it is not being read from would block until the timeout.
        let drain = async {
            tokio::try_join!(
                drain_bounded(&mut stdout, &mut out_capture, child_id),
                drain_bounded(&mut stderr, &mut err_capture, child_id),
            )
        };
        tokio::pin!(drain);
        let status = tokio::select! {
            drained = &mut drain => {
                drained?;
                return child.wait().await;
            }
            status = child.wait() => status?,
        };
        // The shell is done. What it printed is already in the pipes, so they
        // close at once unless a background process holds them open. Waiting
        // for that one would block until the timeout.
        match tokio::time::timeout(BACKGROUND_GRACE, &mut drain).await {
            Ok(drained) => {
                drained?;
            }
            Err(_) => background = true,
        }
        Ok::<_, std::io::Error>(status)
    };

    let result = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            kill_process_group(child_id);
            Ok(ToolResult::interrupted())
        }
        result = tokio::time::timeout(Duration::from_secs(timeout_secs), wait) => {
            match result {
                Ok(Ok(status)) => {
                    let exit_code = status.code().unwrap_or(-1);
                    let out_limited = out_capture.limited();
                    let err_limited = err_capture.limited();
                    let mut stdout_text = out_capture.into_text();
                    let mut stderr_text = err_capture.into_text();
                    if out_limited || err_limited {
                        let note = format!(
                            "\n[... output over {STREAM_LIMIT} bytes; command killed ...]"
                        );
                        if out_limited {
                            stdout_text.push_str(&note);
                        }
                        if err_limited {
                            stderr_text.push_str(&note);
                        }
                    }

                    let mut content =
                        format!("exit_code: {exit_code}\nstdout: {stdout_text}\nstderr: {stderr_text}");
                    if background {
                        content.push_str(BACKGROUND_NOTE);
                    }
                    Ok(ToolResult::new(
                        exit_code == 0,
                        content,
                        format!("bash exit {exit_code}"),
                    )
                    .with_exit_code(Some(exit_code)))
                }
                Ok(Err(io_err)) => Err(CoreError::Io(io_err)),
                Err(_elapsed) => {
                    kill_process_group(child_id);
                    Ok(ToolResult::new(
                        false,
                        // What it printed so far often says why it hung.
                        format!(
                            "timed out after {timeout_secs}s and was killed; output so far:\n\
                             stdout: {}\nstderr: {}",
                            out_capture.into_text(),
                            err_capture.into_text(),
                        ),
                        format!("bash timed out after {timeout_secs}s"),
                    ))
                }
            }
        }
    };
    if background {
        let guard = KillOnDrop(Some(child_id));
        tokio::spawn(follow_background(stdout, stderr, guard));
    }
    result
}

/// Kills a process group when the runtime drops the task that follows it, as
/// barry exits. Made before that task starts, which may be never.
struct KillOnDrop(Option<u32>);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(group) = self.0 {
            kill_process_group(group);
        }
    }
}

/// Read and drop what background processes print: with the pipes closed, their
/// next write would kill them. They end with barry at the latest.
async fn follow_background(
    mut stdout: tokio::process::ChildStdout,
    mut stderr: tokio::process::ChildStderr,
    mut guard: KillOnDrop,
) {
    let (mut out_sink, mut err_sink) = (tokio::io::sink(), tokio::io::sink());
    let _ = tokio::join!(
        tokio::io::copy(&mut stdout, &mut out_sink),
        tokio::io::copy(&mut stderr, &mut err_sink),
    );
    // They finished by themselves, and the id may belong to others by now.
    guard.0 = None;
}

/// Build the sandbox spec from the current policy. Rebuilt after a grant so
/// the retry sees the newly granted directory.
fn sandbox_spec(policy: &Policy, grants: &SessionGrants) -> SandboxSpec {
    SandboxSpec {
        cwd: policy.cwd().to_path_buf(),
        writable_roots: policy.writable_roots().to_vec(),
        grants: grants.dirs().to_vec(),
        read_deny: policy.read_deny_paths().to_vec(),
        // Every protected path under every writable root, including nested
        // repositories. Computed by the policy, not `cwd.join(p)` here, so an
        // extra writable root or a submodule is protected too.
        protected_ro: policy.protected_paths().to_vec(),
        network: policy.network(),
    }
}

/// Run bash inside the OS sandbox with denial-retry support.
///
/// If the sandbox blocks the command (`exit_code != 0`, stderr contains a
/// sandbox denial message), offer the user a directory grant and retry once
/// (PLAN 6.2, BC-4.2). If the user denies the grant, the original sandbox
/// failure goes to the model unchanged.
async fn run_bash(
    ctx: &mut RunCtx<'_>,
    command: &str,
    timeout_secs: u64,
    call_id: String,
    log: &mut Option<&mut SessionLog>,
) -> Result<ToolResult, CoreError> {
    if ctx.unsandboxed {
        return run_bash_direct(command, timeout_secs, ctx.key_env, ctx.cancel).await;
    }

    let first = execute_bash_sandboxed(
        sandbox_spec(ctx.policy, ctx.grants),
        command,
        timeout_secs,
        ctx.cancel,
    )
    .await?;
    if !sandbox_denied(&first, command) {
        return Ok(first);
    }

    // Only offer a grant when we can name the directory the sandbox refused.
    let Some(target_dir) = sandbox_denied_dir(&first, command) else {
        return Ok(first);
    };

    let req = ApprovalRequest {
        id: call_id,
        tool: "bash".to_string(),
        summary: format!("bash: {command}"),
        reason: "sandbox blocked the command".to_string(),
        grant_path: Some(target_dir.clone()),
        command: Some(command.to_string()),
        path: None,
    };

    match ctx.approver.decide(&req).await {
        // Denial: the model sees the original sandbox failure, not a generic
        // "denied by user", so it can reason about the actual block.
        ApprovalChoice::Deny => Ok(ToolResult {
            denied: true,
            ..first
        }),
        ApprovalChoice::Once | ApprovalChoice::AlwaysThisSession => {
            ctx.grants
                .grant_dir(ctx.policy, &target_dir)
                .map_err(CoreError::Policy)?;
            record_grant(log, &target_dir)?;
            let mut second = execute_bash_sandboxed(
                sandbox_spec(ctx.policy, ctx.grants),
                command,
                timeout_secs,
                ctx.cancel,
            )
            .await?;
            // Both runs count against the bash-time budget.
            second.bash_time += first.bash_time;
            Ok(second)
        }
    }
}
