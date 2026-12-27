//! The `read` tool.

use barry_protocol::{DecidedBy, Decision, ToolSpec};
use futures::future::BoxFuture;
use serde_json::json;
use std::path::Path;

use super::{Tool, ToolCtx, ToolResult};
use crate::CoreError;
use crate::bounded::{ReadError, read_lines, read_numbered};

/// The most lines one call returns (PLAN 5.1).
const MAX_LINES: u64 = 2_000;

pub(super) struct ReadTool;

impl Tool for ReadTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "read".to_string(),
            description: "Read a file and return its contents with line numbers. A large file shows only its beginning and end: use offset and limit to read the part you need".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to the file" },
                    "offset": { "type": "integer", "minimum": 1, "description": "First line to read (default 1)" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": MAX_LINES, "description": "Number of lines to read (default and maximum 2000)" }
                },
                "required": ["path"]
            }),
        }
    }

    fn execute<'a>(&'a self, ctx: ToolCtx<'a>) -> BoxFuture<'a, Result<ToolResult, CoreError>> {
        Box::pin(run(ctx))
    }
}

/// Policy gate for the read-only tools: records the decision and returns a
/// denial result when the path is not readable. `None` means go ahead.
pub(super) fn read_gate(
    ctx: &mut ToolCtx<'_>,
    tool: &str,
    path: &str,
) -> Result<Option<ToolResult>, CoreError> {
    match ctx.policy.check_read(Path::new(path)) {
        Decision::Allow => {
            ctx.record_decision(&Decision::Allow, &DecidedBy::Default)?;
            Ok(None)
        }
        Decision::Deny { reason } => {
            ctx.record_decision(
                &Decision::Deny {
                    reason: reason.clone(),
                },
                &DecidedBy::Rule("read-deny".to_string()),
            )?;
            Ok(Some(
                ToolResult::new(
                    false,
                    format!("{tool} denied: {reason}"),
                    format!("{tool} denied"),
                )
                .denied(),
            ))
        }
        Decision::Ask { reason } => {
            ctx.record_decision(
                &Decision::Ask {
                    reason: reason.clone(),
                },
                &DecidedBy::Default,
            )?;
            Ok(Some(
                ToolResult::new(
                    false,
                    format!("{tool} requires approval: {reason}"),
                    format!("{tool} requires approval"),
                )
                .denied(),
            ))
        }
        // Decision is non-exhaustive: fail closed on a variant this code does
        // not know.
        _ => {
            ctx.record_decision(
                &Decision::Deny {
                    reason: "unknown policy decision".to_string(),
                },
                &DecidedBy::Default,
            )?;
            Ok(Some(
                ToolResult::new(
                    false,
                    format!("{tool} denied: unknown policy decision"),
                    format!("{tool} denied"),
                )
                .denied(),
            ))
        }
    }
}

/// Run a read through the policy check before reading the file.
async fn run(mut ctx: ToolCtx<'_>) -> Result<ToolResult, CoreError> {
    let path = ctx.str_arg("path");
    if let Some(denied) = read_gate(&mut ctx, "read", &path)? {
        return Ok(denied);
    }
    let range = match line_range(&ctx.arguments) {
        Ok(range) => range,
        Err(message) => return Ok(ToolResult::new(false, message.clone(), message)),
    };
    let result = read_file(&path, range).await?;
    ctx.reads.record(Path::new(&path));
    Ok(result)
}

/// The lines asked for as `(offset, limit)`, or `None` for the whole file. A
/// value that is no line number is an error: ignoring it would show the model
/// other lines than it asked for.
fn line_range(arguments: &serde_json::Value) -> Result<Option<(u64, u64)>, String> {
    let get = |key: &str| match arguments.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .filter(|n| *n > 0)
            .map(Some)
            .ok_or_else(|| format!("read failed: {key} must be a whole number of at least 1")),
    };
    Ok(match (get("offset")?, get("limit")?) {
        (None, None) => None,
        (offset, limit) => Some((
            offset.unwrap_or(1),
            limit.unwrap_or(MAX_LINES).min(MAX_LINES),
        )),
    })
}

/// Read a file with line numbers, buffering a bounded head and tail instead of
/// the whole file (#19). The result already carries the PLAN 6.4 marker when
/// the file did not fit.
async fn read_file(path: &str, range: Option<(u64, u64)>) -> Result<ToolResult, CoreError> {
    // The stat, the windowed read and the newline count are filesystem work on
    // a synchronous helper: keep them off the runtime thread (#25).
    let path = Path::new(path).to_path_buf();
    let read = tokio::task::spawn_blocking(move || match range {
        Some((offset, limit)) => read_lines(&path, offset, limit),
        None => read_numbered(&path),
    })
    .await
    .map_err(|err| CoreError::Provider(format!("read task failed: {err}")))?;

    match read {
        Ok(numbered) => Ok(ToolResult::new(true, numbered.clone(), numbered)),
        // A file too large to read is a failed call the model can act on, not
        // an internal error: say what to do instead.
        Err(err @ (ReadError::TooLarge { .. } | ReadError::PastEnd { .. })) => {
            let message = format!("not read: {err}");
            Ok(ToolResult::new(false, message.clone(), message))
        }
        Err(ReadError::Io(err)) => Err(CoreError::Io(err)),
    }
}
