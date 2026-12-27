//! The `agent` tool: hands a task to a sub-agent (PLAN 6.6).
//!
//! The turn loop runs the sub-agent itself, because it needs the whole agent
//! and not only what a tool call gets. This module holds what the model sees.

use barry_protocol::{ApprovalChoice, ApprovalRequest, DecidedBy, ToolSpec};
use futures::future::BoxFuture;
use serde_json::json;
use std::sync::Arc;

use crate::Approver;

pub(crate) const NAME: &str = "agent";

pub(super) fn spec() -> ToolSpec {
    ToolSpec {
        name: NAME.to_string(),
        description: "Give a task to a sub-agent with a context of its own and get only its \
            final answer back. Use it for searches and investigations whose details you do not \
            need. It does not see this conversation, so describe the task fully"
            .to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "task": { "type": "string", "description": "What to do, with everything the sub-agent needs to know" },
                "allow_writes": { "type": "boolean", "description": "Give it the write and edit tools (default false)" }
            },
            "required": ["task"]
        }),
    }
}

/// What a sub-agent is told on top of barry's own system prompt.
pub(crate) fn instructions(allow_writes: bool) -> &'static str {
    if allow_writes {
        "You are a sub-agent; return a concise final answer."
    } else {
        "You are a sub-agent; return a concise final answer. Do not change any files."
    }
}

/// Asks the parent's approver, and says that a sub-agent is asking.
pub(crate) struct SubAgentApprover(pub(crate) Arc<dyn Approver>);

fn marked(req: &ApprovalRequest) -> ApprovalRequest {
    ApprovalRequest {
        summary: format!("[sub-agent] {}", req.summary),
        ..req.clone()
    }
}

impl Approver for SubAgentApprover {
    fn decide(&self, req: &ApprovalRequest) -> BoxFuture<'_, ApprovalChoice> {
        self.0.decide(&marked(req))
    }

    fn decide_attributed(
        &self,
        req: &ApprovalRequest,
    ) -> BoxFuture<'_, (ApprovalChoice, DecidedBy)> {
        self.0.decide_attributed(&marked(req))
    }
}
