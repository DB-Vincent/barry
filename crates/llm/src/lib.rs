//! LLM client for barry.
//! Provider trait and shared request/event types.

use barry_protocol::{Message, StopReason, ToolSpec, Usage};
use futures::stream::BoxStream;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

/// A request to the LLM provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmRequest {
    pub messages: Vec<Message>,
    pub tools: Vec<ToolSpec>,
}

/// An event from a streaming LLM response.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum LlmEvent {
    TextDelta(String),
    ReasoningDelta(String),
    Done {
        message: Message,
        stop: StopReason,
        usage: Option<Usage>,
    },
}

/// Errors from the LLM provider.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LlmError {
    #[error("auth error for provider {provider}{}", explained(.message))]
    Auth {
        provider: String,
        /// What the server said, as in [`LlmError::UnexpectedStatus`].
        message: Option<String>,
    },
    /// No usable Anthropic credentials. Never carries token or CLI output.
    #[error("could not obtain Anthropic credentials; run `/auth login anthropic`")]
    Credentials,
    /// The HTTP request could not be built or sent.
    #[error("transport error: {0}")]
    Http(#[from] reqwest::Error),
    /// The endpoint URL could not be joined with the request path.
    #[error("transport error: invalid endpoint URL: {0}")]
    InvalidUrl(#[from] url::ParseError),
    /// The server answered with a non-success status. Of the body only the
    /// error message is kept, shortened and with the API key masked: a server
    /// may echo it.
    #[error("transport error: unexpected status: {status}{}", explained(.message))]
    UnexpectedStatus {
        status: u16,
        message: Option<String>,
    },
    /// The response body failed while streaming.
    #[error("stream error: {0}")]
    Stream(#[source] reqwest::Error),
    #[error("cancelled")]
    Cancelled,
}

fn explained(message: &Option<String>) -> String {
    message
        .as_ref()
        .map_or_else(String::new, |message| format!(": {message}"))
}

/// A streaming LLM provider.
pub trait Provider: Send + Sync {
    fn stream(
        &self,
        req: LlmRequest,
        cancel: CancellationToken,
    ) -> BoxStream<'static, Result<LlmEvent, LlmError>>;
}

/// Provider quirks that differ between OpenAI-compatible servers.
#[derive(Debug, Clone, Default)]
pub struct Compat {
    /// The field name used for reasoning deltas: `"reasoning_content"` or `"reasoning"`
    pub reasoning_field: Option<String>,
    /// Whether the provider supports parallel tool calls
    pub supports_parallel_tool_calls: bool,
    /// Whether the provider sends usage in stream chunks
    pub supports_stream_usage: bool,
}

pub mod anthropic;
#[cfg(test)]
mod anthropic_tests;
pub mod codex;
#[cfg(test)]
mod codex_tests;
pub mod openai;
mod retry;
mod sse;

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;

#[cfg(test)]
mod prop_tests;

pub use anthropic::{AnthropicProvider, TokenSource};
pub use codex::CodexProvider;
pub use openai::OpenAiProvider;
