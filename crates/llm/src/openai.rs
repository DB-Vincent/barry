//! OpenAI-compatible chat completions provider.
//!
//! Sends `POST {base_url}/chat/completions` with `stream: true` and converts
//! the SSE response into [`LlmEvent`]s. SSE parsing lives in [`crate::sse`],
//! retry policy in [`crate::retry`].

use std::time::Duration;

use barry_protocol::{Message, StopReason, ToolSpec};
use futures::SinkExt;
use futures::channel::mpsc;
use futures::stream::{BoxStream, StreamExt};
use reqwest::{Client, Url};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::retry::send_with_retry;
use crate::sse::{SseEvent, SseParser, StreamState, parse_event_block};
use crate::{Compat, LlmError, LlmEvent, LlmRequest, Provider};

/// Time allowed to establish the TCP/TLS connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum silence between two body chunks. Streams are otherwise unbounded.
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// An OpenAI-compatible chat completions provider.
#[derive(Clone)]
pub struct OpenAiProvider {
    model: String,
    base_url: Url,
    api_key_env: Option<String>,
    max_output_tokens: u64,
    compat: Compat,
    client: Client,
}

impl OpenAiProvider {
    /// Create a new provider.
    /// - `model`: model id sent in the request body
    /// - `base_url`: e.g. `http://localhost:11434/v1`
    /// - `api_key_env`: name of the env var holding the key, or `None`
    /// - `max_output_tokens`: value of `max_tokens` in the request body
    /// - `compat`: provider quirks (reasoning field, parallel tools, stream usage)
    ///
    /// # Panics
    ///
    /// Panics if the HTTP client cannot be built (for example when the TLS
    /// backend fails to initialise).
    #[must_use]
    pub fn new(
        model: String,
        base_url: Url,
        api_key_env: Option<String>,
        max_output_tokens: u64,
        compat: Compat,
    ) -> Self {
        #[allow(
            clippy::expect_used,
            reason = "builder only fails on TLS backend init, a startup invariant"
        )]
        let client = Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .expect("failed to build HTTP client");
        Self {
            model,
            base_url,
            api_key_env,
            max_output_tokens,
            compat,
            client,
        }
    }
}

impl Provider for OpenAiProvider {
    fn stream(
        &self,
        req: LlmRequest,
        cancel: CancellationToken,
    ) -> BoxStream<'static, Result<LlmEvent, LlmError>> {
        let (tx, rx) = mpsc::channel(32);
        let provider = self.clone();
        let mut error_tx = tx.clone();

        tokio::spawn(async move {
            if let Err(e) = run_stream(provider, req, cancel, tx).await {
                // The receiver may already be gone; that is fine.
                let _ = error_tx.send(Err(e)).await;
            }
        });

        Box::pin(rx)
    }
}

/// Build the wire request, stream the body and forward events through `tx`.
async fn run_stream(
    provider: OpenAiProvider,
    req: LlmRequest,
    cancel: CancellationToken,
    mut tx: mpsc::Sender<Result<LlmEvent, LlmError>>,
) -> Result<(), LlmError> {
    let url = chat_completions_url(&provider.base_url)?;

    let mut body = json!({
        "model": provider.model,
        "messages": build_messages(&req.messages),
        "tools": build_tools(&req.tools),
        "stream": true,
        "max_tokens": provider.max_output_tokens,
    });
    if provider.compat.supports_stream_usage {
        body["stream_options"] = json!({ "include_usage": true });
    }

    let mut request = provider.client.post(url).json(&body);

    // Read the key at request time; never store it in the provider.
    let key = provider
        .api_key_env
        .as_ref()
        .and_then(|name| std::env::var(name).ok())
        .filter(|key| !key.is_empty());
    if let Some(key) = &key {
        request = request.bearer_auth(key);
    }

    let response = send_with_retry(&provider.client, request).await?;
    let status = response.status();

    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        tx.send(Err(LlmError::Auth {
            provider: "openai".to_string(),
            message: error_message(response, key.as_deref()).await,
        }))
        .await
        .map_err(|_| LlmError::Cancelled)?;
        return Ok(());
    }

    if !status.is_success() {
        // Never include the response body: it may echo the key.
        tx.send(Err(LlmError::UnexpectedStatus {
            status: status.as_u16(),
            message: error_message(response, key.as_deref()).await,
        }))
        .await
        .map_err(|_| LlmError::Cancelled)?;
        return Ok(());
    }

    let mut byte_stream = response.bytes_stream();
    let mut parser = SseParser::new();
    let mut state = StreamState::new();
    let reasoning_field = provider.compat.reasoning_field.as_deref();

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                send_event(&mut tx, state.finish(Some(StopReason::Aborted))).await?;
                return Ok(());
            }
            chunk = tokio::time::timeout(IDLE_TIMEOUT, byte_stream.next()) => {
                match chunk {
                    // Idle for too long: keep the partial text.
                    Err(_) => {
                        let stop = StopReason::Error("idle read timeout".to_string());
                        send_event(&mut tx, state.finish(Some(stop))).await?;
                        return Ok(());
                    }
                    Ok(Some(Err(e))) => {
                        tx.send(Err(LlmError::Stream(e)))
                        .await
                        .map_err(|_| LlmError::Cancelled)?;
                        return Ok(());
                    }
                    Ok(Some(Ok(bytes))) => {
                        let blocks = parser.feed(&bytes);
                        if process_blocks(&blocks, &mut state, reasoning_field, &mut tx).await? {
                            send_event(&mut tx, state.finish(None)).await?;
                            return Ok(());
                        }
                    }
                    Ok(None) => {
                        let blocks = parser.flush();
                        let done =
                            process_blocks(&blocks, &mut state, reasoning_field, &mut tx).await?;
                        let last = if done {
                            state.finish(None)
                        } else {
                            state.finish_closed()
                        };
                        send_event(&mut tx, last).await?;
                        return Ok(());
                    }
                }
            }
        }
    }
}

/// What the server says went wrong, from `{"error": {"message": ...}}`. It is
/// shown to a person, so it is one line, bounded and never holds the key.
async fn error_message(response: reqwest::Response, key: Option<&str>) -> Option<String> {
    const MAX_BODY: usize = 64 * 1024;
    const MAX_CHARS: usize = 500;

    let read = async {
        let mut body = Vec::new();
        let mut chunks = response.bytes_stream();
        while let Some(Ok(chunk)) = chunks.next().await {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_BODY {
                return None;
            }
        }
        Some(body)
    };
    let body = tokio::time::timeout(CONNECT_TIMEOUT, read).await.ok()??;
    let body: Value = serde_json::from_slice(&body).ok()?;
    let mut message = body["error"]["message"].as_str()?.to_string();
    if let Some(key) = key {
        message = message.replace(key, "[key]");
    }
    let message: String = message
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_CHARS)
        .collect();
    (!message.is_empty()).then_some(message)
}

/// Feed parsed blocks into the state. Returns `true` once `[DONE]` is seen.
async fn process_blocks(
    blocks: &[String],
    state: &mut StreamState,
    reasoning_field: Option<&str>,
    tx: &mut mpsc::Sender<Result<LlmEvent, LlmError>>,
) -> Result<bool, LlmError> {
    for block in blocks {
        match parse_event_block(block) {
            Some(SseEvent::Data(payload)) => {
                for event in state.handle(&payload, reasoning_field) {
                    send_event(tx, event).await?;
                }
                // An error ends the reply like `[DONE]` does.
                if state.failed() {
                    return Ok(true);
                }
            }
            Some(SseEvent::Done) => return Ok(true),
            None => {}
        }
    }
    Ok(false)
}

async fn send_event(
    tx: &mut mpsc::Sender<Result<LlmEvent, LlmError>>,
    event: LlmEvent,
) -> Result<(), LlmError> {
    tx.send(Ok(event)).await.map_err(|_| LlmError::Cancelled)
}

/// Join `chat/completions` without dropping a `/v1` suffix from the base URL.
fn chat_completions_url(base_url: &Url) -> Result<Url, LlmError> {
    let mut base = base_url.clone();
    if !base.path().ends_with('/') {
        base.set_path(&format!("{}/", base.path()));
    }
    Ok(base.join("chat/completions")?)
}

/// Map protocol messages to the `OpenAI` wire format.
fn build_messages(messages: &[Message]) -> Vec<Value> {
    messages
        .iter()
        .map(|message| match message {
            Message::System { content } => json!({ "role": "system", "content": content }),
            Message::User { content } => json!({ "role": "user", "content": content }),
            Message::Assistant {
                content,
                tool_calls,
                ..
            } => {
                if tool_calls.is_empty() {
                    json!({ "role": "assistant", "content": content })
                } else {
                    let tool_calls: Vec<Value> = tool_calls
                        .iter()
                        .map(|call| {
                            let arguments = serde_json::to_string(&call.arguments)
                                .unwrap_or_else(|_| "{}".to_string());
                            json!({
                                "id": call.id,
                                "type": "function",
                                "function": { "name": call.name, "arguments": arguments },
                            })
                        })
                        .collect();
                    json!({
                        "role": "assistant",
                        "content": content,
                        "tool_calls": tool_calls,
                    })
                }
            }
            Message::Tool {
                tool_call_id,
                content,
                ..
            } => json!({
                "role": "tool",
                "tool_call_id": tool_call_id,
                "content": content,
            }),
        })
        .collect()
}

/// Wrap every tool spec in the `{"type":"function","function":{...}}` envelope.
fn build_tools(tools: &[ToolSpec]) -> Vec<Value> {
    tools
        .iter()
        .map(|tool| {
            json!({
                "type": "function",
                "function": {
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": tool.parameters,
                },
            })
        })
        .collect()
}
