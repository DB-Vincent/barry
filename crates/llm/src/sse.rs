//! Hand-written SSE parser for OpenAI-compatible streams.
//!
//! `SseParser` turns raw response bytes into complete event blocks.
//! `StreamState` folds those blocks into deltas and one final message.

use barry_protocol::{Message, StopReason, ToolCall, Usage};
use serde_json::Value;

use crate::LlmEvent;

/// The stop reason of a reply whose connection closed halfway.
pub(crate) const CLOSED_EARLY: &str = "the connection closed before the reply was complete";

/// One parsed SSE event block.
pub(crate) enum SseEvent {
    /// A JSON payload (`data: {...}`).
    Data(Value),
    /// The terminal `data: [DONE]` marker.
    Done,
}

/// Buffers raw bytes and yields complete SSE event blocks.
pub(crate) struct SseParser {
    buffer: String,
    /// The end of the last read, when it stopped halfway a character or
    /// between the CR and the LF of one line ending.
    partial: Vec<u8>,
}

impl SseParser {
    pub(crate) fn new() -> Self {
        Self {
            buffer: String::new(),
            partial: Vec::new(),
        }
    }

    /// Feed raw bytes and return every complete block (separated by a blank line).
    pub(crate) fn feed(&mut self, bytes: &[u8]) -> Vec<String> {
        self.partial.extend_from_slice(bytes);
        let rest = self.partial.split_off(complete_len(&self.partial));
        self.buffer
            .push_str(&String::from_utf8_lossy(&self.partial));
        self.partial = rest;
        self.normalize_line_endings();

        let mut blocks = Vec::new();
        let mut start = 0;
        while let Some(pos) = self.buffer[start..].find("\n\n") {
            let end = start + pos;
            let block = &self.buffer[start..end];
            if !block.trim().is_empty() {
                blocks.push(block.to_string());
            }
            start = end + 2;
        }
        if start > 0 {
            self.buffer.drain(..start);
        }
        blocks
    }

    /// Return whatever is left when the connection closes without a trailing blank line.
    pub(crate) fn flush(&mut self) -> Vec<String> {
        let rest = std::mem::take(&mut self.partial);
        self.buffer.push_str(&String::from_utf8_lossy(&rest));
        self.normalize_line_endings();
        let block = std::mem::take(&mut self.buffer);
        if block.trim().is_empty() {
            Vec::new()
        } else {
            vec![block]
        }
    }

    /// SSE allows CRLF, LF and lone CR. `feed` holds back a CR at the end of
    /// a read, so a CRLF split across two reads arrives here whole.
    fn normalize_line_endings(&mut self) {
        if self.buffer.contains('\r') {
            self.buffer = self.buffer.replace("\r\n", "\n").replace('\r', "\n");
        }
    }
}

/// How many of `bytes` can be decoded now. A CR at the end may be half a CRLF,
/// and the last character may still miss bytes; both wait for the next read.
/// Bytes that no later read can make valid are not held back.
fn complete_len(bytes: &[u8]) -> usize {
    if bytes.last() == Some(&b'\r') {
        return bytes.len() - 1;
    }
    // The first byte of a character is at most three bytes from the end when
    // the character is incomplete.
    let tail = bytes.len().saturating_sub(3);
    for start in tail..bytes.len() {
        if let Err(err) = std::str::from_utf8(&bytes[start..])
            && err.valid_up_to() == 0
            && err.error_len().is_none()
        {
            return start;
        }
    }
    bytes.len()
}

/// Parse one event block: collect its `data:` lines and decode the payload.
pub(crate) fn parse_event_block(block: &str) -> Option<SseEvent> {
    let mut data_lines: Vec<&str> = Vec::new();
    for line in block.lines() {
        if let Some(rest) = line.strip_prefix("data:") {
            // SSE removes at most one space after the colon.
            data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }
    if data_lines.is_empty() {
        return None;
    }

    let data = data_lines.join("\n");
    if data.trim() == "[DONE]" {
        return Some(SseEvent::Done);
    }
    serde_json::from_str(&data).ok().map(SseEvent::Data)
}

/// A tool call assembled from fragments spread over several chunks.
/// Most tool calls accepted in one response.
const MAX_TOOL_CALLS: usize = 128;

#[derive(Debug, Clone, Default)]
struct ToolCallAccumulator {
    id: Option<String>,
    name: Option<String>,
    arguments: String,
}

impl ToolCallAccumulator {
    /// `None` until both the id and the name arrived.
    fn to_tool_call(&self) -> Option<ToolCall> {
        let id = self.id.clone()?;
        let name = self.name.clone()?;
        // Invalid JSON is not a provider error: keep the raw string (BC-1.5).
        let arguments = serde_json::from_str(&self.arguments)
            .unwrap_or_else(|_| Value::String(self.arguments.clone()));
        Some(ToolCall {
            id,
            name,
            arguments,
        })
    }
}

/// Folds SSE chunks into stream events and the final assistant message.
pub(crate) struct StreamState {
    text: String,
    reasoning: String,
    tool_calls: Vec<ToolCallAccumulator>,
    stop: Option<StopReason>,
    usage: Option<Usage>,
    /// The server gave a finish reason, also one barry does not know.
    finished: bool,
    error: Option<String>,
}

impl StreamState {
    pub(crate) fn new() -> Self {
        Self {
            text: String::new(),
            reasoning: String::new(),
            tool_calls: Vec::new(),
            stop: None,
            usage: None,
            finished: false,
            error: None,
        }
    }

    /// Handle one `data:` payload, returning any deltas it carries.
    pub(crate) fn handle(&mut self, chunk: &Value, reasoning_field: Option<&str>) -> Vec<LlmEvent> {
        let mut events = Vec::new();

        if let Some(usage) = parse_usage(chunk) {
            self.usage = Some(usage);
        }

        // Keep only the error type; the message text is not trusted.
        if let Some(error) = chunk.get("error").filter(|error| !error.is_null()) {
            let kind = error
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            self.error = Some(format!("provider stream error: {kind}"));
            return events;
        }

        // A usage-only chunk has an empty choices array.
        let Some(choice) = chunk
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|choices| choices.first())
        else {
            return events;
        };

        if let Some(delta) = choice.get("delta") {
            if let Some(content) = delta.get("content").and_then(Value::as_str)
                && !content.is_empty()
            {
                self.text.push_str(content);
                events.push(LlmEvent::TextDelta(content.to_string()));
            }

            if let Some(field) = reasoning_field
                && let Some(reasoning) = delta.get(field).and_then(Value::as_str)
                && !reasoning.is_empty()
            {
                self.reasoning.push_str(reasoning);
                events.push(LlmEvent::ReasoningDelta(reasoning.to_string()));
            }

            if let Some(tool_calls) = delta.get("tool_calls").and_then(Value::as_array) {
                for fragment in tool_calls {
                    self.apply_tool_call_fragment(fragment);
                }
            }
        }

        if let Some(reason) = choice.get("finish_reason").and_then(Value::as_str) {
            self.finished = true;
            if let Some(stop) = map_finish_reason(reason) {
                self.stop = Some(stop);
            }
        }

        events
    }

    /// The server reported an error, so nothing useful follows.
    pub(crate) fn failed(&self) -> bool {
        self.error.is_some()
    }

    /// Finish after the connection closed without `[DONE]`. Some servers never
    /// send that marker, so a finish reason is enough to call it complete.
    pub(crate) fn finish_closed(self) -> LlmEvent {
        let cut = (!self.finished && self.error.is_none())
            .then(|| StopReason::Error(CLOSED_EARLY.to_string()));
        self.finish(cut)
    }

    /// Consume the state and produce the single terminal `Done` event.
    /// `forced` overrides the server's stop reason (cancellation, timeout...).
    pub(crate) fn finish(self, forced: Option<StopReason>) -> LlmEvent {
        let mut tool_calls: Vec<ToolCall> = self
            .tool_calls
            .iter()
            .filter_map(ToolCallAccumulator::to_tool_call)
            .collect();

        let error = self.error.map(StopReason::Error);
        let mut stop = forced.or(error).or(self.stop).unwrap_or(StopReason::Stop);
        // A call from a broken reply may be cut short: it must not run, and
        // it would stay unanswered in the history.
        if matches!(stop, StopReason::Error(_)) {
            tool_calls.clear();
        }
        // Some servers say "stop" even when tool calls are present (BC-1.4).
        if stop == StopReason::Stop && !tool_calls.is_empty() {
            stop = StopReason::ToolCalls;
        }

        LlmEvent::Done {
            message: Message::Assistant {
                content: (!self.text.is_empty()).then_some(self.text),
                reasoning: (!self.reasoning.is_empty()).then_some(self.reasoning),
                tool_calls,
            },
            stop,
            usage: self.usage,
        }
    }

    fn apply_tool_call_fragment(&mut self, fragment: &Value) {
        let index = fragment.get("index").and_then(Value::as_u64).unwrap_or(0) as usize;
        // The index comes from the network. Without a bound, `{"index": 4e9}`
        // would allocate billions of accumulators.
        if index >= MAX_TOOL_CALLS {
            return;
        }
        while self.tool_calls.len() <= index {
            self.tool_calls.push(ToolCallAccumulator::default());
        }

        let acc = &mut self.tool_calls[index];
        if let Some(id) = fragment.get("id").and_then(Value::as_str) {
            acc.id = Some(id.to_string());
        }
        if let Some(function) = fragment.get("function") {
            if let Some(name) = function.get("name").and_then(Value::as_str) {
                acc.name = Some(name.to_string());
            }
            if let Some(arguments) = function.get("arguments").and_then(Value::as_str) {
                acc.arguments.push_str(arguments);
            }
        }
    }
}

fn map_finish_reason(reason: &str) -> Option<StopReason> {
    match reason {
        "stop" => Some(StopReason::Stop),
        "length" => Some(StopReason::Length),
        "tool_calls" => Some(StopReason::ToolCalls),
        "content_filter" => Some(StopReason::ContentFilter),
        _ => None,
    }
}

fn parse_usage(chunk: &Value) -> Option<Usage> {
    let usage = chunk.get("usage")?;
    let input_tokens = usage.get("prompt_tokens").and_then(Value::as_u64)?;
    let output_tokens = usage.get("completion_tokens").and_then(Value::as_u64)?;
    Some(Usage {
        input_tokens,
        output_tokens,
    })
}
