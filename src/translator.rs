//! Bidirectional format translator across OpenAI Chat, Anthropic Messages,
//! OpenAI Responses (Codex), and Gemini/Antigravity (both JSON and live SSE).

use chrono::Utc;
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireFormat {
    OpenAiChat,
    ClaudeMessages,
    OpenAiResponses,
    Antigravity,
}

impl WireFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            WireFormat::OpenAiChat => "openai",
            WireFormat::ClaudeMessages => "claude",
            WireFormat::OpenAiResponses => "openai-responses",
            WireFormat::Antigravity => "antigravity",
        }
    }
}

#[derive(Clone, Debug)]
pub enum ContentBlock {
    Text(String),
    #[allow(dead_code)]
    Thinking(String),
    ToolUse {
        id: String,
        name: String,
        input: Value,
    },
    ToolResult {
        tool_use_id: String,
        content: String,
    },
}

#[derive(Clone, Debug)]
pub struct CanonMessage {
    pub role: String, // "user" | "assistant" | "tool"
    pub blocks: Vec<ContentBlock>,
}

#[derive(Clone, Debug)]
pub struct CanonTool {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

#[derive(Clone, Debug)]
pub struct CanonicalRequest {
    pub model: String,
    pub stream: bool,
    pub system: Vec<String>,
    pub messages: Vec<CanonMessage>,
    pub tools: Vec<CanonTool>,
    pub max_tokens: Option<u32>,
    pub temperature: Option<f64>,
    pub top_p: Option<f64>,
    pub reasoning_effort: Option<String>,
}

#[derive(Clone, Debug)]
pub enum StreamEvent {
    TextDelta(String),
    ThinkingDelta(String),
    ToolCallStart {
        index: usize,
        id: String,
        name: String,
    },
    ToolCallArgsDelta {
        index: usize,
        delta: String,
    },
    Usage {
        input_tokens: i64,
        output_tokens: i64,
    },
    Done(String),
}

#[derive(Clone, Debug, Default)]
pub struct CollectedToolCall {
    pub id: String,
    pub name: String,
    pub arguments: String,
}

#[derive(Clone, Debug, Default)]
pub struct CollectedResponse {
    pub text: String,
    pub thinking: String,
    pub tool_calls: Vec<CollectedToolCall>,
    pub stop_reason: String,
    pub input_tokens: i64,
    pub output_tokens: i64,
}

impl CollectedResponse {
    pub fn apply(&mut self, ev: &StreamEvent) {
        match ev {
            StreamEvent::TextDelta(t) => self.text.push_str(t),
            StreamEvent::ThinkingDelta(t) => self.thinking.push_str(t),
            StreamEvent::ToolCallStart { index, id, name } => {
                while self.tool_calls.len() <= *index {
                    self.tool_calls.push(CollectedToolCall::default());
                }
                if !id.is_empty() {
                    self.tool_calls[*index].id = id.clone();
                }
                if !name.is_empty() {
                    self.tool_calls[*index].name = name.clone();
                }
            }
            StreamEvent::ToolCallArgsDelta { index, delta } => {
                while self.tool_calls.len() <= *index {
                    self.tool_calls.push(CollectedToolCall::default());
                }
                self.tool_calls[*index].arguments.push_str(delta);
            }
            StreamEvent::Usage {
                input_tokens,
                output_tokens,
            } => {
                if *input_tokens > 0 {
                    self.input_tokens = *input_tokens;
                }
                if *output_tokens > 0 {
                    self.output_tokens = *output_tokens;
                }
            }
            StreamEvent::Done(reason) => {
                if !reason.is_empty() {
                    self.stop_reason = reason.clone();
                }
            }
        }
    }
}

// ============================================================================
// 1. Client Request -> CanonicalRequest
// ============================================================================

pub fn parse_client_request(fmt: WireFormat, body: &Value) -> CanonicalRequest {
    match fmt {
        WireFormat::OpenAiChat => parse_openai_chat_request(body),
        WireFormat::ClaudeMessages => parse_claude_request(body),
        WireFormat::OpenAiResponses => parse_responses_request(body),
        WireFormat::Antigravity => parse_openai_chat_request(body),
    }
}

fn value_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(arr) => arr
            .iter()
            .filter_map(|item| {
                item.get("text")
                    .and_then(|t| t.as_str())
                    .or_else(|| item.as_str())
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

fn parse_openai_chat_request(body: &Value) -> CanonicalRequest {
    let model = body
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("local")
        .to_string();
    let stream = body.get("stream").and_then(|v| v.as_bool()).unwrap_or(false);
    let max_tokens = body
        .get("max_completion_tokens")
        .or_else(|| body.get("max_tokens"))
        .and_then(|v| v.as_u64())
        .map(|n| n as u32);
    let temperature = body.get("temperature").and_then(|v| v.as_f64());
    let top_p = body.get("top_p").and_then(|v| v.as_f64());
    let reasoning_effort = body
        .get("reasoning_effort")
        .and_then(|v| v.as_str())
        .map(String::from);

    let mut system = Vec::new();
    let mut messages = Vec::new();
    if let Some(arr) = body.get("messages").and_then(|v| v.as_array()) {
        for m in arr {
            let role = m.get("role").and_then(|v| v.as_str()).unwrap_or("user");
            if role == "system" || role == "developer" {
                let t = m.get("content").map(value_text).unwrap_or_default();
                if !t.is_empty() {
                    system.push(t);
                }
                continue;
            }
            if role == "tool" {
                let id = m
                    .get("tool_call_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("call_0")
                    .to_string();
                let txt = m.get("content").map(value_text).unwrap_or_default();
                messages.push(CanonMessage {
                    role: "tool".into(),
                    blocks: vec![ContentBlock::ToolResult {
                        tool_use_id: id,
                        content: txt,
                    }],
                });
                continue;
            }
            let mut blocks = Vec::new();
            if let Some(rc) = m.get("reasoning_content").and_then(|v| v.as_str())
                && !rc.is_empty()
            {
                blocks.push(ContentBlock::Thinking(rc.to_string()));
            }
            let txt = m.get("content").map(value_text).unwrap_or_default();
            if !txt.is_empty() {
                blocks.push(ContentBlock::Text(txt));
            }
            if let Some(tcs) = m.get("tool_calls").and_then(|v| v.as_array()) {
                for tc in tcs {
                    let id = tc
                        .get("id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("call_0")
                        .to_string();
                    let fn_obj = tc.get("function").unwrap_or(tc);
                    let name = fn_obj
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("tool")
                        .to_string();
                    let args_val = match fn_obj.get("arguments") {
                        Some(Value::String(s)) => {
                            serde_json::from_str(s).unwrap_or_else(|_| json!({"raw": s}))
                        }
                        Some(v) => v.clone(),
                        None => json!({}),
                    };
                    blocks.push(ContentBlock::ToolUse {
                        id,
                        name,
                        input: args_val,
                    });
                }
            }
            if !blocks.is_empty() {
                messages.push(CanonMessage {
                    role: if role == "assistant" {
                        "assistant".into()
                    } else {
                        "user".into()
                    },
                    blocks,
                });
            }
        }
    }

    let mut tools = Vec::new();
    if let Some(arr) = body.get("tools").and_then(|v| v.as_array()) {
        for t in arr {
            let f = t.get("function").unwrap_or(t);
            if let Some(name) = f.get("name").and_then(|v| v.as_str()) {
                tools.push(CanonTool {
                    name: name.to_string(),
                    description: f
                        .get("description")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    parameters: f
                        .get("parameters")
                        .cloned()
                        .unwrap_or_else(|| json!({"type": "object", "properties": {}})),
                });
            }
        }
    }

    CanonicalRequest {
        model,
        stream,
        system,
        messages,
        tools,
        max_tokens,
        temperature,
        top_p,
        reasoning_effort,
    }
}

fn parse_claude_request(body: &Value) -> CanonicalRequest {
    let model = body
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("claude-sonnet-4-6")
        .to_string();
    let stream = body.get("stream").and_then(|v| v.as_bool()).unwrap_or(false);
    let max_tokens = body
        .get("max_tokens")
        .and_then(|v| v.as_u64())
        .map(|n| n as u32);
    let temperature = body.get("temperature").and_then(|v| v.as_f64());
    let top_p = body.get("top_p").and_then(|v| v.as_f64());
    let reasoning_effort = body
        .get("output_config")
        .and_then(|o| o.get("effort"))
        .and_then(|v| v.as_str())
        .map(String::from);

    let mut system = Vec::new();
    if let Some(sys) = body.get("system") {
        let s = value_text(sys);
        if !s.is_empty() {
            system.push(s);
        }
    }

    let mut messages = Vec::new();
    if let Some(arr) = body.get("messages").and_then(|v| v.as_array()) {
        for m in arr {
            let role = m.get("role").and_then(|v| v.as_str()).unwrap_or("user");
            let mut blocks = Vec::new();
            match m.get("content") {
                Some(Value::String(s)) => {
                    if !s.is_empty() {
                        blocks.push(ContentBlock::Text(s.clone()));
                    }
                }
                Some(Value::Array(items)) => {
                    for item in items {
                        match item.get("type").and_then(|v| v.as_str()).unwrap_or("") {
                            "text" => {
                                if let Some(t) = item.get("text").and_then(|v| v.as_str()) {
                                    blocks.push(ContentBlock::Text(t.to_string()));
                                }
                            }
                            "thinking" => {
                                if let Some(t) = item.get("thinking").and_then(|v| v.as_str()) {
                                    blocks.push(ContentBlock::Thinking(t.to_string()));
                                }
                            }
                            "tool_use" => {
                                blocks.push(ContentBlock::ToolUse {
                                    id: item
                                        .get("id")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("toolu_0")
                                        .to_string(),
                                    name: item
                                        .get("name")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("tool")
                                        .to_string(),
                                    input: item
                                        .get("input")
                                        .cloned()
                                        .unwrap_or_else(|| json!({})),
                                });
                            }
                            "tool_result" => {
                                let tid = item
                                    .get("tool_use_id")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("toolu_0")
                                    .to_string();
                                let content =
                                    item.get("content").map(value_text).unwrap_or_default();
                                blocks.push(ContentBlock::ToolResult {
                                    tool_use_id: tid,
                                    content,
                                });
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
            if !blocks.is_empty() {
                messages.push(CanonMessage {
                    role: if role == "assistant" {
                        "assistant".into()
                    } else {
                        "user".into()
                    },
                    blocks,
                });
            }
        }
    }

    let mut tools = Vec::new();
    if let Some(arr) = body.get("tools").and_then(|v| v.as_array()) {
        for t in arr {
            if let Some(name) = t.get("name").and_then(|v| v.as_str()) {
                tools.push(CanonTool {
                    name: name.to_string(),
                    description: t
                        .get("description")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    parameters: t
                        .get("input_schema")
                        .cloned()
                        .unwrap_or_else(|| json!({"type": "object", "properties": {}})),
                });
            }
        }
    }

    CanonicalRequest {
        model,
        stream,
        system,
        messages,
        tools,
        max_tokens,
        temperature,
        top_p,
        reasoning_effort,
    }
}

fn parse_responses_request(body: &Value) -> CanonicalRequest {
    let model = body
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("gpt-5.4")
        .to_string();
    let stream = body.get("stream").and_then(|v| v.as_bool()).unwrap_or(false);
    let max_tokens = body
        .get("max_output_tokens")
        .and_then(|v| v.as_u64())
        .map(|n| n as u32);
    let temperature = body.get("temperature").and_then(|v| v.as_f64());
    let top_p = body.get("top_p").and_then(|v| v.as_f64());
    let reasoning_effort = body
        .get("reasoning")
        .and_then(|r| r.get("effort"))
        .and_then(|v| v.as_str())
        .map(String::from);

    let mut system = Vec::new();
    if let Some(inst) = body.get("instructions").and_then(|v| v.as_str())
        && !inst.is_empty()
    {
        system.push(inst.to_string());
    }

    let mut messages = Vec::new();
    match body.get("input") {
        Some(Value::String(s)) => {
            messages.push(CanonMessage {
                role: "user".into(),
                blocks: vec![ContentBlock::Text(s.clone())],
            });
        }
        Some(Value::Array(items)) => {
            for item in items {
                let kind = item.get("type").and_then(|v| v.as_str()).unwrap_or("message");
                match kind {
                    "function_call" => {
                        let id = item
                            .get("call_id")
                            .or_else(|| item.get("id"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("call_0")
                            .to_string();
                        let name = item
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("tool")
                            .to_string();
                        let args = match item.get("arguments") {
                            Some(Value::String(s)) => {
                                serde_json::from_str(s).unwrap_or_else(|_| json!({}))
                            }
                            Some(v) => v.clone(),
                            None => json!({}),
                        };
                        messages.push(CanonMessage {
                            role: "assistant".into(),
                            blocks: vec![ContentBlock::ToolUse {
                                id,
                                name,
                                input: args,
                            }],
                        });
                    }
                    "function_call_output" => {
                        let id = item
                            .get("call_id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("call_0")
                            .to_string();
                        let out = item
                            .get("output")
                            .map(value_text)
                            .unwrap_or_default();
                        messages.push(CanonMessage {
                            role: "tool".into(),
                            blocks: vec![ContentBlock::ToolResult {
                                tool_use_id: id,
                                content: out,
                            }],
                        });
                    }
                    _ => {
                        let role = item.get("role").and_then(|v| v.as_str()).unwrap_or("user");
                        let txt = item.get("content").map(value_text).unwrap_or_default();
                        if role == "system" || role == "developer" {
                            if !txt.is_empty() {
                                system.push(txt);
                            }
                        } else if !txt.is_empty() {
                            messages.push(CanonMessage {
                                role: if role == "assistant" {
                                    "assistant".into()
                                } else {
                                    "user".into()
                                },
                                blocks: vec![ContentBlock::Text(txt)],
                            });
                        }
                    }
                }
            }
        }
        _ => {}
    }

    let mut tools = Vec::new();
    if let Some(arr) = body.get("tools").and_then(|v| v.as_array()) {
        for t in arr {
            if let Some(name) = t.get("name").and_then(|v| v.as_str()) {
                tools.push(CanonTool {
                    name: name.to_string(),
                    description: t
                        .get("description")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    parameters: t
                        .get("parameters")
                        .cloned()
                        .unwrap_or_else(|| json!({"type": "object", "properties": {}})),
                });
            }
        }
    }

    CanonicalRequest {
        model,
        stream,
        system,
        messages,
        tools,
        max_tokens,
        temperature,
        top_p,
        reasoning_effort,
    }
}

// ============================================================================
// 2. CanonicalRequest -> Upstream Provider Payloads
// ============================================================================

pub fn to_openai_chat(
    req: &CanonicalRequest,
    model: &str,
    stream: bool,
    max_tool_name_len: Option<usize>,
) -> Value {
    let mut msgs = Vec::new();
    if !req.system.is_empty() {
        msgs.push(json!({ "role": "system", "content": req.system.join("\n\n") }));
    }
    for m in &req.messages {
        let mut text_parts = Vec::new();
        let mut tool_calls = Vec::new();
        let mut tool_results = Vec::new();
        for b in &m.blocks {
            match b {
                ContentBlock::Text(t) => text_parts.push(t.as_str()),
                ContentBlock::Thinking(_) => {}
                ContentBlock::ToolUse { id, name, input } => {
                    let safe_name = clamp_name(name, max_tool_name_len);
                    tool_calls.push(json!({
                        "id": id,
                        "type": "function",
                        "function": {
                            "name": safe_name,
                            "arguments": serde_json::to_string(input).unwrap_or_else(|_| "{}".into())
                        }
                    }));
                }
                ContentBlock::ToolResult {
                    tool_use_id,
                    content,
                } => {
                    tool_results.push(json!({
                        "role": "tool",
                        "tool_call_id": tool_use_id,
                        "content": content
                    }));
                }
            }
        }
        if !tool_results.is_empty() {
            msgs.extend(tool_results);
        }
        if !text_parts.is_empty() || !tool_calls.is_empty() {
            let mut obj = json!({
                "role": if m.role == "assistant" { "assistant" } else { "user" },
                "content": if text_parts.is_empty() { Value::Null } else { Value::String(text_parts.join("\n")) }
            });
            if !tool_calls.is_empty() {
                obj["tool_calls"] = Value::Array(tool_calls);
            }
            msgs.push(obj);
        }
    }

    let mut out = json!({
        "model": model,
        "messages": msgs,
        "stream": stream,
    });
    if stream {
        out["stream_options"] = json!({ "include_usage": true });
    }
    if let Some(mt) = req.max_tokens {
        out["max_tokens"] = json!(mt);
    }
    apply_sampling_params(&mut out, model, req.temperature, req.top_p, "top_p");
    if let Some(eff) = &req.reasoning_effort {
        out["reasoning_effort"] = json!(eff);
    }
    if !req.tools.is_empty() {
        out["tools"] = Value::Array(
            req.tools
                .iter()
                .map(|t| {
                    json!({
                        "type": "function",
                        "function": {
                            "name": clamp_name(&t.name, max_tool_name_len),
                            "description": t.description,
                            "parameters": t.parameters
                        }
                    })
                })
                .collect(),
        );
    }
    out
}

pub fn to_claude_messages(
    req: &CanonicalRequest,
    model: &str,
    stream: bool,
    oauth_mode: bool,
) -> Value {
    let mut sys_blocks = Vec::new();
    if oauth_mode {
        sys_blocks.push(json!({
            "type": "text",
            "text": "You are Claude Code, Anthropic's official CLI for Claude."
        }));
    }
    for s in &req.system {
        if !s.trim().is_empty() {
            sys_blocks.push(json!({ "type": "text", "text": s }));
        }
    }

    let mut msgs = Vec::new();
    for m in &req.messages {
        let role = if m.role == "assistant" { "assistant" } else { "user" };
        let mut content = Vec::new();
        for b in &m.blocks {
            match b {
                ContentBlock::Text(t) => content.push(json!({ "type": "text", "text": t })),
                ContentBlock::Thinking(_) => {}
                ContentBlock::ToolUse { id, name, input } => {
                    content.push(json!({
                        "type": "tool_use",
                        "id": id,
                        "name": name,
                        "input": input
                    }));
                }
                ContentBlock::ToolResult {
                    tool_use_id,
                    content: c,
                } => {
                    content.push(json!({
                        "type": "tool_result",
                        "tool_use_id": tool_use_id,
                        "content": c
                    }));
                }
            }
        }
        if !content.is_empty() {
            msgs.push(json!({ "role": role, "content": content }));
        }
    }

    let mut out = json!({
        "model": model,
        "max_tokens": req.max_tokens.unwrap_or(8192),
        "stream": stream,
        "messages": msgs,
    });
    if !sys_blocks.is_empty() {
        out["system"] = Value::Array(sys_blocks);
    }
    apply_sampling_params(&mut out, model, req.temperature, req.top_p, "top_p");
    if let Some(eff) = &req.reasoning_effort {
        out["output_config"] = json!({ "effort": eff });
    }
    if !req.tools.is_empty() {
        out["tools"] = Value::Array(
            req.tools
                .iter()
                .map(|t| {
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "input_schema": t.parameters
                    })
                })
                .collect(),
        );
    }
    out
}

pub fn to_openai_responses(req: &CanonicalRequest, model: &str, stream: bool) -> Value {
    let instructions = if req.system.is_empty() {
        "You are a helpful coding assistant.".to_string()
    } else {
        req.system.join("\n\n")
    };

    let mut input_items = Vec::new();
    for m in &req.messages {
        for b in &m.blocks {
            match b {
                ContentBlock::Text(t) => {
                    let content_type = if m.role == "assistant" {
                        "output_text"
                    } else {
                        "input_text"
                    };
                    input_items.push(json!({
                        "type": "message",
                        "role": if m.role == "assistant" { "assistant" } else { "user" },
                        "content": [{ "type": content_type, "text": t }]
                    }));
                }
                ContentBlock::Thinking(_) => {}
                ContentBlock::ToolUse { id, name, input } => {
                    input_items.push(json!({
                        "type": "function_call",
                        "call_id": id,
                        "name": name,
                        "arguments": serde_json::to_string(input).unwrap_or_else(|_| "{}".into())
                    }));
                }
                ContentBlock::ToolResult {
                    tool_use_id,
                    content,
                } => {
                    input_items.push(json!({
                        "type": "function_call_output",
                        "call_id": tool_use_id,
                        "output": content
                    }));
                }
            }
        }
    }

    let mut out = json!({
        "model": model,
        "instructions": instructions,
        "input": input_items,
        "store": false,
        "stream": stream,
    });
    if let Some(eff) = &req.reasoning_effort {
        out["reasoning"] = json!({ "effort": eff });
    }
    if !req.tools.is_empty() {
        out["tools"] = Value::Array(
            req.tools
                .iter()
                .map(|t| {
                    json!({
                        "type": "function",
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters
                    })
                })
                .collect(),
        );
    }
    out
}

pub fn to_antigravity_envelope(
    req: &CanonicalRequest,
    model: &str,
    project_id: &str,
    user_agent: &str,
) -> Value {
    let mut sys_text = String::from(
        "You are Antigravity, a powerful agentic AI coding assistant designed by the Google DeepMind team.",
    );
    if !req.system.is_empty() {
        sys_text.push_str("\n\n");
        sys_text.push_str(&req.system.join("\n\n"));
    }

    let mut contents = Vec::new();
    for m in &req.messages {
        let role = if m.role == "assistant" { "model" } else { "user" };
        let mut parts = Vec::new();
        for b in &m.blocks {
            match b {
                ContentBlock::Text(t) => parts.push(json!({ "text": t })),
                ContentBlock::Thinking(_) => {}
                ContentBlock::ToolUse { name, input, .. } => {
                    parts.push(json!({
                        "functionCall": {
                            "name": name,
                            "args": input
                        }
                    }));
                }
                ContentBlock::ToolResult {
                    tool_use_id,
                    content,
                } => {
                    parts.push(json!({
                        "functionResponse": {
                            "name": tool_use_id,
                            "response": { "result": content }
                        }
                    }));
                }
            }
        }
        if !parts.is_empty() {
            contents.push(json!({ "role": role, "parts": parts }));
        }
    }

    let mut gen_cfg = json!({});
    if let Some(mt) = req.max_tokens {
        gen_cfg["maxOutputTokens"] = json!(mt);
    }
    apply_sampling_params(&mut gen_cfg, model, req.temperature, req.top_p, "topP");

    let mut inner = json!({
        "contents": contents,
        "systemInstruction": {
            "role": "user",
            "parts": [{ "text": sys_text }]
        },
        "generationConfig": gen_cfg,
    });

    if !req.tools.is_empty() {
        inner["tools"] = json!([{
            "functionDeclarations": req.tools.iter().map(|t| json!({
                "name": t.name,
                "description": t.description,
                "parameters": t.parameters
            })).collect::<Vec<_>>()
        }]);
    }

    json!({
        "project": project_id,
        "requestId": format!("agent-{}", Uuid::new_v4()),
        "model": model,
        "userAgent": user_agent,
        "requestType": "agent",
        "request": inner
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaudeSamplingPolicy {
    Passthrough,
    SingleParam,
    StripAll,
}

fn claude_model_tail(model: &str) -> Option<String> {
    let lower = model.trim().to_ascii_lowercase();
    let seg = lower.rsplit('/').next().unwrap_or(lower.as_str());
    if let Some(idx) = seg.find("claude") {
        return Some(seg[idx..].to_string());
    }
    if seg.starts_with("opus-")
        || seg.starts_with("sonnet-")
        || seg.starts_with("haiku-")
        || seg.starts_with("fable-")
    {
        return Some(seg.to_string());
    }
    None
}

fn parse_claude_version(tail: &str) -> Option<(u32, u32)> {
    let tokens: Vec<&str> = tail
        .split(['-', '.', '_', '@', ':', '/'])
        .filter(|t| !t.is_empty())
        .collect();
    for (i, tok) in tokens.iter().enumerate() {
        if (1..=2).contains(&tok.len()) && tok.bytes().all(|b| b.is_ascii_digit()) {
            let major = tok.parse::<u32>().ok()?;
            let minor = tokens
                .get(i + 1)
                .filter(|t| (1..=2).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|t| t.parse::<u32>().ok())
                .unwrap_or(0);
            return Some((major, minor));
        }
    }
    None
}

/// Returns how sampling parameters (`temperature`, `top_p`, `top_k`) should be handled for `model`.
pub fn claude_sampling_policy(model: &str) -> ClaudeSamplingPolicy {
    let Some(tail) = claude_model_tail(model) else {
        return ClaudeSamplingPolicy::Passthrough;
    };
    match parse_claude_version(&tail) {
        Some((major, minor)) if major > 4 || (major == 4 && minor >= 7) => {
            ClaudeSamplingPolicy::StripAll
        }
        Some(_) => ClaudeSamplingPolicy::SingleParam,
        None => ClaudeSamplingPolicy::StripAll,
    }
}

fn apply_sampling_params(
    out: &mut Value,
    model: &str,
    temperature: Option<f64>,
    top_p: Option<f64>,
    top_p_key: &str,
) {
    match claude_sampling_policy(model) {
        ClaudeSamplingPolicy::StripAll => {}
        ClaudeSamplingPolicy::SingleParam => {
            if let Some(t) = temperature.filter(|v| v.is_finite()) {
                out["temperature"] = json!(t.clamp(0.0, 1.0));
            } else if let Some(p) = top_p.filter(|v| v.is_finite()) {
                out[top_p_key] = json!(p.clamp(0.0, 1.0));
            }
        }
        ClaudeSamplingPolicy::Passthrough => {
            if let Some(t) = temperature.filter(|v| v.is_finite()) {
                out["temperature"] = json!(t);
            }
            if let Some(p) = top_p.filter(|v| v.is_finite()) {
                out[top_p_key] = json!(p);
            }
        }
    }
}

/// Detects HTTP 400 error bodies caused by rejected/deprecated sampling parameters (`temperature`, `top_p`, `top_k`).
pub fn is_sampling_param_error(err_body: &str) -> bool {
    let lower = err_body.to_ascii_lowercase();
    let mentions_param = lower.contains("temperature")
        || lower.contains("top_p")
        || lower.contains("top_k")
        || lower.contains("topp")
        || lower.contains("topk");
    let mentions_rejection = lower.contains("deprecated")
        || lower.contains("cannot both be specified")
        || lower.contains("not supported")
        || lower.contains("does not support")
        || lower.contains("unsupported")
        || lower.contains("must not be specified")
        || lower.contains("may only be set")
        || lower.contains("not allowed");
    mentions_param && mentions_rejection
}

fn clamp_name(name: &str, max_len: Option<usize>) -> String {
    match max_len {
        Some(lim) if name.len() > lim => name.chars().take(lim).collect(),
        _ => name.to_string(),
    }
}

// ============================================================================
// 3. Upstream SSE / JSON -> Vec<StreamEvent>
// ============================================================================

pub fn parse_upstream_sse(
    fmt: WireFormat,
    event_name: Option<&str>,
    data_str: &str,
) -> Vec<StreamEvent> {
    let trimmed = data_str.trim();
    if trimmed.is_empty() || trimmed == "[DONE]" {
        if trimmed == "[DONE]" {
            return vec![StreamEvent::Done("stop".into())];
        }
        return Vec::new();
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return Vec::new();
    };
    match fmt {
        WireFormat::OpenAiChat => parse_openai_sse_chunk(&val),
        WireFormat::ClaudeMessages => parse_claude_sse_chunk(event_name, &val),
        WireFormat::OpenAiResponses => parse_responses_sse_chunk(event_name, &val),
        WireFormat::Antigravity => parse_gemini_chunk(&val),
    }
}

fn parse_openai_sse_chunk(val: &Value) -> Vec<StreamEvent> {
    let mut out = Vec::new();
    if let Some(u) = val.get("usage") {
        let inp = u.get("prompt_tokens").and_then(|v| v.as_i64()).unwrap_or(0);
        let outp = u
            .get("completion_tokens")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        if inp > 0 || outp > 0 {
            out.push(StreamEvent::Usage {
                input_tokens: inp,
                output_tokens: outp,
            });
        }
    }
    if let Some(choice) = val.get("choices").and_then(|c| c.as_array()).and_then(|a| a.first()) {
        if let Some(delta) = choice.get("delta") {
            if let Some(rc) = delta
                .get("reasoning_content")
                .or_else(|| delta.get("reasoning"))
                .and_then(|v| v.as_str())
                && !rc.is_empty()
            {
                out.push(StreamEvent::ThinkingDelta(rc.to_string()));
            }
            if let Some(c) = delta.get("content").and_then(|v| v.as_str())
                && !c.is_empty()
            {
                out.push(StreamEvent::TextDelta(c.to_string()));
            }
            if let Some(tcs) = delta.get("tool_calls").and_then(|v| v.as_array()) {
                for tc in tcs {
                    let idx = tc.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                    let id = tc.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let fn_obj = tc.get("function");
                    let name = fn_obj
                        .and_then(|f| f.get("name"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if !id.is_empty() || !name.is_empty() {
                        out.push(StreamEvent::ToolCallStart {
                            index: idx,
                            id,
                            name,
                        });
                    }
                    if let Some(args) = fn_obj
                        .and_then(|f| f.get("arguments"))
                        .and_then(|v| v.as_str())
                        && !args.is_empty()
                    {
                        out.push(StreamEvent::ToolCallArgsDelta {
                            index: idx,
                            delta: args.to_string(),
                        });
                    }
                }
            }
        }
        if let Some(fr) = choice.get("finish_reason").and_then(|v| v.as_str())
            && !fr.is_empty()
        {
            out.push(StreamEvent::Done(fr.to_string()));
        }
    }
    out
}

fn parse_claude_sse_chunk(event_name: Option<&str>, val: &Value) -> Vec<StreamEvent> {
    let mut out = Vec::new();
    let kind = event_name
        .or_else(|| val.get("type").and_then(|v| v.as_str()))
        .unwrap_or("");
    match kind {
        "message_start" => {
            if let Some(u) = val.get("message").and_then(|m| m.get("usage")) {
                let inp = u.get("input_tokens").and_then(|v| v.as_i64()).unwrap_or(0);
                if inp > 0 {
                    out.push(StreamEvent::Usage {
                        input_tokens: inp,
                        output_tokens: 0,
                    });
                }
            }
        }
        "content_block_start" => {
            let idx = val.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            if let Some(cb) = val.get("content_block")
                && cb.get("type").and_then(|v| v.as_str()) == Some("tool_use")
            {
                out.push(StreamEvent::ToolCallStart {
                    index: idx,
                    id: cb.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    name: cb
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                });
            }
        }
        "content_block_delta" => {
            let idx = val.get("index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            if let Some(delta) = val.get("delta") {
                match delta.get("type").and_then(|v| v.as_str()).unwrap_or("") {
                    "text_delta" => {
                        if let Some(t) = delta.get("text").and_then(|v| v.as_str()) {
                            out.push(StreamEvent::TextDelta(t.to_string()));
                        }
                    }
                    "thinking_delta" => {
                        if let Some(t) = delta.get("thinking").and_then(|v| v.as_str()) {
                            out.push(StreamEvent::ThinkingDelta(t.to_string()));
                        }
                    }
                    "input_json_delta" => {
                        if let Some(pj) = delta.get("partial_json").and_then(|v| v.as_str()) {
                            out.push(StreamEvent::ToolCallArgsDelta {
                                index: idx,
                                delta: pj.to_string(),
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
        "message_delta" => {
            if let Some(u) = val.get("usage") {
                let outp = u.get("output_tokens").and_then(|v| v.as_i64()).unwrap_or(0);
                if outp > 0 {
                    out.push(StreamEvent::Usage {
                        input_tokens: 0,
                        output_tokens: outp,
                    });
                }
            }
            if let Some(sr) = val
                .get("delta")
                .and_then(|d| d.get("stop_reason"))
                .and_then(|v| v.as_str())
            {
                let mapped = match sr {
                    "tool_use" => "tool_calls",
                    "max_tokens" => "length",
                    _ => "stop",
                };
                out.push(StreamEvent::Done(mapped.to_string()));
            }
        }
        "message_stop" => {
            out.push(StreamEvent::Done("stop".into()));
        }
        _ => {}
    }
    out
}

fn parse_responses_sse_chunk(event_name: Option<&str>, val: &Value) -> Vec<StreamEvent> {
    let mut out = Vec::new();
    let kind = event_name
        .or_else(|| val.get("type").and_then(|v| v.as_str()))
        .unwrap_or("");
    match kind {
        "response.output_text.delta" => {
            if let Some(d) = val.get("delta").and_then(|v| v.as_str()) {
                out.push(StreamEvent::TextDelta(d.to_string()));
            }
        }
        "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
            if let Some(d) = val.get("delta").and_then(|v| v.as_str()) {
                out.push(StreamEvent::ThinkingDelta(d.to_string()));
            }
        }
        "response.output_item.added" => {
            if let Some(item) = val.get("item")
                && item.get("type").and_then(|v| v.as_str()) == Some("function_call")
            {
                let idx = val
                    .get("output_index")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                out.push(StreamEvent::ToolCallStart {
                    index: idx,
                    id: item
                        .get("call_id")
                        .or_else(|| item.get("id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("call_0")
                        .to_string(),
                    name: item
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                });
            }
        }
        "response.function_call_arguments.delta" => {
            let idx = val
                .get("output_index")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as usize;
            if let Some(d) = val.get("delta").and_then(|v| v.as_str()) {
                out.push(StreamEvent::ToolCallArgsDelta {
                    index: idx,
                    delta: d.to_string(),
                });
            }
        }
        "response.completed" | "response.done" => {
            if let Some(u) = val.get("response").and_then(|r| r.get("usage")) {
                let inp = u.get("input_tokens").and_then(|v| v.as_i64()).unwrap_or(0);
                let outp = u.get("output_tokens").and_then(|v| v.as_i64()).unwrap_or(0);
                out.push(StreamEvent::Usage {
                    input_tokens: inp,
                    output_tokens: outp,
                });
            }
            out.push(StreamEvent::Done("stop".into()));
        }
        _ => {}
    }
    out
}

fn parse_gemini_chunk(val: &Value) -> Vec<StreamEvent> {
    let mut out = Vec::new();
    let root = val.get("response").unwrap_or(val);
    if let Some(u) = root.get("usageMetadata") {
        let inp = u
            .get("promptTokenCount")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let outp = u
            .get("candidatesTokenCount")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        if inp > 0 || outp > 0 {
            out.push(StreamEvent::Usage {
                input_tokens: inp,
                output_tokens: outp,
            });
        }
    }
    if let Some(cand) = root
        .get("candidates")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
    {
        if let Some(parts) = cand
            .get("content")
            .and_then(|c| c.get("parts"))
            .and_then(|p| p.as_array())
        {
            for (idx, part) in parts.iter().enumerate() {
                if part.get("thought").and_then(|v| v.as_bool()) == Some(true) {
                    if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
                        out.push(StreamEvent::ThinkingDelta(t.to_string()));
                    }
                } else if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
                    if !t.is_empty() {
                        out.push(StreamEvent::TextDelta(t.to_string()));
                    }
                } else if let Some(fc) = part.get("functionCall") {
                    let name = fc
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("tool")
                        .to_string();
                    let args = fc
                        .get("args")
                        .map(|a| serde_json::to_string(a).unwrap_or_else(|_| "{}".into()))
                        .unwrap_or_else(|| "{}".into());
                    out.push(StreamEvent::ToolCallStart {
                        index: idx,
                        id: format!("call_{}", Uuid::new_v4().simple()),
                        name,
                    });
                    out.push(StreamEvent::ToolCallArgsDelta {
                        index: idx,
                        delta: args,
                    });
                }
            }
        }
        if let Some(fr) = cand.get("finishReason").and_then(|v| v.as_str())
            && !fr.is_empty()
        {
            let mapped = match fr {
                "MAX_TOKENS" => "length",
                _ => "stop",
            };
            out.push(StreamEvent::Done(mapped.to_string()));
        }
    }
    out
}

pub fn parse_upstream_json(fmt: WireFormat, val: &Value) -> CollectedResponse {
    let mut col = CollectedResponse::default();
    match fmt {
        WireFormat::OpenAiChat => {
            if let Some(u) = val.get("usage") {
                col.input_tokens = u.get("prompt_tokens").and_then(|v| v.as_i64()).unwrap_or(0);
                col.output_tokens = u
                    .get("completion_tokens")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0);
            }
            if let Some(choice) = val
                .get("choices")
                .and_then(|c| c.as_array())
                .and_then(|a| a.first())
            {
                if let Some(msg) = choice.get("message") {
                    if let Some(rc) = msg
                        .get("reasoning_content")
                        .or_else(|| msg.get("reasoning"))
                        .and_then(|v| v.as_str())
                    {
                        col.thinking.push_str(rc);
                    }
                    if let Some(c) = msg.get("content").and_then(|v| v.as_str()) {
                        col.text.push_str(c);
                    }
                    if let Some(tcs) = msg.get("tool_calls").and_then(|v| v.as_array()) {
                        for tc in tcs {
                            let fn_obj = tc.get("function").unwrap_or(tc);
                            col.tool_calls.push(CollectedToolCall {
                                id: tc
                                    .get("id")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("call_0")
                                    .to_string(),
                                name: fn_obj
                                    .get("name")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string(),
                                arguments: fn_obj
                                    .get("arguments")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("{}")
                                    .to_string(),
                            });
                        }
                    }
                }
                col.stop_reason = choice
                    .get("finish_reason")
                    .and_then(|v| v.as_str())
                    .unwrap_or("stop")
                    .to_string();
            }
        }
        WireFormat::ClaudeMessages => {
            if let Some(u) = val.get("usage") {
                col.input_tokens = u.get("input_tokens").and_then(|v| v.as_i64()).unwrap_or(0);
                col.output_tokens = u.get("output_tokens").and_then(|v| v.as_i64()).unwrap_or(0);
            }
            if let Some(arr) = val.get("content").and_then(|v| v.as_array()) {
                for item in arr {
                    match item.get("type").and_then(|v| v.as_str()).unwrap_or("") {
                        "text" => {
                            if let Some(t) = item.get("text").and_then(|v| v.as_str()) {
                                col.text.push_str(t);
                            }
                        }
                        "thinking" => {
                            if let Some(t) = item.get("thinking").and_then(|v| v.as_str()) {
                                col.thinking.push_str(t);
                            }
                        }
                        "tool_use" => {
                            col.tool_calls.push(CollectedToolCall {
                                id: item
                                    .get("id")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("toolu_0")
                                    .to_string(),
                                name: item
                                    .get("name")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string(),
                                arguments: item
                                    .get("input")
                                    .map(|i| serde_json::to_string(i).unwrap_or_else(|_| "{}".into()))
                                    .unwrap_or_else(|| "{}".into()),
                            });
                        }
                        _ => {}
                    }
                }
            }
            col.stop_reason = match val.get("stop_reason").and_then(|v| v.as_str()) {
                Some("tool_use") => "tool_calls".into(),
                Some("max_tokens") => "length".into(),
                _ => "stop".into(),
            };
        }
        WireFormat::OpenAiResponses => {
            if let Some(u) = val.get("usage") {
                col.input_tokens = u.get("input_tokens").and_then(|v| v.as_i64()).unwrap_or(0);
                col.output_tokens = u.get("output_tokens").and_then(|v| v.as_i64()).unwrap_or(0);
            }
            if let Some(items) = val.get("output").and_then(|v| v.as_array()) {
                for item in items {
                    match item.get("type").and_then(|v| v.as_str()).unwrap_or("") {
                        "message" => {
                            if let Some(c) = item.get("content") {
                                col.text.push_str(&value_text(c));
                            }
                        }
                        "function_call" => {
                            col.tool_calls.push(CollectedToolCall {
                                id: item
                                    .get("call_id")
                                    .or_else(|| item.get("id"))
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("call_0")
                                    .to_string(),
                                name: item
                                    .get("name")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string(),
                                arguments: item
                                    .get("arguments")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("{}")
                                    .to_string(),
                            });
                        }
                        _ => {}
                    }
                }
            }
            col.stop_reason = if col.tool_calls.is_empty() {
                "stop".into()
            } else {
                "tool_calls".into()
            };
        }
        WireFormat::Antigravity => {
            for ev in parse_gemini_chunk(val) {
                col.apply(&ev);
            }
        }
    }
    if col.stop_reason.is_empty() {
        col.stop_reason = if col.tool_calls.is_empty() {
            "stop".into()
        } else {
            "tool_calls".into()
        };
    }
    col
}

// ============================================================================
// 4. Canonical Events / CollectedResponse -> Client Response (JSON & SSE)
// ============================================================================

pub fn format_client_json(
    fmt: WireFormat,
    model: &str,
    col: &CollectedResponse,
) -> Value {
    let id_suffix = Uuid::new_v4().simple().to_string();
    let now = Utc::now().timestamp();
    let finish = if !col.tool_calls.is_empty() {
        "tool_calls"
    } else if col.stop_reason.is_empty() {
        "stop"
    } else {
        col.stop_reason.as_str()
    };

    match fmt {
        WireFormat::OpenAiChat | WireFormat::Antigravity => {
            let mut msg = json!({
                "role": "assistant",
                "content": if col.text.is_empty() && !col.tool_calls.is_empty() { Value::Null } else { Value::String(col.text.clone()) }
            });
            if !col.thinking.is_empty() {
                msg["reasoning_content"] = Value::String(col.thinking.clone());
            }
            if !col.tool_calls.is_empty() {
                msg["tool_calls"] = Value::Array(
                    col.tool_calls
                        .iter()
                        .map(|tc| {
                            json!({
                                "id": if tc.id.is_empty() { format!("call_{}", Uuid::new_v4().simple()) } else { tc.id.clone() },
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": if tc.arguments.is_empty() { "{}" } else { tc.arguments.as_str() }
                                }
                            })
                        })
                        .collect(),
                );
            }
            json!({
                "id": format!("chatcmpl-{id_suffix}"),
                "object": "chat.completion",
                "created": now,
                "model": model,
                "choices": [{
                    "index": 0,
                    "message": msg,
                    "finish_reason": finish
                }],
                "usage": {
                    "prompt_tokens": col.input_tokens,
                    "completion_tokens": col.output_tokens,
                    "total_tokens": col.input_tokens + col.output_tokens
                }
            })
        }
        WireFormat::ClaudeMessages => {
            let mut content = Vec::new();
            if !col.thinking.is_empty() {
                content.push(json!({ "type": "thinking", "thinking": col.thinking }));
            }
            if !col.text.is_empty() {
                content.push(json!({ "type": "text", "text": col.text }));
            }
            for tc in &col.tool_calls {
                let parsed_input: Value =
                    serde_json::from_str(&tc.arguments).unwrap_or_else(|_| json!({}));
                content.push(json!({
                    "type": "tool_use",
                    "id": if tc.id.is_empty() { format!("toolu_{}", Uuid::new_v4().simple()) } else { tc.id.clone() },
                    "name": tc.name,
                    "input": parsed_input
                }));
            }
            let stop_reason = match finish {
                "tool_calls" => "tool_use",
                "length" => "max_tokens",
                _ => "end_turn",
            };
            json!({
                "id": format!("msg_{id_suffix}"),
                "type": "message",
                "role": "assistant",
                "model": model,
                "content": content,
                "stop_reason": stop_reason,
                "stop_sequence": Value::Null,
                "usage": {
                    "input_tokens": col.input_tokens,
                    "output_tokens": col.output_tokens
                }
            })
        }
        WireFormat::OpenAiResponses => {
            let mut output = Vec::new();
            if !col.text.is_empty() {
                output.push(json!({
                    "type": "message",
                    "id": format!("msg_{id_suffix}"),
                    "status": "completed",
                    "role": "assistant",
                    "content": [{ "type": "output_text", "text": col.text, "annotations": [] }]
                }));
            }
            for tc in &col.tool_calls {
                output.push(json!({
                    "type": "function_call",
                    "id": format!("fc_{}", Uuid::new_v4().simple()),
                    "call_id": if tc.id.is_empty() { format!("call_{}", Uuid::new_v4().simple()) } else { tc.id.clone() },
                    "name": tc.name,
                    "arguments": if tc.arguments.is_empty() { "{}" } else { tc.arguments.as_str() },
                    "status": "completed"
                }));
            }
            json!({
                "id": format!("resp_{id_suffix}"),
                "object": "response",
                "created_at": now,
                "status": "completed",
                "model": model,
                "output": output,
                "output_text": col.text,
                "usage": {
                    "input_tokens": col.input_tokens,
                    "output_tokens": col.output_tokens,
                    "total_tokens": col.input_tokens + col.output_tokens
                }
            })
        }
    }
}

pub struct ClientSseEncoder {
    fmt: WireFormat,
    model: String,
    id: String,
    created: i64,
    started: bool,
    claude_text_started: bool,
    claude_block_index: usize,
    finished: bool,
}

impl ClientSseEncoder {
    pub fn new(fmt: WireFormat, model: String) -> Self {
        Self {
            fmt,
            model,
            id: Uuid::new_v4().simple().to_string(),
            created: Utc::now().timestamp(),
            started: false,
            claude_text_started: false,
            claude_block_index: 0,
            finished: false,
        }
    }

    pub fn start_frames(&mut self) -> Vec<String> {
        if self.started {
            return Vec::new();
        }
        self.started = true;
        match self.fmt {
            WireFormat::OpenAiChat | WireFormat::Antigravity => {
                let chunk = json!({
                    "id": format!("chatcmpl-{}", self.id),
                    "object": "chat.completion.chunk",
                    "created": self.created,
                    "model": self.model,
                    "choices": [{ "index": 0, "delta": { "role": "assistant" }, "finish_reason": Value::Null }]
                });
                vec![format!("data: {chunk}\n\n")]
            }
            WireFormat::ClaudeMessages => {
                let ev = json!({
                    "type": "message_start",
                    "message": {
                        "id": format!("msg_{}", self.id),
                        "type": "message",
                        "role": "assistant",
                        "model": self.model,
                        "content": [],
                        "stop_reason": Value::Null,
                        "stop_sequence": Value::Null,
                        "usage": { "input_tokens": 0, "output_tokens": 0 }
                    }
                });
                vec![format!("event: message_start\ndata: {ev}\n\n")]
            }
            WireFormat::OpenAiResponses => {
                let ev = json!({
                    "type": "response.created",
                    "response": {
                        "id": format!("resp_{}", self.id),
                        "object": "response",
                        "created_at": self.created,
                        "status": "in_progress",
                        "model": self.model,
                        "output": []
                    }
                });
                vec![format!("event: response.created\ndata: {ev}\n\n")]
            }
        }
    }

    pub fn encode(&mut self, ev: &StreamEvent) -> Vec<String> {
        let mut out = self.start_frames();
        match (self.fmt, ev) {
            (WireFormat::OpenAiChat | WireFormat::Antigravity, StreamEvent::TextDelta(t)) => {
                let chunk = json!({
                    "id": format!("chatcmpl-{}", self.id),
                    "object": "chat.completion.chunk",
                    "created": self.created,
                    "model": self.model,
                    "choices": [{ "index": 0, "delta": { "content": t }, "finish_reason": Value::Null }]
                });
                out.push(format!("data: {chunk}\n\n"));
            }
            (WireFormat::OpenAiChat | WireFormat::Antigravity, StreamEvent::ThinkingDelta(t)) => {
                let chunk = json!({
                    "id": format!("chatcmpl-{}", self.id),
                    "object": "chat.completion.chunk",
                    "created": self.created,
                    "model": self.model,
                    "choices": [{ "index": 0, "delta": { "reasoning_content": t }, "finish_reason": Value::Null }]
                });
                out.push(format!("data: {chunk}\n\n"));
            }
            (
                WireFormat::OpenAiChat | WireFormat::Antigravity,
                StreamEvent::ToolCallStart { index, id, name },
            ) => {
                let chunk = json!({
                    "id": format!("chatcmpl-{}", self.id),
                    "object": "chat.completion.chunk",
                    "created": self.created,
                    "model": self.model,
                    "choices": [{
                        "index": 0,
                        "delta": {
                            "tool_calls": [{
                                "index": index,
                                "id": id,
                                "type": "function",
                                "function": { "name": name, "arguments": "" }
                            }]
                        },
                        "finish_reason": Value::Null
                    }]
                });
                out.push(format!("data: {chunk}\n\n"));
            }
            (
                WireFormat::OpenAiChat | WireFormat::Antigravity,
                StreamEvent::ToolCallArgsDelta { index, delta },
            ) => {
                let chunk = json!({
                    "id": format!("chatcmpl-{}", self.id),
                    "object": "chat.completion.chunk",
                    "created": self.created,
                    "model": self.model,
                    "choices": [{
                        "index": 0,
                        "delta": {
                            "tool_calls": [{
                                "index": index,
                                "function": { "arguments": delta }
                            }]
                        },
                        "finish_reason": Value::Null
                    }]
                });
                out.push(format!("data: {chunk}\n\n"));
            }
            (WireFormat::ClaudeMessages, StreamEvent::TextDelta(t)) => {
                if !self.claude_text_started {
                    self.claude_text_started = true;
                    let start = json!({
                        "type": "content_block_start",
                        "index": self.claude_block_index,
                        "content_block": { "type": "text", "text": "" }
                    });
                    out.push(format!("event: content_block_start\ndata: {start}\n\n"));
                }
                let delta = json!({
                    "type": "content_block_delta",
                    "index": self.claude_block_index,
                    "delta": { "type": "text_delta", "text": t }
                });
                out.push(format!("event: content_block_delta\ndata: {delta}\n\n"));
            }
            (WireFormat::ClaudeMessages, StreamEvent::ThinkingDelta(t)) => {
                let delta = json!({
                    "type": "content_block_delta",
                    "index": self.claude_block_index,
                    "delta": { "type": "thinking_delta", "thinking": t }
                });
                out.push(format!("event: content_block_delta\ndata: {delta}\n\n"));
            }
            (
                WireFormat::ClaudeMessages,
                StreamEvent::ToolCallStart { index, id, name },
            ) => {
                if self.claude_text_started {
                    let stop = json!({ "type": "content_block_stop", "index": self.claude_block_index });
                    out.push(format!("event: content_block_stop\ndata: {stop}\n\n"));
                    self.claude_text_started = false;
                    self.claude_block_index += 1;
                }
                let blk_idx = self.claude_block_index + *index;
                let start = json!({
                    "type": "content_block_start",
                    "index": blk_idx,
                    "content_block": { "type": "tool_use", "id": id, "name": name, "input": {} }
                });
                out.push(format!("event: content_block_start\ndata: {start}\n\n"));
            }
            (
                WireFormat::ClaudeMessages,
                StreamEvent::ToolCallArgsDelta { index, delta },
            ) => {
                let blk_idx = self.claude_block_index + *index;
                let d = json!({
                    "type": "content_block_delta",
                    "index": blk_idx,
                    "delta": { "type": "input_json_delta", "partial_json": delta }
                });
                out.push(format!("event: content_block_delta\ndata: {d}\n\n"));
            }
            (WireFormat::OpenAiResponses, StreamEvent::TextDelta(t)) => {
                let ev = json!({
                    "type": "response.output_text.delta",
                    "output_index": 0,
                    "content_index": 0,
                    "delta": t
                });
                out.push(format!("event: response.output_text.delta\ndata: {ev}\n\n"));
            }
            (WireFormat::OpenAiResponses, StreamEvent::ThinkingDelta(t)) => {
                let ev = json!({
                    "type": "response.reasoning_summary_text.delta",
                    "delta": t
                });
                out.push(format!(
                    "event: response.reasoning_summary_text.delta\ndata: {ev}\n\n"
                ));
            }
            (
                WireFormat::OpenAiResponses,
                StreamEvent::ToolCallStart { index, id, name },
            ) => {
                let ev = json!({
                    "type": "response.output_item.added",
                    "output_index": index,
                    "item": { "type": "function_call", "call_id": id, "name": name, "arguments": "" }
                });
                out.push(format!("event: response.output_item.added\ndata: {ev}\n\n"));
            }
            (
                WireFormat::OpenAiResponses,
                StreamEvent::ToolCallArgsDelta { index, delta },
            ) => {
                let ev = json!({
                    "type": "response.function_call_arguments.delta",
                    "output_index": index,
                    "delta": delta
                });
                out.push(format!(
                    "event: response.function_call_arguments.delta\ndata: {ev}\n\n"
                ));
            }
            _ => {}
        }
        out
    }

    pub fn finish_frames(&mut self, col: &CollectedResponse) -> Vec<String> {
        if self.finished {
            return Vec::new();
        }
        self.finished = true;
        let mut out = self.start_frames();
        let finish = if !col.tool_calls.is_empty() {
            "tool_calls"
        } else if col.stop_reason.is_empty() {
            "stop"
        } else {
            col.stop_reason.as_str()
        };
        match self.fmt {
            WireFormat::OpenAiChat | WireFormat::Antigravity => {
                let chunk = json!({
                    "id": format!("chatcmpl-{}", self.id),
                    "object": "chat.completion.chunk",
                    "created": self.created,
                    "model": self.model,
                    "choices": [{ "index": 0, "delta": {}, "finish_reason": finish }],
                    "usage": {
                        "prompt_tokens": col.input_tokens,
                        "completion_tokens": col.output_tokens,
                        "total_tokens": col.input_tokens + col.output_tokens
                    }
                });
                out.push(format!("data: {chunk}\n\n"));
                out.push("data: [DONE]\n\n".into());
            }
            WireFormat::ClaudeMessages => {
                if self.claude_text_started {
                    let stop = json!({ "type": "content_block_stop", "index": self.claude_block_index });
                    out.push(format!("event: content_block_stop\ndata: {stop}\n\n"));
                }
                let stop_reason = match finish {
                    "tool_calls" => "tool_use",
                    "length" => "max_tokens",
                    _ => "end_turn",
                };
                let md = json!({
                    "type": "message_delta",
                    "delta": { "stop_reason": stop_reason, "stop_sequence": Value::Null },
                    "usage": { "output_tokens": col.output_tokens }
                });
                out.push(format!("event: message_delta\ndata: {md}\n\n"));
                out.push("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".into());
            }
            WireFormat::OpenAiResponses => {
                let resp = format_client_json(WireFormat::OpenAiResponses, &self.model, col);
                let done = json!({
                    "type": "response.completed",
                    "response": resp
                });
                out.push(format!("event: response.completed\ndata: {done}\n\n"));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_to_openai_and_antigravity_roundtrip() {
        let req = parse_client_request(
            WireFormat::ClaudeMessages,
            &json!({
                "model": "claude-sonnet-4-6",
                "max_tokens": 1024,
                "system": "Be brief",
                "messages": [{ "role": "user", "content": "Hello" }]
            }),
        );
        let oai = to_openai_chat(&req, "gpt-5.4", false, None);
        assert_eq!(oai["messages"][0]["role"], "system");
        assert_eq!(oai["messages"][1]["content"], "Hello");

        let agy = to_antigravity_envelope(&req, "gemini-3-flash", "proj-1", "antigravity/ide/1.0");
        assert_eq!(agy["project"], "proj-1");
        assert_eq!(agy["request"]["contents"][0]["parts"][0]["text"], "Hello");
    }

    #[test]
    fn gemini_sse_converts_to_claude_sse() {
        let events = parse_upstream_sse(
            WireFormat::Antigravity,
            None,
            r#"{"response":{"candidates":[{"content":{"parts":[{"text":"Hi there"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":12,"candidatesTokenCount":4}}}"#,
        );
        let mut enc = ClientSseEncoder::new(WireFormat::ClaudeMessages, "gemini-3-flash".into());
        let mut col = CollectedResponse::default();
        let mut frames = Vec::new();
        for ev in &events {
            col.apply(ev);
            frames.extend(enc.encode(ev));
        }
        frames.extend(enc.finish_frames(&col));
        let joined = frames.join("");
        assert!(joined.contains("event: message_start"));
        assert!(joined.contains("Hi there"));
        assert!(joined.contains("event: message_stop"));
        assert_eq!(col.input_tokens, 12);
        assert_eq!(col.output_tokens, 4);
    }

    #[test]
    fn claude_sampling_strips_4_7_and_5_x_models() {
        let req = parse_client_request(
            WireFormat::OpenAiChat,
            &json!({
                "model": "claude/claude-sonnet-5-5",
                "temperature": 0.9,
                "top_p": 0.95,
                "top_k": 40,
                "messages": [{ "role": "user", "content": "Hi" }]
            }),
        );
        for m in [
            "claude-opus-4-7",
            "claude-opus-4-8",
            "claude-opus-5",
            "claude-opus-5-5",
            "claude-sonnet-5",
            "claude-sonnet-5-5",
            "claude-haiku-5-5",
            "claude-fable-5",
            "claude-fable-5-2",
            "anthropic/claude-sonnet-5.5",
            "claude-sonnet-latest",
        ] {
            let claude_payload = to_claude_messages(&req, m, false, false);
            assert!(claude_payload.get("temperature").is_none(), "{m} kept temperature");
            assert!(claude_payload.get("top_p").is_none(), "{m} kept top_p");
            assert!(claude_payload.get("top_k").is_none(), "{m} kept top_k");

            let oai_payload = to_openai_chat(&req, m, false, None);
            assert!(oai_payload.get("temperature").is_none(), "{m} oai kept temperature");
            assert!(oai_payload.get("top_p").is_none(), "{m} oai kept top_p");
            assert!(oai_payload.get("top_k").is_none(), "{m} oai kept top_k");
        }

        let agy_payload = to_antigravity_envelope(
            &req,
            "claude-opus-5-5-high",
            "proj-1",
            "antigravity/hub/3.0.0",
        );
        let gen_cfg = &agy_payload["request"]["generationConfig"];
        assert!(gen_cfg.get("temperature").is_none());
        assert!(gen_cfg.get("topP").is_none());
        assert!(gen_cfg.get("topK").is_none());
    }

    #[test]
    fn claude_4_6_and_legacy_send_only_one_sampling_param_and_clamp() {
        let both_req = parse_client_request(
            WireFormat::ClaudeMessages,
            &json!({
                "model": "claude-sonnet-4-6",
                "max_tokens": 1024,
                "temperature": 1.4,
                "top_p": 0.95,
                "top_k": 40,
                "messages": [{ "role": "user", "content": "Hi" }]
            }),
        );
        for m in [
            "claude-sonnet-4-6",
            "claude-opus-4-6",
            "claude-haiku-4-5-20251001",
            "claude-sonnet-4-20250514",
            "claude-3-5-sonnet-20241022",
        ] {
            let payload = to_claude_messages(&both_req, m, false, false);
            assert_eq!(payload["temperature"], 1.0, "{m} should clamp temp to 1.0");
            assert!(payload.get("top_p").is_none(), "{m} must omit top_p when temperature is set");
            assert!(payload.get("top_k").is_none(), "{m} must never emit top_k");
        }

        let top_p_only = parse_client_request(
            WireFormat::OpenAiChat,
            &json!({
                "model": "claude-sonnet-4-6",
                "top_p": 0.9,
                "top_k": 30,
                "messages": [{ "role": "user", "content": "Hi" }]
            }),
        );
        let payload = to_claude_messages(&top_p_only, "claude-sonnet-4-6", false, false);
        assert!(payload.get("temperature").is_none());
        assert_eq!(payload["top_p"], 0.9);
        assert!(payload.get("top_k").is_none());
    }

    #[test]
    fn non_claude_models_preserve_both_sampling_params() {
        let req = parse_client_request(
            WireFormat::OpenAiChat,
            &json!({
                "model": "qwen3.6-plus",
                "temperature": 1.3,
                "top_p": 0.92,
                "messages": [{ "role": "user", "content": "Hi" }]
            }),
        );
        for m in ["qwen3.6-plus", "minimax-m3", "gpt-5.4"] {
            let oai = to_openai_chat(&req, m, false, None);
            assert_eq!(oai["temperature"], 1.3);
            assert_eq!(oai["top_p"], 0.92);
        }
        let claude_style = to_claude_messages(&req, "qwen3.6-plus", false, false);
        assert_eq!(claude_style["temperature"], 1.3);
        assert_eq!(claude_style["top_p"], 0.92);

        let agy = to_antigravity_envelope(&req, "gemini-3-flash", "proj", "ua");
        assert_eq!(agy["request"]["generationConfig"]["temperature"], 1.3);
        assert_eq!(agy["request"]["generationConfig"]["topP"], 0.92);
    }

    #[test]
    fn sampling_param_error_detection() {
        assert!(is_sampling_param_error(
            r#"{"type":"error","error":{"type":"invalid_request_error","message":"`temperature` is deprecated for this model."}}"#
        ));
        assert!(is_sampling_param_error(
            r#"{"type":"error","error":{"type":"invalid_request_error","message":"`top_k` is deprecated for this model."}}"#
        ));
        assert!(is_sampling_param_error(
            r#"{"type":"error","error":{"type":"invalid_request_error","message":"`temperature` and `top_p` cannot both be specified for this model. Please use only one."}}"#
        ));
        assert!(!is_sampling_param_error(
            r#"{"type":"error","error":{"type":"invalid_request_error","message":"Claude Code 2.1.100 does not support this model; version 2.1.280 or newer is required."}}"#
        ));
        assert!(!is_sampling_param_error(r#"{"error":{"message":"model not found"}}"#));
    }
}
