//! Anthropic Messages API (`/v1/messages`) adapter with `output_config.format` and `tool_use`.

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::super::error::LlmError;
use super::super::sanitize::SanitizedPrompt;
use super::super::types::{
    LlmModelDescriptor, LlmProfile, LlmProtocol, LlmRawCompletion, LlmStructuredMode,
};
use super::{
    LlmProtocolAdapter, WireHttpMethod, WireHttpRequest, append_auth_headers, append_extra_headers,
    effective_model_name, explanation_json_schema, normalized_base_endpoint, parse_json_response,
    parse_structured_explanation_text, parse_structured_explanation_value, serialize_json_body,
};

pub const ANTHROPIC_API_VERSION: &str = "2023-06-01";

pub struct AnthropicAdapter;

pub static ANTHROPIC_ADAPTER: AnthropicAdapter = AnthropicAdapter;

fn normalize_anthropic_root(base: &str) -> &str {
    let trimmed = base.trim_end_matches('/');
    trimmed
        .strip_suffix("/v1/messages")
        .or_else(|| trimmed.strip_suffix("/v1"))
        .unwrap_or(trimmed)
}

impl LlmProtocolAdapter for AnthropicAdapter {
    fn build_explain_request(
        &self,
        profile: &LlmProfile,
        prompt: &SanitizedPrompt,
        structured_mode: LlmStructuredMode,
        api_key: Option<&Zeroizing<String>>,
    ) -> Result<WireHttpRequest, LlmError> {
        let base = normalized_base_endpoint(profile)?;
        let model = effective_model_name(profile)?;
        let root = normalize_anthropic_root(&base);
        let url = format!("{root}/v1/messages");

        let mut headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "anthropic-version".to_string(),
                ANTHROPIC_API_VERSION.to_string(),
            ),
        ];
        append_auth_headers(profile, api_key, &mut headers)?;
        append_extra_headers(profile, &mut headers)?;

        let mut payload = Map::new();
        payload.insert("model".to_string(), json!(model));
        payload.insert("max_tokens".to_string(), json!(profile.max_output_tokens));
        payload.insert("system".to_string(), json!(prompt.system_prompt));
        payload.insert(
            "messages".to_string(),
            json!([
                { "role": "user", "content": prompt.user_prompt }
            ]),
        );

        if let Some(temp) = profile.temperature {
            payload.insert("temperature".to_string(), json!(temp));
        }

        match structured_mode {
            LlmStructuredMode::Auto | LlmStructuredMode::NativeJsonSchema => {
                payload.insert(
                    "output_config".to_string(),
                    json!({
                        "format": {
                            "type": "json_schema",
                            "schema": explanation_json_schema(),
                        }
                    }),
                );
            }
            LlmStructuredMode::ToolUse => {
                payload.insert(
                    "tools".to_string(),
                    json!([{
                        "name": "submit_explanation",
                        "description": "Submit the structured read-only artifact explanation.",
                        "input_schema": explanation_json_schema(),
                    }]),
                );
                payload.insert(
                    "tool_choice".to_string(),
                    json!({
                        "type": "tool",
                        "name": "submit_explanation"
                    }),
                );
            }
            LlmStructuredMode::PromptJson => {}
        }

        Ok(WireHttpRequest {
            method: WireHttpMethod::Post,
            url,
            headers,
            body: Some(serialize_json_body(&Value::Object(payload))?),
        })
    }

    fn parse_explain_response(
        &self,
        body: &[u8],
        used_mode: LlmStructuredMode,
        default_model: &str,
    ) -> Result<LlmRawCompletion, LlmError> {
        let val = parse_json_response(body)?;
        let blocks = val
            .get("content")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                LlmError::WireProtocol("missing `content` in Anthropic response".to_string())
            })?;

        let mut text = String::new();
        let mut structured = None;

        for block in blocks {
            match block.get("type").and_then(Value::as_str) {
                Some("tool_use")
                    if block.get("name").and_then(Value::as_str) == Some("submit_explanation") =>
                {
                    if let Some(input) = block.get("input") {
                        structured = parse_structured_explanation_value(input);
                        if text.is_empty() {
                            text = serde_json::to_string(input).unwrap_or_default();
                        }
                    }
                }
                Some("text") => {
                    if let Some(t) = block.get("text").and_then(Value::as_str)
                        && !t.trim().is_empty()
                    {
                        if !text.is_empty() {
                            text.push('\n');
                        }
                        text.push_str(t.trim());
                    }
                }
                // Deliberately ignore extended thinking blocks (`thinking`, `redacted_thinking`).
                _ => {}
            }
        }

        if structured.is_none() && !text.is_empty() {
            structured = parse_structured_explanation_text(&text);
        }
        if text.is_empty() {
            return Err(LlmError::WireProtocol(
                "empty content blocks in Anthropic response".to_string(),
            ));
        }

        let model = val
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or(default_model)
            .to_string();
        let finish_reason = val
            .get("stop_reason")
            .and_then(Value::as_str)
            .map(str::to_string);
        let usage = val.get("usage");
        let input_tokens = usage
            .and_then(|u| u.get("input_tokens"))
            .and_then(Value::as_u64);
        let output_tokens = usage
            .and_then(|u| u.get("output_tokens"))
            .and_then(Value::as_u64);

        Ok(LlmRawCompletion {
            text,
            structured,
            model,
            protocol: LlmProtocol::AnthropicMessages,
            used_structured_mode: used_mode,
            finish_reason,
            input_tokens,
            output_tokens,
        })
    }

    fn build_list_models_request(
        &self,
        profile: &LlmProfile,
        api_key: Option<&Zeroizing<String>>,
    ) -> Result<Option<WireHttpRequest>, LlmError> {
        let base = normalized_base_endpoint(profile)?;
        let root = normalize_anthropic_root(&base);
        let url = format!("{root}/v1/models");
        let mut headers = vec![(
            "anthropic-version".to_string(),
            ANTHROPIC_API_VERSION.to_string(),
        )];
        append_auth_headers(profile, api_key, &mut headers)?;
        append_extra_headers(profile, &mut headers)?;
        Ok(Some(WireHttpRequest {
            method: WireHttpMethod::Get,
            url,
            headers,
            body: None,
        }))
    }

    fn parse_list_models_response(&self, body: &[u8]) -> Result<Vec<LlmModelDescriptor>, LlmError> {
        let val = parse_json_response(body)?;
        let items = val.get("data").and_then(Value::as_array).ok_or_else(|| {
            LlmError::WireProtocol("missing `data` in Anthropic models".to_string())
        })?;
        Ok(items
            .iter()
            .filter_map(|entry| {
                let id = entry.get("id").and_then(Value::as_str)?.trim().to_string();
                if id.is_empty() {
                    return None;
                }
                let display_name = entry
                    .get("display_name")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                Some(LlmModelDescriptor {
                    id,
                    display_name,
                    provider: "anthropic".to_string(),
                })
            })
            .collect())
    }
}
