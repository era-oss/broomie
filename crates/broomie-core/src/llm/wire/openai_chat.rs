//! OpenAI Chat Completions (`/chat/completions`) and Azure / OpenRouter / compatible adapter.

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
    parse_structured_explanation_text, reasoning_effort_str, serialize_json_body,
};

pub struct OpenAiChatAdapter;

pub static OPENAI_CHAT_ADAPTER: OpenAiChatAdapter = OpenAiChatAdapter;

fn is_azure_classic(profile: &LlmProfile, base: &str) -> bool {
    profile.preset_id.as_deref() == Some("azure-classic")
        || profile.azure_deployment.is_some()
        || (base.contains(".openai.azure.com") && !base.contains(".services.ai.azure.com"))
}

fn chat_completions_url(profile: &LlmProfile, base: &str) -> Result<String, LlmError> {
    if is_azure_classic(profile, base) {
        let deployment = profile
            .azure_deployment
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| profile.model.trim());
        if deployment.is_empty() {
            return Err(LlmError::InvalidProfile(
                "Azure OpenAI Classic requires `azure_deployment` or `model`".to_string(),
            ));
        }
        let api_version = profile
            .azure_api_version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("2024-10-21");
        let root = if base.ends_with("/openai") {
            base.to_string()
        } else {
            format!("{base}/openai")
        };
        Ok(format!(
            "{root}/deployments/{deployment}/chat/completions?api-version={api_version}"
        ))
    } else if base.ends_with("/chat/completions") {
        Ok(base.to_string())
    } else {
        Ok(format!("{base}/chat/completions"))
    }
}

impl LlmProtocolAdapter for OpenAiChatAdapter {
    fn build_explain_request(
        &self,
        profile: &LlmProfile,
        prompt: &SanitizedPrompt,
        structured_mode: LlmStructuredMode,
        api_key: Option<&Zeroizing<String>>,
    ) -> Result<WireHttpRequest, LlmError> {
        let base = normalized_base_endpoint(profile)?;
        let model = effective_model_name(profile)?;
        let url = chat_completions_url(profile, &base)?;

        let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        append_auth_headers(profile, api_key, &mut headers)?;
        append_extra_headers(profile, &mut headers)?;

        let mut payload = Map::new();
        payload.insert("model".to_string(), json!(model));
        payload.insert(
            "messages".to_string(),
            json!([
                { "role": "system", "content": prompt.system_prompt },
                { "role": "user", "content": prompt.user_prompt }
            ]),
        );
        payload.insert("max_tokens".to_string(), json!(profile.max_output_tokens));
        payload.insert("stream".to_string(), json!(false));

        if let Some(temp) = profile.temperature {
            payload.insert("temperature".to_string(), json!(temp));
        }
        if let Some(effort) = reasoning_effort_str(profile.reasoning_effort) {
            payload.insert("reasoning_effort".to_string(), json!(effort));
        }
        if profile.openrouter_zdr {
            payload.insert(
                "provider".to_string(),
                json!({
                    "data_collection": "deny",
                    "zdr": true
                }),
            );
        }

        match structured_mode {
            LlmStructuredMode::Auto | LlmStructuredMode::NativeJsonSchema => {
                payload.insert(
                    "response_format".to_string(),
                    json!({
                        "type": "json_schema",
                        "json_schema": {
                            "name": "broomie_explanation",
                            "strict": true,
                            "schema": explanation_json_schema(),
                        }
                    }),
                );
            }
            LlmStructuredMode::ToolUse => {
                payload.insert(
                    "tools".to_string(),
                    json!([{
                        "type": "function",
                        "function": {
                            "name": "submit_explanation",
                            "description": "Submit the structured read-only artifact explanation.",
                            "parameters": explanation_json_schema(),
                        }
                    }]),
                );
                payload.insert(
                    "tool_choice".to_string(),
                    json!({
                        "type": "function",
                        "function": { "name": "submit_explanation" }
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
        let choice = val
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .ok_or_else(|| {
                LlmError::WireProtocol("missing `choices[0]` in response".to_string())
            })?;

        let msg = choice
            .get("message")
            .ok_or_else(|| LlmError::WireProtocol("missing `choices[0].message`".to_string()))?;

        let mut text = msg
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();

        if text.is_empty()
            && let Some(args) = msg
                .get("tool_calls")
                .and_then(Value::as_array)
                .and_then(|calls| calls.first())
                .and_then(|c| c.get("function"))
                .and_then(|f| f.get("arguments"))
                .and_then(Value::as_str)
        {
            text = args.trim().to_string();
        }

        if text.is_empty() {
            return Err(LlmError::WireProtocol(
                "empty completion message and tool_calls in OpenAI chat response".to_string(),
            ));
        }

        let structured = parse_structured_explanation_text(&text);
        let model = val
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or(default_model)
            .to_string();
        let finish_reason = choice
            .get("finish_reason")
            .and_then(Value::as_str)
            .map(str::to_string);
        let usage = val.get("usage");
        let input_tokens = usage
            .and_then(|u| u.get("prompt_tokens"))
            .and_then(Value::as_u64);
        let output_tokens = usage
            .and_then(|u| u.get("completion_tokens"))
            .and_then(Value::as_u64);

        Ok(LlmRawCompletion {
            text,
            structured,
            model,
            protocol: LlmProtocol::OpenAiChat,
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
        if is_azure_classic(profile, &base) {
            // Azure OpenAI classic deployments are keyed by static deployment name rather than
            // generic `/v1/models`.
            return Ok(None);
        }
        let url = format!("{base}/models");
        let mut headers = Vec::new();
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
            LlmError::WireProtocol("missing `data` array in `/models`".to_string())
        })?;
        Ok(items
            .iter()
            .filter_map(|entry| {
                let id = entry.get("id").and_then(Value::as_str)?.trim().to_string();
                if id.is_empty() {
                    return None;
                }
                let display_name = entry
                    .get("name")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let provider = entry
                    .get("owned_by")
                    .and_then(Value::as_str)
                    .unwrap_or("openai-compat")
                    .to_string();
                Some(LlmModelDescriptor {
                    id,
                    display_name,
                    provider,
                })
            })
            .collect())
    }
}
