//! Ollama native (`/api/chat` with `stream: false`, `/api/tags`) adapter.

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
    parse_structured_explanation_text, serialize_json_body,
};

pub struct OllamaAdapter;

pub static OLLAMA_ADAPTER: OllamaAdapter = OllamaAdapter;

fn normalize_ollama_root(base: &str) -> &str {
    let trimmed = base.trim_end_matches('/');
    trimmed
        .strip_suffix("/api/chat")
        .or_else(|| trimmed.strip_suffix("/api/generate"))
        .or_else(|| trimmed.strip_suffix("/api/tags"))
        .or_else(|| trimmed.strip_suffix("/v1"))
        .unwrap_or(trimmed)
}

impl LlmProtocolAdapter for OllamaAdapter {
    fn build_explain_request(
        &self,
        profile: &LlmProfile,
        prompt: &SanitizedPrompt,
        structured_mode: LlmStructuredMode,
        api_key: Option<&Zeroizing<String>>,
    ) -> Result<WireHttpRequest, LlmError> {
        let base = normalized_base_endpoint(profile)?;
        let model = effective_model_name(profile)?;
        let root = normalize_ollama_root(&base);
        let url = format!("{root}/api/chat");

        let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        append_auth_headers(profile, api_key, &mut headers)?;
        append_extra_headers(profile, &mut headers)?;

        let mut options = Map::new();
        options.insert("num_predict".to_string(), json!(profile.max_output_tokens));
        if let Some(temp) = profile.temperature {
            options.insert("temperature".to_string(), json!(temp));
        }

        let mut payload = Map::new();
        payload.insert("model".to_string(), json!(model));
        payload.insert("stream".to_string(), json!(false));
        payload.insert(
            "messages".to_string(),
            json!([
                { "role": "system", "content": prompt.system_prompt },
                { "role": "user", "content": prompt.user_prompt }
            ]),
        );
        payload.insert("options".to_string(), Value::Object(options));

        match structured_mode {
            LlmStructuredMode::Auto | LlmStructuredMode::NativeJsonSchema => {
                payload.insert("format".to_string(), explanation_json_schema());
            }
            LlmStructuredMode::ToolUse | LlmStructuredMode::PromptJson => {
                payload.insert("format".to_string(), json!("json"));
            }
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
        let text = val
            .get("message")
            .and_then(|m| m.get("content"))
            .and_then(Value::as_str)
            .or_else(|| val.get("response").and_then(Value::as_str))
            .unwrap_or("")
            .trim()
            .to_string();

        if text.is_empty() {
            return Err(LlmError::WireProtocol(
                "empty `message.content` in Ollama `/api/chat` response".to_string(),
            ));
        }

        let structured = parse_structured_explanation_text(&text);
        let model = val
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or(default_model)
            .to_string();
        let finish_reason = val
            .get("done_reason")
            .and_then(Value::as_str)
            .map(str::to_string);
        let input_tokens = val.get("prompt_eval_count").and_then(Value::as_u64);
        let output_tokens = val.get("eval_count").and_then(Value::as_u64);

        Ok(LlmRawCompletion {
            text,
            structured,
            model,
            protocol: LlmProtocol::OllamaChat,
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
        let root = normalize_ollama_root(&base);
        let url = format!("{root}/api/tags");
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
        let items = val.get("models").and_then(Value::as_array).ok_or_else(|| {
            LlmError::WireProtocol("missing `models` in Ollama `/api/tags`".to_string())
        })?;
        Ok(items
            .iter()
            .filter_map(|entry| {
                let id = entry
                    .get("name")
                    .or_else(|| entry.get("model"))
                    .and_then(Value::as_str)?
                    .trim()
                    .to_string();
                if id.is_empty() {
                    return None;
                }
                Some(LlmModelDescriptor {
                    id: id.clone(),
                    display_name: Some(id),
                    provider: "ollama".to_string(),
                })
            })
            .collect())
    }
}
