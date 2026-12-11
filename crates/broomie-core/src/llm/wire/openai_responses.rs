//! OpenAI Responses API (`/responses`) adapter enforcing `store: false` and flattened `text.format`.

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::super::error::LlmError;
use super::super::sanitize::SanitizedPrompt;
use super::super::types::{
    LlmModelDescriptor, LlmProfile, LlmProtocol, LlmRawCompletion, LlmStructuredMode,
};
use super::{
    LlmProtocolAdapter, WireHttpMethod, WireHttpRequest, append_auth_headers, append_extra_headers,
    effective_model_name, explanation_json_schema, normalized_base_endpoint, openai_chat,
    parse_json_response, parse_structured_explanation_text, reasoning_effort_str,
    serialize_json_body,
};

pub struct OpenAiResponsesAdapter;

pub static OPENAI_RESPONSES_ADAPTER: OpenAiResponsesAdapter = OpenAiResponsesAdapter;

impl LlmProtocolAdapter for OpenAiResponsesAdapter {
    fn build_explain_request(
        &self,
        profile: &LlmProfile,
        prompt: &SanitizedPrompt,
        structured_mode: LlmStructuredMode,
        api_key: Option<&Zeroizing<String>>,
    ) -> Result<WireHttpRequest, LlmError> {
        let base = normalized_base_endpoint(profile)?;
        let model = effective_model_name(profile)?;
        let url = if base.ends_with("/responses") {
            base
        } else {
            format!("{base}/responses")
        };

        let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        append_auth_headers(profile, api_key, &mut headers)?;
        append_extra_headers(profile, &mut headers)?;

        let mut payload = Map::new();
        payload.insert("model".to_string(), json!(model));
        // Zero-retention posture: never persist prompts or outputs server-side.
        payload.insert("store".to_string(), json!(false));
        payload.insert("instructions".to_string(), json!(prompt.system_prompt));
        payload.insert("input".to_string(), json!(prompt.user_prompt));
        payload.insert(
            "max_output_tokens".to_string(),
            json!(profile.max_output_tokens),
        );

        if let Some(temp) = profile.temperature {
            payload.insert("temperature".to_string(), json!(temp));
        }
        if let Some(effort) = reasoning_effort_str(profile.reasoning_effort) {
            payload.insert("reasoning".to_string(), json!({ "effort": effort }));
        }

        match structured_mode {
            LlmStructuredMode::Auto | LlmStructuredMode::NativeJsonSchema => {
                // OpenAI Responses API flattens `name`, `strict`, and `schema` directly onto
                // `text.format` rather than nesting under `json_schema`.
                payload.insert(
                    "text".to_string(),
                    json!({
                        "format": {
                            "type": "json_schema",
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
                        "name": "submit_explanation",
                        "description": "Submit the structured read-only artifact explanation.",
                        "parameters": explanation_json_schema(),
                    }]),
                );
                payload.insert(
                    "tool_choice".to_string(),
                    json!({
                        "type": "function",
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
        let mut text = val
            .get("output_text")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();

        if text.is_empty()
            && let Some(output_items) = val.get("output").and_then(Value::as_array)
        {
            for item in output_items {
                if item.get("type").and_then(Value::as_str) == Some("function_call")
                    && let Some(args) = item.get("arguments").and_then(Value::as_str)
                    && !args.trim().is_empty()
                {
                    text = args.trim().to_string();
                    break;
                }
                if let Some(parts) = item.get("content").and_then(Value::as_array) {
                    for part in parts {
                        if let Some(t) = part.get("text").and_then(Value::as_str)
                            && !t.trim().is_empty()
                        {
                            if !text.is_empty() {
                                text.push('\n');
                            }
                            text.push_str(t.trim());
                        }
                    }
                }
            }
        }

        if text.is_empty() {
            return Err(LlmError::WireProtocol(
                "empty output in OpenAI Responses API response".to_string(),
            ));
        }

        let structured = parse_structured_explanation_text(&text);
        let model = val
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or(default_model)
            .to_string();
        let finish_reason = val
            .get("status")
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
            protocol: LlmProtocol::OpenAiResponses,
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
        openai_chat::OPENAI_CHAT_ADAPTER.build_list_models_request(profile, api_key)
    }

    fn parse_list_models_response(&self, body: &[u8]) -> Result<Vec<LlmModelDescriptor>, LlmError> {
        openai_chat::OPENAI_CHAT_ADAPTER.parse_list_models_response(body)
    }
}
