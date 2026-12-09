//! Google Gemini Native (`:generateContent`) adapter using `x-goog-api-key`,
//! `responseJsonSchema`, and strict `thought: true` part filtering.

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::super::error::LlmError;
use super::super::sanitize::SanitizedPrompt;
use super::super::types::{
    LlmModelDescriptor, LlmProfile, LlmProtocol, LlmRawCompletion, LlmStructuredMode,
};
use super::{
    LlmProtocolAdapter, WireHttpMethod, WireHttpRequest, append_auth_headers, append_extra_headers,
    effective_model_name, gemini_explanation_json_schema, normalized_base_endpoint,
    parse_json_response, parse_structured_explanation_text, serialize_json_body,
};

pub struct GeminiAdapter;

pub static GEMINI_ADAPTER: GeminiAdapter = GeminiAdapter;

impl LlmProtocolAdapter for GeminiAdapter {
    fn build_explain_request(
        &self,
        profile: &LlmProfile,
        prompt: &SanitizedPrompt,
        structured_mode: LlmStructuredMode,
        api_key: Option<&Zeroizing<String>>,
    ) -> Result<WireHttpRequest, LlmError> {
        let base = normalized_base_endpoint(profile)?;
        let model = effective_model_name(profile)?;
        let model_path = model.strip_prefix("models/").unwrap_or(model);
        let url = format!("{base}/models/{model_path}:generateContent");

        let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        append_auth_headers(profile, api_key, &mut headers)?;
        append_extra_headers(profile, &mut headers)?;

        let mut gen_cfg = Map::new();
        gen_cfg.insert(
            "maxOutputTokens".to_string(),
            json!(profile.max_output_tokens),
        );
        if let Some(temp) = profile.temperature {
            gen_cfg.insert("temperature".to_string(), json!(temp));
        }

        if matches!(
            structured_mode,
            LlmStructuredMode::Auto | LlmStructuredMode::NativeJsonSchema
        ) {
            gen_cfg.insert("responseMimeType".to_string(), json!("application/json"));
            gen_cfg.insert(
                "responseJsonSchema".to_string(),
                gemini_explanation_json_schema(),
            );
        }

        let payload = json!({
            "systemInstruction": {
                "parts": [{ "text": prompt.system_prompt }]
            },
            "contents": [{
                "role": "user",
                "parts": [{ "text": prompt.user_prompt }]
            }],
            "generationConfig": Value::Object(gen_cfg),
        });

        Ok(WireHttpRequest {
            method: WireHttpMethod::Post,
            url,
            headers,
            body: Some(serialize_json_body(&payload)?),
        })
    }

    fn parse_explain_response(
        &self,
        body: &[u8],
        used_mode: LlmStructuredMode,
        default_model: &str,
    ) -> Result<LlmRawCompletion, LlmError> {
        let val = parse_json_response(body)?;
        let candidate = val
            .get("candidates")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .ok_or_else(|| {
                LlmError::WireProtocol("missing `candidates[0]` in Gemini response".to_string())
            })?;

        let parts = candidate
            .get("content")
            .and_then(|c| c.get("parts"))
            .and_then(Value::as_array)
            .ok_or_else(|| {
                LlmError::WireProtocol("missing `candidates[0].content.parts`".to_string())
            })?;

        let mut text = String::new();
        for part in parts {
            // Strictly exclude Gemini 2.5 thinking blocks (`"thought": true`).
            if part.get("thought").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            if let Some(t) = part.get("text").and_then(Value::as_str)
                && !t.trim().is_empty()
            {
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(t.trim());
            }
        }

        if text.is_empty() {
            return Err(LlmError::WireProtocol(
                "no non-thought text parts in Gemini response".to_string(),
            ));
        }

        let structured = parse_structured_explanation_text(&text);
        let model = val
            .get("modelVersion")
            .and_then(Value::as_str)
            .unwrap_or(default_model)
            .to_string();
        let finish_reason = candidate
            .get("finishReason")
            .and_then(Value::as_str)
            .map(str::to_string);
        let usage = val.get("usageMetadata");
        let input_tokens = usage
            .and_then(|u| u.get("promptTokenCount"))
            .and_then(Value::as_u64);
        let output_tokens = usage
            .and_then(|u| u.get("candidatesTokenCount"))
            .and_then(Value::as_u64);

        Ok(LlmRawCompletion {
            text,
            structured,
            model,
            protocol: LlmProtocol::GeminiGenerateContent,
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
        let items = val
            .get("models")
            .and_then(Value::as_array)
            .ok_or_else(|| LlmError::WireProtocol("missing `models` in Gemini list".to_string()))?;
        Ok(items
            .iter()
            .filter_map(|entry| {
                let raw_name = entry.get("name").and_then(Value::as_str)?.trim();
                let id = raw_name
                    .strip_prefix("models/")
                    .unwrap_or(raw_name)
                    .to_string();
                if id.is_empty() {
                    return None;
                }
                let display_name = entry
                    .get("displayName")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                Some(LlmModelDescriptor {
                    id,
                    display_name,
                    provider: "gemini".to_string(),
                })
            })
            .collect())
    }
}
