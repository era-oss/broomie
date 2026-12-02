use async_trait::async_trait;
use broomie_platform::{PlatformProfile, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::dev::{DevTargetSpec, scan_dev_targets};
use crate::error::CleanerError;
use crate::traits::{
    CleanItem, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Global AI/ML model and framework cache cleaner (HuggingFace, Ollama, PyTorch, Triton, vLLM).
pub struct AiDevCleaner;

#[async_trait]
impl CleanerModule for AiDevCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.ai_dev".to_string(),
            name: "AI & ML Model Caches".to_string(),
            description: "HuggingFace Hub, Ollama blobs, PyTorch, Triton, and vLLM caches"
                .to_string(),
            category: CleanerCategory::AiAgent,
            risk: RiskLevel::Caution,
        }
    }

    fn support_status(&self, _profile: &PlatformProfile) -> SupportStatus {
        SupportStatus::Supported
    }

    async fn scan(
        &self,
        ctx: &ScanContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        let specs = [
            DevTargetSpec {
                label: "HuggingFace Hub & Transformers Cache",
                env_overrides: &[
                    ("HUGGINGFACE_HUB_CACHE", ""),
                    ("HF_HOME", "hub"),
                    ("HF_HOME", "transformers"),
                ],
                templates: &[
                    "$XDG_CACHE_HOME/huggingface/hub",
                    "$XDG_CACHE_HOME/huggingface/transformers",
                    "~/.cache/huggingface/hub",
                    "~/.cache/huggingface/transformers",
                ],
                risk: RiskLevel::Moderate,
                notes: Some("Downloaded HuggingFace model weights and tokenizers"),
            },
            DevTargetSpec {
                label: "Ollama Model Blobs",
                env_overrides: &[("OLLAMA_MODELS", "blobs")],
                templates: &["~/.ollama/models/blobs"],
                risk: RiskLevel::Caution,
                notes: Some(
                    "Ollama downloaded LLM weight blobs (leaves manifests intact and permanently deletes custom `ollama create` models; prefer `ollama rm`)",
                ),
            },
            DevTargetSpec {
                label: "PyTorch & Triton Kernel Caches",
                env_overrides: &[("TORCH_HOME", ""), ("VLLM_CACHE_ROOT", "")],
                templates: &[
                    "$XDG_CACHE_HOME/torch",
                    "~/.cache/torch",
                    "~/.triton/cache",
                    "$XDG_CACHE_HOME/vllm",
                    "~/.cache/vllm",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
        ];

        scan_dev_targets(
            "dev.ai_dev",
            CleanerCategory::AiAgent,
            &["ollama", "vllm", "lm-studio"],
            &specs,
            ctx,
            cancel,
        )
        .await
    }
}
