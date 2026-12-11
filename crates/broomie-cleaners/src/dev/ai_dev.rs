use async_trait::async_trait;
use broomie_platform::{PlatformProfile, SupportStatus};
use tokio_util::sync::CancellationToken;

use crate::dev::{DevTargetSpec, scan_dev_targets};
use crate::error::CleanerError;
use crate::traits::{
    CleanItem, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Global AI/ML model and framework cache cleaner (HuggingFace, Ollama, LM Studio, GPT4All,
/// llama.cpp, MLX, ComfyUI, PyTorch, Triton, vLLM).
pub struct AiDevCleaner;

#[async_trait]
impl CleanerModule for AiDevCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.ai_dev".to_string(),
            name: "AI & ML Model Caches".to_string(),
            description: "HuggingFace Hub, Ollama, LM Studio, GPT4All, llama.cpp, MLX, ComfyUI, PyTorch, Triton, and vLLM caches"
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
                risk: RiskLevel::Caution,
                notes: Some("Downloaded HuggingFace model weights and tokenizers"),
            },
            // Note: `~/.ollama/models/blobs` is intentionally NOT listed here because
            // whole-folder FileDelete destroys referenced manifests; orphan Ollama blobs
            // are safely handled by `AiModelsCleaner` (`dev.ai_models`).
            DevTargetSpec {
                label: "LM Studio Model Weights",
                env_overrides: &[],
                templates: &["~/.lmstudio/models", "~/.cache/lm-studio/models"],
                risk: RiskLevel::Caution,
                notes: Some(
                    "Downloaded local LLM weights in LM Studio (large re-download required if deleted)",
                ),
            },
            DevTargetSpec {
                label: "LM Studio Temp & Internal Cache",
                env_overrides: &[],
                templates: &["~/.cache/lm-studio/tmp", "~/.lmstudio/.internal/cache"],
                risk: RiskLevel::Safe,
                notes: Some(
                    "Regenerable LM Studio temporary downloads and internal inference cache",
                ),
            },
            DevTargetSpec {
                label: "GPT4All Model Weights",
                env_overrides: &[],
                templates: &[
                    "~/.local/share/nomic.ai/GPT4All",
                    "~/Library/Application Support/nomic.ai/GPT4All",
                ],
                risk: RiskLevel::Caution,
                notes: Some(
                    "Downloaded local LLM weights for GPT4All (large re-download required if deleted)",
                ),
            },
            DevTargetSpec {
                label: "GPT4All Cache",
                env_overrides: &[],
                templates: &["$XDG_CACHE_HOME/gpt4all", "~/.cache/gpt4all"],
                risk: RiskLevel::Safe,
                notes: Some("Regenerable GPT4All temporary cache"),
            },
            DevTargetSpec {
                label: "llama.cpp Model & Inference Cache",
                env_overrides: &[],
                templates: &[
                    "$XDG_CACHE_HOME/llama.cpp",
                    "~/.cache/llama.cpp",
                    "~/Library/Caches/llama.cpp",
                ],
                risk: RiskLevel::Moderate,
                notes: Some(
                    "Cached GGUF model downloads and KV/prompt state (large re-download if deleted)",
                ),
            },
            DevTargetSpec {
                label: "MLX Model Cache",
                env_overrides: &[],
                templates: &[
                    "$XDG_CACHE_HOME/mlx",
                    "~/.cache/mlx",
                    "~/Library/Caches/mlx",
                ],
                risk: RiskLevel::Moderate,
                notes: Some("Apple MLX compiled kernels and cached model artifacts"),
            },
            DevTargetSpec {
                label: "ComfyUI Model Weights",
                env_overrides: &[],
                templates: &["~/ComfyUI/models"],
                risk: RiskLevel::Caution,
                notes: Some(
                    "ComfyUI checkpoints, LoRAs, and VAE weights (large re-download required if deleted)",
                ),
            },
            DevTargetSpec {
                label: "ComfyUI Generated Outputs",
                env_overrides: &[],
                templates: &["~/ComfyUI/output", "~/ComfyUI/outputs"],
                risk: RiskLevel::Caution,
                notes: Some("ComfyUI generated image/video outputs (user creations)"),
            },
            DevTargetSpec {
                label: "ComfyUI Temp Files",
                env_overrides: &[],
                templates: &["~/ComfyUI/temp"],
                risk: RiskLevel::Safe,
                notes: Some("Regenerable ComfyUI temporary preview and scratch files"),
            },
            DevTargetSpec {
                label: "PyTorch Hub & Triton Caches",
                env_overrides: &[("TORCH_HOME", ""), ("VLLM_CACHE_ROOT", "")],
                templates: &[
                    "$XDG_CACHE_HOME/torch",
                    "~/.cache/torch",
                    "~/.triton/cache",
                    "$XDG_CACHE_HOME/vllm",
                    "~/.cache/vllm",
                ],
                risk: RiskLevel::Moderate,
                notes: Some(
                    "Pretrained PyTorch Hub / torchvision / Whisper checkpoints and Triton/vLLM kernel caches",
                ),
            },
            DevTargetSpec {
                label: "FlashInfer JIT Kernel Cache",
                env_overrides: &[
                    ("FLASHINFER_WORKSPACE_BASE", ""),
                    ("FLASHINFER_CACHE_DIR", ""),
                ],
                templates: &[
                    "$XDG_CACHE_HOME/flashinfer",
                    "~/.cache/flashinfer",
                    "~/Library/Caches/flashinfer",
                    "%LOCALAPPDATA%/flashinfer",
                ],
                risk: RiskLevel::Safe,
                notes: Some("Regenerable FlashInfer compiled CUDA/JIT kernel caches"),
            },
            DevTargetSpec {
                label: "SGLang Cache & Model Artifacts",
                env_overrides: &[("SGLANG_CACHE_DIR", "")],
                templates: &[
                    "$XDG_CACHE_HOME/sglang",
                    "~/.cache/sglang",
                    "~/Library/Caches/sglang",
                    "%LOCALAPPDATA%/sglang/cache",
                ],
                risk: RiskLevel::Moderate,
                notes: Some("SGLang compiled kernels and cached model artifacts"),
            },
            DevTargetSpec {
                label: "Jan Local Model Weights",
                env_overrides: &[("JAN_DATA_FOLDER", "models")],
                templates: &[
                    "~/jan/models",
                    "~/.jan/models",
                    "$XDG_DATA_HOME/Jan/data/models",
                    "~/.local/share/Jan/data/models",
                    "~/Library/Application Support/Jan/data/models",
                    "%APPDATA%/Jan/data/models",
                    "%LOCALAPPDATA%/Jan/data/models",
                ],
                risk: RiskLevel::Caution,
                notes: Some(
                    "Downloaded local LLM weights in Jan (large re-download required if deleted)",
                ),
            },
        ];

        scan_dev_targets(
            "dev.ai_dev",
            CleanerCategory::AiAgent,
            &[
                "ollama",
                "vllm",
                "sglang",
                "jan",
                "Jan",
                "lm-studio",
                "lms",
                "llama-server",
                "comfyui",
                "gpt4all",
            ],
            &specs,
            ctx,
            cancel,
        )
        .await
    }
}
