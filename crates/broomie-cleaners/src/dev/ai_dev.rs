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
        let hf_specs = [DevTargetSpec {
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
        }];
        // Note: `~/.ollama/models/blobs` is intentionally NOT listed here because
        // whole-folder FileDelete destroys referenced manifests; orphan Ollama blobs
        // are safely handled by `AiModelsCleaner` (`dev.ai_models`).
        let lm_studio_specs = [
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
        ];
        let gpt4all_specs = [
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
        ];
        let llama_cpp_specs = [DevTargetSpec {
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
        }];
        let mlx_specs = [DevTargetSpec {
            label: "MLX Model Cache",
            env_overrides: &[],
            templates: &[
                "$XDG_CACHE_HOME/mlx",
                "~/.cache/mlx",
                "~/Library/Caches/mlx",
            ],
            risk: RiskLevel::Moderate,
            notes: Some("Apple MLX compiled kernels and cached model artifacts"),
        }];
        let comfyui_specs = [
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
        ];
        let torch_vllm_specs = [DevTargetSpec {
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
        }];
        let flashinfer_specs = [DevTargetSpec {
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
        }];
        let sglang_specs = [DevTargetSpec {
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
        }];
        let jan_specs = [DevTargetSpec {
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
        }];

        let groups: &[(&[&str], &[DevTargetSpec<'_>])] = &[
            (&[], &hf_specs),
            (&["lm-studio", "lms"], &lm_studio_specs),
            (&["gpt4all"], &gpt4all_specs),
            (&["llama-server"], &llama_cpp_specs),
            (&[], &mlx_specs),
            (&["comfyui"], &comfyui_specs),
            (&["vllm"], &torch_vllm_specs),
            (&[], &flashinfer_specs),
            (&["sglang"], &sglang_specs),
            (&["jan", "Jan"], &jan_specs),
        ];

        let mut items = Vec::new();
        for (procs, specs) in groups {
            items.extend(
                scan_dev_targets(
                    "dev.ai_dev",
                    CleanerCategory::AiAgent,
                    procs,
                    specs,
                    ctx,
                    cancel,
                )
                .await?,
            );
        }
        Ok(items)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_platform::{
        LinuxDistro, MockProcessBackend, OsKind, PrivilegeLevel, ProcessInfo, StandardPaths,
    };
    use tempfile::TempDir;

    #[tokio::test]
    async fn ai_dev_scopes_active_pids_per_app() {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path();
        let lms_tmp = home.join(".cache/lm-studio/tmp");
        let sglang = home.join(".cache/sglang");
        std::fs::create_dir_all(&lms_tmp).expect("mkdir lms");
        std::fs::create_dir_all(&sglang).expect("mkdir sglang");
        std::fs::write(lms_tmp.join("a.bin"), vec![1u8; 1024]).expect("write lms");
        std::fs::write(sglang.join("b.bin"), vec![2u8; 1024]).expect("write sglang");

        let paths = StandardPaths::for_home(home.to_path_buf());
        let profile = PlatformProfile {
            os: OsKind::Linux(LinuxDistro::Ubuntu),
            arch: "x86_64".to_string(),
            hostname: "test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        };
        let inspector = MockProcessBackend::new(
            vec![ProcessInfo {
                pid: 777,
                ppid: Some(1),
                pgid: Some(777),
                name: "sglang".to_string(),
                cmd: vec!["sglang".to_string()],
                exe: None,
                cwd: None,
                status: broomie_platform::ProcessStatus::Running,
                cpu_percent: 0.0,
                memory_bytes: 0,
                written_bytes: 0,
                start_time_secs: 0,
                run_time_secs: 0,
                listening_ports: Vec::new(),
            }],
            9999,
        );
        let ctx = ScanContext {
            profile: &profile,
            paths: &paths,
            inspector: &inspector,
            idle_days_threshold: 14,
            excludes: &[],
            whitelist_domains: &[],
            scan_home_projects: false,
            include_recent_projects: false,
            progress_tx: None,
        };

        let items = AiDevCleaner
            .scan(&ctx, &CancellationToken::new())
            .await
            .expect("scan");
        let lms_item = items
            .iter()
            .find(|i| i.path == lms_tmp)
            .expect("lm-studio item");
        let sglang_item = items
            .iter()
            .find(|i| i.path == sglang)
            .expect("sglang item");
        assert_eq!(sglang_item.active_pids, vec![777]);
        assert!(
            lms_item.active_pids.is_empty(),
            "running sglang must not lock LM Studio"
        );
        assert!(lms_item.selected_by_default);
    }
}
