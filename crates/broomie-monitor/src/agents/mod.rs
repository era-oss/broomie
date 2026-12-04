pub mod classifier;
pub mod reaper;
pub mod signatures;
pub mod tree;

pub use classifier::{AgentState, ClassifierThresholds};
pub use reaper::{AgentReaper, ReapAction, ReapReport};
pub use signatures::{AgentRole, AgentSignatures, HarnessSignature, HelperSignature};
pub use tree::{AgentNode, AgentTreeSnapshot, DuplicateMcpAlert, scan_agent_tree};
