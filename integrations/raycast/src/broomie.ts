import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { promisify } from "node:util";
import { getPreferenceValues } from "@raycast/api";

const execFileAsync = promisify(execFile);

interface BroomiePreferences {
  broomieBinary?: string;
}

export function resolveBroomieBinary(): string {
  const prefs = getPreferenceValues<BroomiePreferences>();
  const custom = prefs.broomieBinary?.trim();
  if (custom) {
    return custom;
  }
  for (const candidate of [
    "/opt/homebrew/bin/broomie",
    "/usr/local/bin/broomie",
    "/usr/bin/broomie",
  ]) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  return "broomie";
}

export async function runBroomieJson<T>(args: string[]): Promise<T> {
  const bin = resolveBroomieBinary();
  const pathPrefix = "/opt/homebrew/bin:/usr/local/bin";
  const envPath = process.env.PATH ? `${pathPrefix}:${process.env.PATH}` : pathPrefix;
  const { stdout } = await execFileAsync(bin, [...args, "--json"], {
    maxBuffer: 16 * 1024 * 1024,
    env: {
      ...process.env,
      PATH: envPath,
      BROOMIE_NO_UPDATE_CHECK: "1",
    },
  });
  return JSON.parse(stdout) as T;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return idx === 0 ? `${Math.round(val)} B` : `${val.toFixed(1)} ${units[idx]}`;
}

export interface SystemHealthScore {
  score: number;
  grade: string;
  warnings: string[];
}

export interface CleanItem {
  id: string;
  cleaner_id: string;
  label: string;
  path: string;
  size_bytes: number;
  category: string;
  risk: string;
  selected_by_default: boolean;
}

export interface SmartCareReport {
  pre_health: SystemHealthScore | null;
  safe_clean_items: CleanItem[];
  safe_reclaimable_bytes: number;
  skipped_non_safe_count: number;
  agent_anomalies: number;
  hygiene_count: number;
  duration_ms: number;
}

export interface DiskTreeNode {
  name: string;
  path: string;
  size_bytes: number;
  apparent_bytes: number;
  file_count: number;
  dir_count: number;
  is_dir: boolean;
  children: DiskTreeNode[];
}

export interface LargeFileEntry {
  path: string;
  size_bytes: number;
}

export interface AnalyzeOutput {
  root: string;
  basis: string;
  disk_tree: DiskTreeNode;
  large_files: LargeFileEntry[];
}

export interface InstalledApp {
  name: string;
  identifier: string;
  version: string | null;
  install_path: string | null;
  estimated_size_bytes: number | null;
  source: string;
}

export interface AppRemnant {
  app_name: string;
  path: string;
  size_bytes: number;
  kind: string;
}

export interface UninstallerListOutput {
  apps: InstalledApp[];
  remnants: AppRemnant[];
}

export interface ScanSummary {
  profile: string;
  items: CleanItem[];
  total_bytes: number;
  selected_bytes: number;
  duration_ms: number;
}

export interface UsageTokenTotals {
  input_tokens: number;
  output_tokens: number;
  cache_create_tokens: number;
  cache_read_tokens: number;
  total_tokens: number;
  prompt_cache_hit_ratio_pct: number;
  estimated_usd: number;
}

export interface RollingQuotaWindow {
  window_hours: number;
  window_tokens: number;
  window_usd: number;
  burn_rate_usd_per_hour: number;
  burn_rate_tokens_per_min: number;
  estimated_minutes_to_limit: number | null;
}

export interface HarnessUsageSummary {
  harness_id: string;
  totals: UsageTokenTotals;
  file_count: number;
}

export interface AgentUsageReport {
  totals: UsageTokenTotals;
  rolling_window: RollingQuotaWindow;
  by_harness: HarnessUsageSummary[];
  statusline_compact: string;
}

export interface DaemonStatusInfo {
  pid: number;
  uptime_secs: number;
  connected_clients: number;
  active_jobs: number;
  socket_path: string;
  warm_telemetry_ready: boolean;
}

export interface DaemonStatusOutput {
  running: boolean;
  status: DaemonStatusInfo | null;
}

export interface StatusOutput {
  health: SystemHealthScore;
  agent_anomalies: number;
  resources: {
    cpu_total_percent: number;
    mem_used_bytes: number;
    mem_total_bytes: number;
  };
}
