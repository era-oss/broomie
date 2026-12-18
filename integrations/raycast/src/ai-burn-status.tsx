import { Action, ActionPanel, Icon, List, Toast, showToast } from "@raycast/api";
import { useEffect, useState } from "react";
import { AgentUsageReport, runBroomieJson } from "./broomie";

export default function AiBurnStatusCommand() {
  const [report, setReport] = useState<AgentUsageReport | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  async function refresh() {
    setIsLoading(true);
    try {
      const data = await runBroomieJson<AgentUsageReport>(["agents", "usage"]);
      setReport(data);
    } catch (err) {
      await showToast({
        style: Toast.Style.Failure,
        title: "AI Burn Status failed",
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setIsLoading(false);
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  return (
    <List isLoading={isLoading} navigationTitle="Broomie AI Burn Status">
      {report && (
        <>
          <List.Section title="5-Hour Rolling Window & Totals">
            <List.Item
              title={report.statusline_compact || "No recent AI coding-agent usage"}
              subtitle={`Total: $${report.totals.estimated_usd.toFixed(2)} (${report.totals.total_tokens.toLocaleString()} tokens)`}
              icon={Icon.Bolt}
              accessories={[
                { text: `${report.rolling_window.burn_rate_usd_per_hour.toFixed(2)} $/hr` },
                { text: `${report.totals.prompt_cache_hit_ratio_pct.toFixed(0)}% cache hit` },
              ]}
              actions={
                <ActionPanel>
                  <Action title="Refresh Burn Rate" icon={Icon.ArrowClockwise} onAction={refresh} />
                  <Action.CopyToClipboard title="Copy Compact Statusline" content={report.statusline_compact} />
                </ActionPanel>
              }
            />
          </List.Section>
          <List.Section title="By Coding-Agent Harness">
            {report.by_harness.map((h) => (
              <List.Item
                key={h.harness_id}
                title={h.harness_id}
                subtitle={`${h.file_count} session files`}
                icon={Icon.Terminal}
                accessories={[
                  { text: `${h.totals.total_tokens.toLocaleString()} tokens` },
                  { text: `$${h.totals.estimated_usd.toFixed(2)}` },
                ]}
              />
            ))}
          </List.Section>
        </>
      )}
    </List>
  );
}
