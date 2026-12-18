import { Action, ActionPanel, Color, Icon, List, Toast, confirmAlert, showToast } from "@raycast/api";
import { useEffect, useState } from "react";
import { SmartCareReport, formatBytes, runBroomieJson } from "./broomie";

export default function SmartCareCommand() {
  const [report, setReport] = useState<SmartCareReport | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  async function refresh() {
    setIsLoading(true);
    try {
      const data = await runBroomieJson<SmartCareReport>(["care"]);
      setReport(data);
    } catch (err) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Smart Care scan failed",
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setIsLoading(false);
    }
  }

  async function applySafeFixes() {
    if (!report || report.safe_clean_items.length === 0) return;
    const confirmed = await confirmAlert({
      title: "Apply Safe Smart Care Cleanups?",
      message: `Move ${report.safe_clean_items.length} strictly safe items (${formatBytes(report.safe_reclaimable_bytes)}) to OS Trash.`,
    });
    if (!confirmed) return;
    try {
      await runBroomieJson(["care", "--apply", "--yes"]);
      await showToast({ style: Toast.Style.Success, title: "Smart Care cleanups moved to Trash" });
      await refresh();
    } catch (err) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Smart Care apply failed",
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  const healthText = report?.pre_health
    ? `Health ${report.pre_health.score}/100 (${report.pre_health.grade})`
    : "Smart Care";

  return (
    <List isLoading={isLoading} navigationTitle="Broomie Smart Care">
      {report && (
        <List.Section
          title={healthText}
          subtitle={`${report.safe_clean_items.length} safe items · ${formatBytes(report.safe_reclaimable_bytes)} reclaimable`}
        >
          {report.safe_clean_items.map((item) => (
            <List.Item
              key={item.id}
              title={item.label}
              subtitle={item.path}
              icon={{ source: Icon.CheckCircle, tintColor: Color.Green }}
              accessories={[{ text: formatBytes(item.size_bytes) }, { tag: item.category }]}
              actions={
                <ActionPanel>
                  <Action title="Apply Safe Cleanups (Trash)" icon={Icon.Trash} onAction={applySafeFixes} />
                  <Action title="Rescan" icon={Icon.ArrowClockwise} onAction={refresh} />
                  <Action.CopyToClipboard title="Copy Path" content={item.path} />
                </ActionPanel>
              }
            />
          ))}
        </List.Section>
      )}
    </List>
  );
}
