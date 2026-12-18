import { Action, ActionPanel, Color, Icon, List, Toast, showToast } from "@raycast/api";
import { useEffect, useState } from "react";
import { ScanSummary, formatBytes, runBroomieJson } from "./broomie";

export default function DevPurgeCommand() {
  const [summary, setSummary] = useState<ScanSummary | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  async function refresh() {
    setIsLoading(true);
    try {
      const data = await runBroomieJson<ScanSummary>(["dev"]);
      setSummary(data);
    } catch (err) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Dev Purge scan failed",
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setIsLoading(false);
    }
  }

  async function previewClean() {
    try {
      await runBroomieJson(["dev", "--clean", "--dry-run"]);
      await showToast({ style: Toast.Style.Success, title: "Dev Purge dry-run verified" });
    } catch (err) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Dev Purge dry-run failed",
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  return (
    <List isLoading={isLoading} navigationTitle="Broomie Dev Purge">
      {summary && (
        <List.Section
          title={`Developer Caches (${summary.items.length} items)`}
          subtitle={`${formatBytes(summary.selected_bytes)} selected / ${formatBytes(summary.total_bytes)} total`}
        >
          {summary.items.map((item) => (
            <List.Item
              key={item.id}
              title={item.label}
              subtitle={item.path}
              icon={{
                source: Icon.Hammer,
                tintColor: item.selected_by_default ? Color.Orange : Color.SecondaryText,
              }}
              accessories={[{ text: formatBytes(item.size_bytes) }, { tag: item.risk }]}
              actions={
                <ActionPanel>
                  <Action title="Preview Dev Clean (Dry Run)" icon={Icon.Eye} onAction={previewClean} />
                  <Action title="Rescan Dev Caches" icon={Icon.ArrowClockwise} onAction={refresh} />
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
