import { Action, ActionPanel, Icon, List, Toast, confirmAlert, showToast } from "@raycast/api";
import { useEffect, useState } from "react";
import { InstalledApp, UninstallerListOutput, formatBytes, runBroomieJson } from "./broomie";

export default function UninstallAppCommand() {
  const [data, setData] = useState<UninstallerListOutput | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  async function refresh() {
    setIsLoading(true);
    try {
      const out = await runBroomieJson<UninstallerListOutput>(["uninstall"]);
      setData(out);
    } catch (err) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Failed to list installed apps",
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setIsLoading(false);
    }
  }

  async function uninstallApp(app: InstalledApp, dryRun: boolean) {
    if (!dryRun) {
      const ok = await confirmAlert({
        title: `Uninstall ${app.name}?`,
        message: `Moves ${app.name} (${app.identifier}) and detected leftovers to OS Trash.`,
      });
      if (!ok) return;
    }
    try {
      const args = ["uninstall", app.identifier];
      if (dryRun) {
        args.push("--dry-run");
      } else {
        args.push("--yes");
      }
      await runBroomieJson(args);
      await showToast({
        style: Toast.Style.Success,
        title: dryRun ? `Dry-run previewed ${app.name}` : `Uninstalled ${app.name}`,
      });
      if (!dryRun) {
        await refresh();
      }
    } catch (err) {
      await showToast({
        style: Toast.Style.Failure,
        title: `Uninstall failed for ${app.name}`,
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  return (
    <List isLoading={isLoading} navigationTitle="Broomie App Uninstaller">
      {data && (
        <List.Section title={`Installed Applications (${data.apps.length})`}>
          {data.apps.map((app) => (
            <List.Item
              key={app.identifier}
              title={app.name}
              subtitle={app.install_path ?? app.identifier}
              icon={Icon.AppWindow}
              accessories={[
                { text: app.estimated_size_bytes ? formatBytes(app.estimated_size_bytes) : "—" },
                { tag: app.source },
              ]}
              actions={
                <ActionPanel>
                  <Action title="Preview Uninstall (Dry Run)" icon={Icon.Eye} onAction={() => uninstallApp(app, true)} />
                  <Action title="Uninstall & Clean Leftovers (Trash)" icon={Icon.Trash} onAction={() => uninstallApp(app, false)} />
                  <Action.CopyToClipboard title="Copy Identifier" content={app.identifier} />
                </ActionPanel>
              }
            />
          ))}
        </List.Section>
      )}
    </List>
  );
}
