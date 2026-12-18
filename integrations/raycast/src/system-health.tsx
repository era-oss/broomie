import { Action, ActionPanel, Color, Icon, List, Toast, showToast } from "@raycast/api";
import { useEffect, useState } from "react";
import { DaemonStatusOutput, StatusOutput, formatBytes, runBroomieJson } from "./broomie";

export default function SystemHealthCommand() {
  const [status, setStatus] = useState<StatusOutput | null>(null);
  const [daemon, setDaemon] = useState<DaemonStatusOutput | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  async function refresh() {
    setIsLoading(true);
    try {
      const [sysData, daemonData] = await Promise.all([
        runBroomieJson<StatusOutput>(["status"]),
        runBroomieJson<DaemonStatusOutput>(["daemon", "status"]),
      ]);
      setStatus(sysData);
      setDaemon(daemonData);
    } catch (err) {
      await showToast({
        style: Toast.Style.Failure,
        title: "System Health probe failed",
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setIsLoading(false);
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  const healthColor =
    (status?.health.score ?? 0) >= 80 ? Color.Green : (status?.health.score ?? 0) >= 60 ? Color.Yellow : Color.Red;

  return (
    <List isLoading={isLoading} navigationTitle="Broomie System Health">
      {status && (
        <List.Section title="Host Telemetry">
          <List.Item
            title={`Health Score: ${status.health.score}/100 (${status.health.grade})`}
            subtitle={`Agent anomalies: ${status.agent_anomalies}`}
            icon={{ source: Icon.Heart, tintColor: healthColor }}
            accessories={[
              { text: `CPU ${status.resources.cpu_total_percent.toFixed(1)}%` },
              {
                text: `RAM ${formatBytes(status.resources.mem_used_bytes)} / ${formatBytes(status.resources.mem_total_bytes)}`,
              },
            ]}
            actions={
              <ActionPanel>
                <Action title="Refresh Telemetry" icon={Icon.ArrowClockwise} onAction={refresh} />
              </ActionPanel>
            }
          />
          {daemon && (
            <List.Item
              title={daemon.running ? "Background Daemon: Running" : "Background Daemon: Standalone"}
              subtitle={daemon.status ? `PID ${daemon.status.pid} · ${daemon.status.socket_path}` : "Warm IPC offline"}
              icon={Icon.Plug}
              accessories={[
                {
                  text: daemon.status?.warm_telemetry_ready ? "Warm telemetry ready" : "Cold start",
                },
              ]}
            />
          )}
        </List.Section>
      )}
    </List>
  );
}
