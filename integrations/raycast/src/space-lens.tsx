import { Action, ActionPanel, Icon, LaunchProps, List, Toast, showToast } from "@raycast/api";
import { homedir } from "node:os";
import { useEffect, useState } from "react";
import { AnalyzeOutput, formatBytes, runBroomieJson } from "./broomie";

export default function SpaceLensCommand(props: LaunchProps<{ arguments: { path?: string } }>) {
  const targetPath = props.arguments.path?.trim() || homedir();
  const [data, setData] = useState<AnalyzeOutput | null>(null);
  const [isLoading, setIsLoading] = useState(true);

  async function scan(dir: string) {
    setIsLoading(true);
    try {
      const out = await runBroomieJson<AnalyzeOutput>(["analyze", dir, "--top", "25"]);
      setData(out);
    } catch (err) {
      await showToast({
        style: Toast.Style.Failure,
        title: "Space Lens scan failed",
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setIsLoading(false);
    }
  }

  useEffect(() => {
    void scan(targetPath);
  }, [targetPath]);

  return (
    <List isLoading={isLoading} navigationTitle={`Space Lens — ${data?.root ?? targetPath}`}>
      {data && (
        <>
          <List.Section title="Largest Subdirectories" subtitle={formatBytes(data.disk_tree.size_bytes)}>
            {data.disk_tree.children.slice(0, 25).map((node) => (
              <List.Item
                key={node.path}
                title={node.name}
                subtitle={node.path}
                icon={node.is_dir ? Icon.Folder : Icon.Document}
                accessories={[
                  { text: formatBytes(node.size_bytes) },
                  { text: `${node.file_count} files` },
                ]}
                actions={
                  <ActionPanel>
                    {node.is_dir && (
                      <Action title="Drill Into Folder" icon={Icon.ArrowRight} onAction={() => scan(node.path)} />
                    )}
                    <Action.ShowInFinder path={node.path} />
                    <Action.CopyToClipboard title="Copy Path" content={node.path} />
                  </ActionPanel>
                }
              />
            ))}
          </List.Section>
          <List.Section title="Top Large Files">
            {data.large_files.slice(0, 15).map((file) => (
              <List.Item
                key={file.path}
                title={file.path.split("/").pop() ?? file.path}
                subtitle={file.path}
                icon={Icon.Document}
                accessories={[{ text: formatBytes(file.size_bytes) }]}
                actions={
                  <ActionPanel>
                    <Action.ShowInFinder path={file.path} />
                    <Action.CopyToClipboard title="Copy Path" content={file.path} />
                  </ActionPanel>
                }
              />
            ))}
          </List.Section>
        </>
      )}
    </List>
  );
}
