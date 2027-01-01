import { Trans, useLingui } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import { PasswordInput } from "@/components/PasswordInput";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useJoinWithKey } from "../hooks/useJoinWithKey";
import { JoinFolderPicker } from "./JoinFolderPicker";
import { JoinServerFields } from "./JoinServerFields";

interface JoinWithKeyFormProps {
  source: "folder" | "server";
  onJoined: () => void;
}

/** Join from a synced folder or a sync server: location, master password, Secret Key. */
export function JoinWithKeyForm({ source, onJoined }: JoinWithKeyFormProps) {
  const { t } = useLingui();
  const form = useJoinWithKey(source, onJoined);
  const { password, secretKey, join } = form;

  return (
    <form className="flex flex-col gap-4" onSubmit={form.submit}>
      {source === "folder" ? (
        <JoinFolderPicker folder={form.folder} onPicked={form.setFolder} />
      ) : (
        <JoinServerFields {...form.serverFields} />
      )}
      <div className="flex flex-col gap-2">
        <Label htmlFor="join-password">{t`Master password`}</Label>
        <PasswordInput
          id="join-password"
          autoComplete="current-password"
          value={password}
          onChange={(e) => form.setPassword(e.target.value)}
        />
      </div>
      <div className="flex flex-col gap-2">
        <Label htmlFor="join-key">{t`Secret Key`}</Label>
        <Input
          id="join-key"
          autoComplete="off"
          spellCheck={false}
          className="font-mono"
          placeholder="RP1-XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX"
          value={secretKey}
          onChange={(e) => form.setSecretKey(e.target.value)}
        />
      </div>
      <ErrorText error={join.error} />
      <Button type="submit" disabled={!form.located || !password || !secretKey || join.pending}>
        {join.pending ? <Trans>Joining…</Trans> : <Trans>Join vault</Trans>}
      </Button>
    </form>
  );
}
