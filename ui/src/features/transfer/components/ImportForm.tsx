import { Trans, useLingui } from "@lingui/react/macro";
import { KeyRoundIcon } from "lucide-react";
import { useState } from "react";
import { PasswordInput } from "@/components/PasswordInput";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import type { ImportFile, ImportFormat } from "@/lib/backend";
import type { useImport } from "../hooks/useImport";
import { IMPORT_FORMATS, passwordNeed } from "../types/formats";
import { ImportPreviewView } from "./ImportPreviewView";

interface ImportFormProps {
  flow: ReturnType<typeof useImport>;
  file: ImportFile;
}

export function ImportForm({ flow, file }: ImportFormProps) {
  const [password, setPassword] = useState("");
  const need = flow.format ? passwordNeed(flow.format) : "none";
  const fileName = file.file_name;
  const ready = flow.format !== null && (need !== "required" || password !== "");

  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={async (e) => {
        e.preventDefault();
        const filePassword = need === "none" ? null : password;
        if (!flow.preview) await flow.check(filePassword);
        else if (await flow.start(filePassword)) setPassword("");
      }}
    >
      {flow.received ? (
        <p className="text-sm">
          <Trans>Credentials from another app</Trans>
        </p>
      ) : (
        <>
          <p className="text-sm">
            <Trans>File: {fileName}</Trans>
          </p>
          <FormatSelect format={flow.format} onChange={flow.setFormat} />
        </>
      )}
      {flow.format === "keepass" && (
        <KeyfileChoice keyfile={flow.keyfile} onPick={flow.pickKeyfile} />
      )}
      {need !== "none" && (
        <FilePasswordField
          optional={need === "optional"}
          value={password}
          onChange={(value) => {
            setPassword(value);
            if (flow.preview) flow.setFormat(flow.format);
          }}
        />
      )}
      {flow.preview && (
        <ImportPreviewView
          preview={flow.preview}
          received={flow.received}
          skipDuplicates={flow.skipDuplicates}
          onSkipDuplicates={flow.setSkipDuplicates}
        />
      )}
      <Button type="submit" className="self-start" disabled={!ready || flow.pending}>
        {flow.preview ? <Trans>Import</Trans> : <Trans>Preview</Trans>}
      </Button>
    </form>
  );
}

function FormatSelect({
  format,
  onChange,
}: {
  format: ImportFormat | null;
  onChange: (format: ImportFormat | null) => void;
}) {
  const { t, i18n } = useLingui();
  const options = Object.entries(IMPORT_FORMATS).map(([value, label]) => ({
    value: value as ImportFormat,
    label: i18n._(label),
  }));
  return (
    <div className="flex flex-col gap-2">
      <Label id="import-format">
        <Trans>Format</Trans>
      </Label>
      <Select
        items={options}
        value={format}
        onValueChange={(v) => onChange(v as ImportFormat | null)}
      >
        <SelectTrigger aria-labelledby="import-format" className="w-full max-w-sm">
          <SelectValue placeholder={t`Unknown format — choose one`} />
        </SelectTrigger>
        <SelectContent>
          {options.map((o) => (
            <SelectItem key={o.value} value={o.value}>
              {o.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}

function KeyfileChoice({ keyfile, onPick }: { keyfile: string | null; onPick: () => void }) {
  const { t } = useLingui();
  return (
    <div className="flex items-center gap-3 text-sm">
      <Button type="button" variant="outline" onClick={onPick}>
        <KeyRoundIcon />
        <Trans>Key file…</Trans>
      </Button>
      {keyfile ?? <span className="text-muted-foreground">{t`No key file`}</span>}
    </div>
  );
}

function FilePasswordField({
  optional,
  value,
  onChange,
}: {
  optional: boolean;
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <div className="flex flex-col gap-2">
      <Label htmlFor="import-password">
        <Trans>File password</Trans>
      </Label>
      <PasswordInput
        id="import-password"
        autoComplete="off"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="w-64"
      />
      {optional && (
        <p className="text-xs text-muted-foreground">
          <Trans>Leave empty if the database opens with a key file only.</Trans>
        </p>
      )}
    </div>
  );
}
