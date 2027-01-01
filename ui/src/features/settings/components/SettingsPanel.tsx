import { Trans } from "@lingui/react/macro";
import { useEffect, useRef } from "react";
import { Page } from "@/components/Page";
import { useLargeLayout } from "@/lib/wide-layout";
import type { SettingsSection } from "../types/section";
import { BackToSettings } from "./BackToSettings";
import { SettingsNav } from "./SettingsNav";

interface SettingsPanelProps {
  /** Sections of this platform, composed in the route. */
  sections: SettingsSection[];
  /** The section in the URL, if offered here. */
  open?: SettingsSection;
}

/**
 * From 1024 px: section list on the left, the open section (the first by default) on the right.
 * Narrower: the list as its own screen, each section as a sub-screen with Back (phones: in the
 * top bar, composed in the route).
 */
export function SettingsPanel({ sections, open }: SettingsPanelProps) {
  const large = useLargeLayout();
  const current = open ?? (large ? sections[0] : undefined);
  const top = useRef<HTMLDivElement>(null);
  const id = current?.id;
  // Another section starts at its top, not at the previous one's scroll position.
  useEffect(() => {
    if (id) top.current?.scrollIntoView?.({ block: "nearest" });
  }, [id]);

  return (
    <Page ref={top} className="lg:max-w-4xl">
      <div className="flex items-center gap-2 max-md:hidden">
        {!large && current && <BackToSettings />}
        <h1 className="text-xl font-semibold">
          <Trans>Settings</Trans>
        </h1>
      </div>
      {large && current ? (
        <div className="grid grid-cols-[12rem_minmax(0,1fr)] items-start gap-6">
          <SettingsNav sections={sections} current={current.id} />
          <div className="flex min-w-0 flex-col gap-6">{current.content}</div>
        </div>
      ) : current ? (
        <div className="flex flex-col gap-6">{current.content}</div>
      ) : (
        <SettingsNav sections={sections} />
      )}
    </Page>
  );
}
