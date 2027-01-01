import { Trans } from "@lingui/react/macro";
import { CopyIcon, FolderOpenIcon } from "lucide-react";
import { useId } from "react";
import { toast } from "sonner";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import type { BrowserFamily } from "@/lib/backend";
import { useExtensionFolder, useFirefoxPackage, useShowExtensionFolder } from "../api/extension";

/** The enabled browser's own build and install flow, until store builds are available. */
export function InstallExtensionSteps({ family }: { family: BrowserFamily }) {
  const id = useId();
  const firefox = family === "firefox";
  const { data: folder } = useExtensionFolder(family);
  const { data: firefoxPackage } = useFirefoxPackage(firefox);
  const show = useShowExtensionFolder(family);
  const path = (firefox ? firefoxPackage : null) ?? folder;
  return (
    <section aria-labelledby={id} className="flex flex-col gap-2 border-t pt-4 text-sm">
      <h3 id={id} className="font-medium">
        {firefox ? (
          <Trans>Install the extension in Firefox</Trans>
        ) : (
          <Trans>
            Install the extension in a Chromium browser (Chrome, Edge, Brave, Arc, Vivaldi, Yandex)
          </Trans>
        )}
      </h3>
      <ol className="list-decimal space-y-1 pl-5 text-muted-foreground">
        {firefox ? (
          firefoxPackage ? (
            <FirefoxPackageSteps />
          ) : (
            <FirefoxSteps bundled={Boolean(folder)} />
          )
        ) : (
          <ChromiumSteps bundled={Boolean(folder)} />
        )}
        <li>
          <Trans>
            Click the rs-pass icon in the toolbar → Pair, and allow here if the codes match.
          </Trans>
        </li>
      </ol>
      {firefox && !firefoxPackage && (
        <p className="text-muted-foreground">
          <Trans>
            This is a temporary installation. Load the extension again after restarting Firefox.
          </Trans>
        </p>
      )}
      {path && (
        <div className="flex flex-col gap-2">
          <p className="font-mono text-xs break-all">{path}</p>
          <div className="flex flex-wrap gap-2">
            <Button
              variant="outline"
              size="sm"
              disabled={show.isPending}
              onClick={() => show.mutate()}
            >
              <FolderOpenIcon />
              <Trans>Show folder</Trans>
            </Button>
            <CopyPathButton path={path} />
          </div>
        </div>
      )}
      <ErrorText error={show.error} />
    </section>
  );
}

function ChromiumSteps({ bundled }: { bundled: boolean }) {
  return (
    <>
      <li>
        <Trans>
          Open <code className="font-mono">chrome://extensions</code> and turn on Developer mode.
        </Trans>
      </li>
      <li>
        {bundled ? (
          <Trans>
            Load unpacked → choose this folder (in the file dialog Cmd+Shift+G pastes the path):
          </Trans>
        ) : (
          <Trans>
            Load unpacked → the folder{" "}
            <code className="font-mono">extension/.output/chrome-mv3</code> of a build from source
            (this build has none).
          </Trans>
        )}
      </li>
    </>
  );
}

function FirefoxPackageSteps() {
  return (
    <>
      <li>
        <Trans>
          Open <code className="font-mono">about:addons</code> in Firefox.
        </Trans>
      </li>
      <li>
        <Trans>
          Gear menu → Install Add-on From File… → choose the{" "}
          <code className="font-mono">rs-pass.xpi</code> file below.
        </Trans>
      </li>
      <li>
        <Trans>
          Confirm Add and allow site access when asked. The extension stays installed after
          restarting Firefox.
        </Trans>
      </li>
    </>
  );
}

function FirefoxSteps({ bundled }: { bundled: boolean }) {
  return (
    <>
      <li>
        <Trans>
          Open <code className="font-mono">about:debugging#/runtime/this-firefox</code> in Firefox.
        </Trans>
      </li>
      <li>
        {bundled ? (
          <Trans>
            Load Temporary Add-on… → choose <code className="font-mono">manifest.json</code> in this
            folder:
          </Trans>
        ) : (
          <Trans>
            Load Temporary Add-on… →{" "}
            <code className="font-mono">extension/.output/firefox-mv3/manifest.json</code> of a
            build from source (this build has none).
          </Trans>
        )}
      </li>
      <li>
        <Trans>Allow site access in Firefox when asked.</Trans>
      </li>
    </>
  );
}

/** A folder path, not a secret: the webview clipboard is fine. */
function CopyPathButton({ path }: { path: string }) {
  return (
    <Button
      variant="outline"
      size="sm"
      onClick={() => navigator.clipboard.writeText(path).then(() => toast.success(path))}
    >
      <CopyIcon />
      <Trans>Copy path</Trans>
    </Button>
  );
}
