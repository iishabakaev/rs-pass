import { Trans } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import { BackendError, type SyncDeviceError, type SyncTransportError } from "@/lib/backend";

/** Refused logs keep their device and diagnostic code even when the rest of a round succeeds. */
export function DeviceLogErrors({
  errors,
  transports = [],
}: {
  errors: SyncDeviceError[];
  transports?: SyncTransportError[];
}) {
  return (
    <>
      {transports.map(({ transport, error }) => (
        <div key={transport} className="text-sm">
          {transport === "folder" ? (
            <Trans>Folder</Trans>
          ) : transport === "server" ? (
            <Trans>Server</Trans>
          ) : (
            <Trans>Direct</Trans>
          )}
          <ErrorText error={new BackendError(error.code, error.diagnostic)} />
        </div>
      ))}
      {errors.map(({ device, error }) => (
        <div key={device} className="text-sm">
          <Trans>Device: {device}</Trans>
          <ErrorText
            error={new BackendError(error.code, error.diagnostic)}
            message={<Trans>This device's log could not sync.</Trans>}
          />
        </div>
      ))}
    </>
  );
}
