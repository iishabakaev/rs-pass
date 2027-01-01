import { Trans } from "@lingui/react/macro";
import { useQuery } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { backend } from "@/lib/backend";
import { isMobilePlatform, usePlatform } from "@/lib/platform";

function label(address: string) {
  const url = new URL(address);
  return url.pathname === "/" ? url.origin : `${url.origin}/…`;
}

/** Device management can suggest an address when the user sets up a server. */
export function ManagedServerChoice({ onChoose }: { onChoose: (url: string) => void }) {
  const mobile = isMobilePlatform(usePlatform());
  const { data: url } = useQuery({
    queryKey: ["sync", "managedServer"],
    queryFn: async () => {
      const address = await backend.syncManagedServer();
      return address ? label(address) : null;
    },
    enabled: mobile,
    staleTime: 0,
    refetchOnWindowFocus: "always",
    gcTime: 0,
  });
  if (!mobile || !url) return null;
  return (
    <Button
      type="button"
      variant="outline"
      className="h-auto max-w-full self-start whitespace-normal break-all"
      onClick={async () => {
        const address = await backend.syncManagedServer();
        if (address && label(address) === url) onChoose(address);
      }}
    >
      <Trans>Use organization server {url}</Trans>
    </Button>
  );
}
