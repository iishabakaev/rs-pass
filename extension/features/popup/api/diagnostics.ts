import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { callDiagnostics } from "@/lib/bridge/call";
import { BridgeError } from "@/lib/bridge/native-client";

const key = ["diagnostics"] as const;

async function request(action: "read" | "clear") {
  const result = await callDiagnostics(action);
  if (!result.ok) throw new BridgeError(result.error);
  return result.result;
}

export const useDiagnostics = () =>
  useQuery({
    queryKey: key,
    queryFn: () => request("read"),
    networkMode: "always",
    retry: false,
    gcTime: 0,
    refetchOnWindowFocus: false,
  });

export function useClearDiagnostics() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: () => request("clear"),
    networkMode: "always",
    onSuccess: (snapshot) => client.setQueryData(key, snapshot),
  });
}

export const useCopyDebugInfo = () =>
  useMutation({
    mutationFn: (text: string) => navigator.clipboard.writeText(text),
    networkMode: "always",
  });
