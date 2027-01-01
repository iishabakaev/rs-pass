import { queryOptions } from "@tanstack/react-query";
import { backend } from "./backend";

/** App settings; shared by features that read one value (default URL match rule, timers). */
export const settingsQuery = queryOptions({
  queryKey: ["settings"],
  queryFn: () => backend.settingsGet(),
  staleTime: Number.POSITIVE_INFINITY,
});
