import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { backend } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { Attachments } from "./Attachments";

vi.mock("@/lib/backend", async (load) => ({
  ...(await load<typeof import("@/lib/backend")>()),
  backend: {
    itemAttachmentAdd: vi.fn(),
    itemAttachmentRemove: vi.fn(),
    itemAttachmentSave: vi.fn(),
  },
}));

afterEach(cleanup);

it("opens a scan picker only on request and lets a viewer save the named file", async () => {
  const client = createQueryClient();
  const item = { id: "travel", kind: "id_document" as const, attachments: { "permit.pdf": 123 } };
  const content = (writable: boolean) => (
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <Attachments item={item} writable={writable} />
      </QueryClientProvider>
    </I18nProvider>
  );
  const view = render(content(true));
  vi.mocked(backend.itemAttachmentAdd).mockResolvedValue(false);
  expect(backend.itemAttachmentSave).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Attach scan" }));
  await waitFor(() => expect(backend.itemAttachmentAdd).toHaveBeenCalledWith("travel"));
  await waitFor(() =>
    expect(
      (screen.getByRole("button", { name: "Attach scan" }) as HTMLButtonElement).disabled,
    ).toBe(false),
  );
  view.rerender(content(false));
  expect(screen.queryByRole("button", { name: "Attach scan" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Remove permit.pdf" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Save permit.pdf" }));
  await waitFor(() =>
    expect(backend.itemAttachmentSave).toHaveBeenCalledWith("travel", "permit.pdf"),
  );
});
