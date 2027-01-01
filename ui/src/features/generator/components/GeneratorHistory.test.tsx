import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { TooltipProvider } from "@/components/ui/tooltip";
import { backend } from "@/lib/backend";
import { generatorHistoryCommands } from "@/lib/mock/generator";
import { createState } from "@/lib/mock/state";
import { createQueryClient } from "@/lib/query-client";
import { GeneratorHistory } from "./GeneratorHistory";
import { GeneratorPanel } from "./GeneratorPanel";

vi.mock("@/lib/backend", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/backend")>()),
  backend: {
    generatorPassword: async () => ({ value: "newer", entropy_bits: 65 }),
    generatorStrength: async () => ({ score: 2, entropy_bits: 18, capped: false }),
    generatorSetDefaults: async () => null,
    clipboardCopy: vi.fn(async () => null),
    generatorHistory: vi.fn(),
    generatorHistoryReveal: vi.fn(),
    generatorHistoryCopy: vi.fn(),
    generatorHistoryAdd: vi.fn(),
    generatorHistoryClear: vi.fn(),
  },
}));

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  vi.restoreAllMocks();
});

async function setup(values = ["old"]) {
  const copied: string[] = [];
  const client = createQueryClient();
  const store = generatorHistoryCommands({ ...createState(), unlocked: true }, async (value) => {
    copied.push(value);
    return null;
  });
  for (const value of values.toReversed()) await store.generatorHistoryAdd(value);
  vi.mocked(backend.generatorHistory).mockImplementation(store.generatorHistory);
  vi.mocked(backend.generatorHistoryAdd).mockImplementation(store.generatorHistoryAdd);
  vi.mocked(backend.generatorHistoryClear).mockImplementation(store.generatorHistoryClear);
  vi.mocked(backend.generatorHistoryReveal).mockImplementation(store.generatorHistoryReveal);
  vi.mocked(backend.generatorHistoryCopy).mockImplementation(store.generatorHistoryCopy);
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <TooltipProvider>
          <GeneratorPanel />
          <GeneratorHistory />
        </TooltipProvider>
      </QueryClientProvider>
    </I18nProvider>,
  );
  await screen.findByLabelText("Reveal value 1");
  return { copied, store, client };
}

function delayReveal() {
  let finish!: (value: string) => void;
  vi.mocked(backend.generatorHistoryReveal).mockReturnValueOnce(
    new Promise((resolve) => {
      finish = resolve;
    }),
  );
  fireEvent.click(screen.getByLabelText("Reveal value 1"));
  return () => act(async () => finish("old"));
}

it("blocks old row actions as soon as an add starts, before it is acknowledged", async () => {
  const { copied, store, client } = await setup();
  fireEvent.click(screen.getByLabelText("Reveal value 1"));
  await screen.findByText("old");
  let finish!: () => void;
  vi.mocked(backend.generatorHistoryAdd).mockImplementationOnce(async (value) => {
    await store.generatorHistoryAdd(value);
    await new Promise<void>((resolve) => {
      finish = resolve;
    });
    return null;
  });
  fireEvent.click(screen.getByText("Copy"));
  expect(backend.clipboardCopy).toHaveBeenCalledWith("newer");
  expect((await store.generatorHistory())[0]?.length).toBe(5);
  expect(JSON.stringify(client.getQueriesData({}))).not.toMatch(/old|newer/);
  expect(client.getMutationCache().getAll()).toHaveLength(0);
  const copy = screen.queryByLabelText("Copy value 1");
  if (copy) fireEvent.click(copy);
  const reveal = screen.queryByLabelText("Reveal value 1");
  if (reveal) fireEvent.click(reveal);
  expect(copied).toEqual([]);
  expect(screen.queryByText("old")).toBeNull();
  expect(backend.generatorHistoryReveal).toHaveBeenCalledTimes(1);
  await act(async () => finish());
  await screen.findByLabelText("Reveal value 2");
});

it("follows the selected id across an independent insert", async () => {
  const { copied, store } = await setup();
  await store.generatorHistoryAdd("new");
  fireEvent.click(screen.getByLabelText("Reveal value 1"));
  await screen.findByText("old");
  fireEvent.click(screen.getByLabelText("Copy value 1"));
  expect(copied).toEqual(["old"]);
});

it("blocks actions and discards pending reveals until clear is acknowledged", async () => {
  const { copied, store } = await setup();
  const finishReveal = delayReveal();
  let finishClear!: () => void;
  const pending = new Promise<null>((resolve) => {
    finishClear = () => resolve(null);
  });
  vi.mocked(backend.generatorHistoryClear).mockImplementationOnce(async () => {
    await store.generatorHistoryClear();
    return pending;
  });
  fireEvent.click(screen.getByText("Clear history"));
  const copy = screen.queryByLabelText("Copy value 1");
  if (copy) fireEvent.click(copy);
  await finishReveal();
  expect(copied).toEqual([]);
  expect(backend.generatorHistoryCopy).not.toHaveBeenCalled();
  expect(screen.queryByText("old")).toBeNull();
  expect(screen.queryByLabelText("Reveal value 1")).toBeNull();
  await act(async () => finishClear());
  await screen.findByText(/Nothing yet/);
});

it.each(["Reveal", "Copy"])("refreshes on %s after an independent clear", async (action) => {
  const { copied, store } = await setup();
  await store.generatorHistoryClear();
  await store.generatorHistoryAdd("replacement");
  fireEvent.click(screen.getByLabelText(`${action} value 1`));
  await screen.findByText(/11 characters/);
  expect(screen.queryByText("replacement")).toBeNull();
  expect(copied).toEqual([]);
});

it("masks a shifted row and copies the value shown at the new index", async () => {
  const { copied } = await setup();
  fireEvent.click(screen.getByLabelText("Reveal value 1"));
  await screen.findByText("old");
  fireEvent.click(screen.getByText("Copy"));
  await screen.findByLabelText("Reveal value 2");
  expect(screen.queryByText("old")).toBeNull();
  fireEvent.click(screen.getByLabelText("Reveal value 1"));
  await within(screen.getByRole("list")).findByText("newer");
  fireEvent.click(screen.getByLabelText("Copy value 1"));
  expect(copied).toEqual(["newer"]);
});

it.each(["blur", "hidden"])("masks visible and pending values on %s", async (event) => {
  await setup();
  const loseFocus = () => {
    if (event === "blur") fireEvent(window, new Event("blur"));
    else {
      const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true);
      fireEvent(document, new Event("visibilitychange"));
      hidden.mockRestore();
    }
  };
  fireEvent.click(screen.getByLabelText("Reveal value 1"));
  await screen.findByText("old");
  loseFocus();
  expect(screen.queryByText("old")).toBeNull();
  const finish = delayReveal();
  loseFocus();
  await finish();
  expect(screen.queryByText("old")).toBeNull();
});

it.each(["clear", "prepend", "reveal"])("discards a late response after %s", async (action) => {
  await setup(["old", "second"]);
  const finish = delayReveal();
  if (action === "reveal") {
    fireEvent.click(screen.getByLabelText("Reveal value 2"));
    await screen.findByText("second");
  } else {
    if (action === "clear") {
      fireEvent.click(screen.getByText("Clear history"));
      await screen.findByText(/Nothing yet/);
    }
    fireEvent.click(screen.getByText("Copy"));
    await screen.findByText(/5 characters/);
  }
  await finish();
  expect(screen.queryByText("old")).toBeNull();
  if (action === "reveal") expect(screen.getByText("second")).toBeTruthy();
});
