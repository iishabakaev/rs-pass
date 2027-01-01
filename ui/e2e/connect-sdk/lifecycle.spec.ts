// SPDX-License-Identifier: MPL-2.0

import { expect, TOKEN, test } from "./fixture";

test("cancellation before I/O and during headers/body discards reasons despite stopped abort listeners", async ({
  page,
  connect,
}) => {
  connect.respond((request, response) => {
    if (request.url?.endsWith("/body")) {
      response.writeHead(200);
      response.write('{"value":"');
    }
  });
  const before = await page.evaluate(
    async ({ token }) => {
      const { Client } = await import(`${location.origin}/sdk/javascript/browser.mjs`);
      const client = new Client(location.origin, token, { allowHTTP: true });
      const controller = new AbortController();
      controller.abort("private-cancellation-reason");
      try {
        await client.read("v", "i", "before", { signal: controller.signal });
        return { name: "unexpected success" };
      } catch (caught) {
        const error = caught as Error & { cause?: unknown };
        return { name: error.name, cause: error.cause, message: error.message };
      } finally {
        client.close();
      }
    },
    { token: TOKEN },
  );
  expect(before).toMatchObject({ name: "CancelledError", cause: undefined });
  expect(JSON.stringify(before)).not.toContain("private-cancellation-reason");
  expect(connect.requests).toHaveLength(0);
  for (const kind of ["headers", "body"]) {
    const pending = page.evaluate(
      async ({ token, kind }) => {
        const { Client } = await import(`${location.origin}/sdk/javascript/browser.mjs`);
        const client = new Client(location.origin, token, { allowHTTP: true, timeoutMs: 5000 });
        const controller = new AbortController();
        controller.signal.addEventListener("abort", (event) => event.stopImmediatePropagation());
        const state = globalThis as typeof globalThis & { abortFixture?: () => void };
        state.abortFixture = () => controller.abort({ secret: "private-cancellation-reason" });
        try {
          await client.read("v", "i", kind, { signal: controller.signal });
          return { name: "unexpected success" };
        } catch (caught) {
          const error = caught as Error & { cause?: unknown };
          return { name: error.name, cause: error.cause, message: error.message };
        } finally {
          client.close();
          delete state.abortFixture;
        }
      },
      { token: TOKEN, kind },
    );
    await expect
      .poll(() => connect.requests.some((request) => request.path.endsWith(`/${kind}`)))
      .toBe(true);
    await page.evaluate(() => {
      (globalThis as typeof globalThis & { abortFixture: () => void }).abortFixture();
    });
    const result = await pending;
    expect(result).toMatchObject({ name: "CancelledError", cause: undefined });
    expect(JSON.stringify(result)).not.toContain("private-cancellation-reason");
  }
  expect(connect.requests).toHaveLength(2);
});

test("one timer covers stalled headers, stalled bodies and continuously progressing bodies", async ({
  page,
  connect,
}) => {
  connect.respond((request, response) => {
    const kind = request.url?.split("/").at(-1);
    if (kind !== "headers") {
      response.writeHead(200);
      response.write('{"value":"');
    }
    if (kind === "progress") {
      const timer = setInterval(() => response.write("x"), 5);
      response.once("close", () => clearInterval(timer));
    }
  });
  const results = await page.evaluate(
    async ({ token }) => {
      const { Client } = await import(`${location.origin}/sdk/javascript/browser.mjs`);
      const client = new Client(location.origin, token, { allowHTTP: true, timeoutMs: 100 });
      const names = [];
      try {
        for (const kind of ["headers", "body", "progress"]) {
          try {
            await client.read("v", "i", kind);
            names.push("unexpected success");
          } catch (error) {
            names.push((error as Error).name);
          }
        }
      } finally {
        client.close();
      }
      return names;
    },
    { token: TOKEN },
  );
  expect(results).toEqual(["TimeoutError", "TimeoutError", "TimeoutError"]);
  expect(connect.requests).toHaveLength(3);
});

test("concurrent admitted reads finish after idempotent close while new reads fail", async ({
  page,
  connect,
}) => {
  const responses: Array<() => void> = [];
  connect.respond((request, response) => {
    const value = request.url?.split("/").at(-1);
    responses.push(() => response.end(JSON.stringify({ value })));
  });
  const pending = page.evaluate(
    async ({ token }) => {
      const { Client } = await import(`${location.origin}/sdk/javascript/browser.mjs`);
      const client = new Client(location.origin, token, { allowHTTP: true });
      const first = client.read("v", "i", "first");
      const second = client.read("v", "i", "second");
      client.close();
      client.close();
      let closed = "unexpected success";
      try {
        await client.read("v", "i", "third");
      } catch (error) {
        closed = (error as Error).name;
      }
      return { values: await Promise.all([first, second]), closed };
    },
    { token: TOKEN },
  );
  await expect.poll(() => responses.length).toBe(2);
  for (const respond of responses) respond();
  expect(await pending).toEqual({ values: ["first", "second"], closed: "ClosedError" });
  expect(connect.requests).toHaveLength(2);
});

test("worker runtimes cannot construct a browser-window client", async ({ page, connect }) => {
  const result = await page.evaluate(
    async ({ token }) => {
      const source = `import { Client } from ${JSON.stringify(`${location.origin}/sdk/javascript/browser.mjs`)};
      try { new Client(${JSON.stringify(location.origin)}, ${JSON.stringify(token)}, {allowHTTP: true}); postMessage("unexpected success"); }
      catch (error) { postMessage(error.name); }`;
      const blobURL = URL.createObjectURL(new Blob([source], { type: "text/javascript" }));
      const worker = new Worker(blobURL, { type: "module" });
      try {
        return await new Promise<string>((resolve, reject) => {
          worker.onmessage = (event) => resolve(event.data);
          worker.onerror = () => reject(new Error("worker fixture failed"));
        });
      } finally {
        worker.terminate();
        URL.revokeObjectURL(blobURL);
      }
    },
    { token: TOKEN },
  );
  expect(result).toBe("ConfigurationError");
  expect(connect.requests).toHaveLength(0);
});

test("sandboxed windows with opaque origins refuse the document URL's origin before secret I/O", async ({
  page,
  connect,
}) => {
  const navigation = page.waitForEvent(
    "framenavigated",
    (frame) => frame.url() === `${connect.origin}/opaque-window`,
  );
  await page.evaluate((origin) => {
    const frame = document.createElement("iframe");
    frame.sandbox.add("allow-scripts");
    frame.src = `${origin}/opaque-window`;
    document.body.append(frame);
  }, connect.origin);
  const frame = await navigation;
  const result = await frame.evaluate(
    async ({ token }) => {
      const { Client } = await import(`${location.origin}/sdk/javascript/browser.mjs`);
      const origins = { windowOrigin: globalThis.origin, locationOrigin: location.origin };
      try {
        const client = new Client(location.origin, token, { allowHTTP: true });
        client.close();
        return { ...origins, name: "unexpected success" };
      } catch (error) {
        return { ...origins, name: (error as Error).name };
      }
    },
    { token: TOKEN },
  );
  expect(result).toEqual({
    windowOrigin: "null",
    locationOrigin: connect.origin,
    name: "ConfigurationError",
  });
  expect(connect.requests).toHaveLength(0);
});
