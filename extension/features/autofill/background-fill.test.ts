import { beforeEach, describe, expect, it } from "vitest";
import { fillFromBackground, prepareFill } from "./background-fill";

const creds = { username: "u", password: "p", totp: "123456" };
const url = location.href;

beforeEach(() => {
  document.body.innerHTML = `<form><input id="u" autocomplete="username">
    <input id="p" type="password"></form><input id="other">`;
});

const $ = (sel: string) => document.querySelector(sel) as HTMLInputElement;

describe("fillFromBackground", () => {
  it("fills the login form and wants the code copied when there is no code field", () => {
    const ticket = prepareFill(document, { type: "fill-prepare", url }) ?? "";
    expect(fillFromBackground(document, { type: "fill", url, ticket, credentials: creds })).toEqual(
      {
        filled: true,
        totpWanted: true,
      },
    );
    expect([$("#u").value, $("#p").value]).toEqual(["u", "p"]);
  });

  it("puts a single field into the focused input (context menu)", () => {
    $("#other").focus();
    const msg = {
      type: "fill",
      url,
      role: "username",
      ticket: prepareFill(document, { type: "fill-prepare", url, role: "username" }) ?? "",
      credentials: { username: "u", password: null, totp: null },
    } as const;
    expect(fillFromBackground(document, msg).filled).toBe(true);
    expect($("#other").value).toBe("u");
    expect($("#p").value).toBe("");
  });

  it("requires the complete approved URL for an AI fill, including path, query and fragment", () => {
    const current = location.href;
    for (const changed of [
      `${location.origin}/another`,
      `${current}?changed`,
      `${current}#changed`,
    ]) {
      expect(
        fillFromBackground(document, {
          type: "fill",
          url: changed,
          credentials: creds,
          exactUrl: true,
        }).filled,
      ).toBe(false);
      expect($("#p").value).toBe("");
    }
    expect(
      fillFromBackground(document, {
        type: "fill",
        url: current,
        credentials: creds,
        exactUrl: true,
      }).filled,
    ).toBe(true);
    expect($("#p").value).toBe("p");
  });

  it("refuses when the page left the matched origin", () => {
    const msg = { type: "fill", url: "https://other.test/", credentials: creds } as const;
    expect(fillFromBackground(document, msg).filled).toBe(false);
    expect($("#p").value).toBe("");
  });
});

it("refuses AI credentials in an opaque document even when location reports the approved URL", () => {
  const opaque = Object.create(document) as Document;
  Object.defineProperty(opaque, "defaultView", {
    value: { location: { href: location.href, origin: location.origin }, origin: "null" },
  });
  expect(
    fillFromBackground(opaque, {
      type: "fill",
      url: location.href,
      credentials: creds,
      exactUrl: true,
    }),
  ).toEqual({ filled: false, totpWanted: false });
  expect($("#p").value).toBe("");
});

it("rejects the old route on the same origin for a normal fill", () => {
  const before = location.href;
  const ticket = prepareFill(document, { type: "fill-prepare", url: before }) ?? "";
  history.pushState({}, "", `${before}changed`);
  expect(
    fillFromBackground(document, { type: "fill", url: before, ticket, credentials: creds }).filled,
  ).toBe(false);
  history.replaceState({}, "", before);
  expect($("#p").value).toBe("");
});
