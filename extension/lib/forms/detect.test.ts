import { beforeEach, describe, expect, it } from "vitest";
import { detectLoginFields, fieldsForInput, findFillTarget } from "./detect";

const $ = (sel: string) => document.querySelector(sel) as HTMLInputElement;

beforeEach(() => {
  document.body.innerHTML = "";
});

describe("detectLoginFields", () => {
  it("finds username before the password in a login form", () => {
    document.body.innerHTML = `
      <form id="f">
        <input type="search" name="q">
        <input type="email" id="user">
        <input type="checkbox" name="remember">
        <input type="password" id="pw">
      </form>`;
    const f = detectLoginFields($("#f") as unknown as HTMLFormElement);
    expect(f?.username).toBe($("#user"));
    expect(f?.password).toBe($("#pw"));
    expect(f?.totp).toBeNull();
  });

  it("prefers autocomplete hints and skips hidden inputs", () => {
    document.body.innerHTML = `
      <form id="f">
        <input type="text" id="login" autocomplete="username">
        <input type="text" id="other">
        <input type="password" id="hidden-pw" style="display:none">
        <input type="password" id="pw" autocomplete="current-password">
      </form>`;
    const f = detectLoginFields($("#f") as unknown as HTMLFormElement);
    expect(f?.username).toBe($("#login"));
    expect(f?.password).toBe($("#pw"));
  });

  it("offers no password or username on a signup form with two password fields", () => {
    document.body.innerHTML = `
      <form id="f">
        <input type="email" id="email">
        <input type="password" id="pw1">
        <input type="password" id="pw2">
      </form>`;
    expect(detectLoginFields($("#f") as unknown as HTMLFormElement)).toBeNull();
    expect(fieldsForInput($("#pw1"))).toBeNull();
  });

  it("targets the current password on a change-password form", () => {
    document.body.innerHTML = `
      <form id="f">
        <input type="password" id="cur" autocomplete="current-password">
        <input type="password" id="new1" autocomplete="new-password">
        <input type="password" id="new2" autocomplete="new-password">
      </form>`;
    expect(detectLoginFields($("#f") as unknown as HTMLFormElement)?.password).toBe($("#cur"));
  });

  it("detects OTP fields by autocomplete or name + numeric hints", () => {
    document.body.innerHTML = `
      <form id="a"><input id="otp1" autocomplete="one-time-code"></form>
      <form id="b"><input id="otp2" name="totp" inputmode="numeric"></form>
      <form id="c"><input id="otp3" name="verification_code" maxlength="6"></form>
      <form id="d"><input id="zip" name="postcode" maxlength="6"></form>
      <form id="e"><input id="plain" name="code"></form>
      <form id="g"><input id="otp4" type="tel" name="totpPin" pattern="[0-9 ]*" autocomplete="off"></form>
      <form id="h"><input id="otp5" name="otp" pattern="\\d*"></form>`;
    for (const [form, id] of [
      ["#a", "#otp1"],
      ["#b", "#otp2"],
      ["#c", "#otp3"],
      ["#g", "#otp4"],
      ["#h", "#otp5"],
    ]) {
      expect(detectLoginFields($(form as string) as unknown as HTMLFormElement)?.totp).toBe(
        $(id as string),
      );
    }
    expect(detectLoginFields($("#d") as unknown as HTMLFormElement)).toBeNull();
    expect(detectLoginFields($("#e") as unknown as HTMLFormElement)).toBeNull();
  });

  it("supports identifier-first pages and form-less pages", () => {
    document.body.innerHTML = `
      <div><input id="u" autocomplete="username"></div>`;
    expect(fieldsForInput($("#u"))).toMatchObject({ role: "username" });
    document.body.innerHTML = `<div><input id="u2" type="text"><input id="p2" type="password"></div>`;
    expect(fieldsForInput($("#p2"))?.fields.username).toBe($("#u2"));
  });
});

describe("findFillTarget", () => {
  it("prefers the focused form, else the first login form", () => {
    document.body.innerHTML = `
      <form><input type="text" name="newsletter"></form>
      <form id="one"><input id="u1"><input type="password" id="p1"></form>
      <form id="two"><input id="u2"><input type="password" id="p2"></form>`;
    expect(findFillTarget(document)?.password).toBe($("#p1"));
    $("#u2").focus();
    expect(findFillTarget(document)?.password).toBe($("#p2"));
  });
});
