import { beforeEach, describe, expect, it } from "vitest";
import {
  detectLoginFields,
  fieldsForInput,
  findNewPasswordTarget,
  newPasswordGroup,
} from "./detect";
import changePassword from "./fixtures/change-password.html?raw";
import step1 from "./fixtures/multi-step-1.html?raw";
import step2 from "./fixtures/multi-step-2.html?raw";
import signup from "./fixtures/signup.html?raw";
import singleField from "./fixtures/single-field.html?raw";

const $ = (sel: string) => document.querySelector(sel) as HTMLInputElement;
const form = (sel: string) => document.querySelector(sel) as HTMLFormElement;

beforeEach(() => {
  document.body.innerHTML = "";
});

describe("signup and change-password forms", () => {
  it("offers both new password fields of a signup form, no login fill", () => {
    document.body.innerHTML = signup;
    expect(newPasswordGroup($("#pw"))).toEqual([$("#pw"), $("#pw2")]);
    expect(fieldsForInput($("#pw"))).toBeNull();
    expect(detectLoginFields(form("#signup"))).toBeNull();
    expect(findNewPasswordTarget(document)).toEqual([$("#pw"), $("#pw2")]);
  });

  it("separates the current password from the new ones by name", () => {
    document.body.innerHTML = changePassword;
    expect(detectLoginFields(form("#change"))?.password).toBe($("#old"));
    expect(newPasswordGroup($("#new"))).toEqual([$("#new"), $("#again")]);
    expect(newPasswordGroup($("#old"))).toBeNull();
  });

  it("reads three unnamed fields as current + new + confirm", () => {
    document.body.innerHTML = `<form id="f"><input type="password" id="a">
      <input type="password" id="b"><input type="password" id="c"></form>`;
    expect(detectLoginFields(form("#f"))?.password).toBe($("#a"));
    expect(newPasswordGroup($("#c"))).toEqual([$("#b"), $("#c")]);
  });

  it("takes autocomplete=new-password over names", () => {
    document.body.innerHTML = `<form id="f"><input type="password" id="one" autocomplete="new-password"></form>`;
    expect(newPasswordGroup($("#one"))).toEqual([$("#one")]);
    expect(detectLoginFields(form("#f"))).toBeNull();
  });

  it("keeps a lone login password a login password, even labelled 'verify'", () => {
    document.body.innerHTML = `<form id="f"><input id="u"><input type="password" id="p"></form>
      <form id="g"><input type="password" id="v" aria-label="Verify your password"></form>
      <form id="h"><input type="password" id="n" name="new_password"></form>`;
    expect(newPasswordGroup($("#p"))).toBeNull();
    expect(detectLoginFields(form("#f"))?.password).toBe($("#p"));
    expect(newPasswordGroup($("#v"))).toBeNull();
    expect(detectLoginFields(form("#g"))?.password).toBe($("#v"));
    expect(newPasswordGroup($("#n"))).toEqual([$("#n")]);
  });
});

describe("multi-step sign-in", () => {
  it("finds the identifier of a username-first page, not the search box", () => {
    document.body.innerHTML = step1;
    expect(fieldsForInput($("#ident"))).toMatchObject({
      role: "username",
      fields: { password: null },
    });
    expect(fieldsForInput($("input[name=q]"))).toBeNull();
  });

  it("finds the password of the second step without a username", () => {
    document.body.innerHTML = step2;
    expect(fieldsForInput($("#pw"))).toEqual({
      role: "password",
      fields: { username: null, password: $("#pw"), totp: null },
    });
  });

  it("treats a form's single text field as username only with a next-like button", () => {
    document.body.innerHTML = singleField;
    expect(fieldsForInput($("#who"))?.role).toBe("username");
    expect(fieldsForInput($("#city"))).toBeNull();
  });

  it("knows email fields and username hints, but not newsletters", () => {
    document.body.innerHTML = `
      <form id="a"><input type="email" id="mail"></form>
      <form id="b"><input type="text" id="x" name="login_id"></form>
      <form id="c"><input type="email" id="n" name="newsletter"><button>Subscribe</button></form>`;
    expect(detectLoginFields(form("#a"))?.username).toBe($("#mail"));
    expect(detectLoginFields(form("#b"))?.username).toBe($("#x"));
    expect(detectLoginFields(form("#c"))).toBeNull();
  });
});
