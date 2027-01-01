import { describe, expect, it } from "vitest";
import { markUserValue } from "@/lib/forms/user-values";
import { captureLogin, watchSubmits } from "./capture";

function form(html: string): HTMLFormElement {
  document.body.innerHTML = `<form>${html}</form>`;
  const element = document.querySelector("form") as HTMLFormElement;
  element.addEventListener("submit", (event) => event.preventDefault());
  return element;
}

describe("captureLogin", () => {
  it("takes username and password of a login form", () => {
    const f = form(`<input name="user" value=" alice "><input type="password" value="pw1">`);
    expect(captureLogin(f)).toEqual({ username: "alice", password: "pw1" });
  });

  it("takes the new password of a signup form", () => {
    const f = form(`<input autocomplete="email" value="a@b.c">
      <input type="password" autocomplete="new-password" value="fresh">
      <input type="password" value="fresh">`);
    expect(captureLogin(f)).toEqual({ username: "a@b.c", password: "fresh" });
  });

  it("ignores forms without a filled password and hidden fields", () => {
    expect(captureLogin(form(`<input name="q" value="search">`))).toBeNull();
    expect(captureLogin(form(`<input type="password" value="">`))).toBeNull();
    expect(captureLogin(form(`<input type="password" value="x" hidden>`))).toBeNull();
  });
});

const typeIn = (el: HTMLInputElement) => el.dispatchEvent(new Event("input", { bubbles: true }));
const submit = (f: HTMLFormElement) =>
  f.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));

describe("watchSubmits", () => {
  const user = () => true;

  it("reports a submit once per credentials", () => {
    const f = form(`<input value="bob"><input type="password" value="pw"><button>Sign in</button>`);
    const seen: string[] = [];
    const stop = watchSubmits(document, (c) => seen.push(`${c.username}:${c.password}`), user);
    typeIn(f.querySelector("input[type=password]") as HTMLInputElement);
    f.querySelector("button")?.click();
    submit(f);
    expect(seen).toEqual(["bob:pw"]);
    typeIn(f.querySelector("input[type=password]") as HTMLInputElement);
    submit(f);
    stop();
    expect(seen).toEqual(["bob:pw", "bob:pw"]);
  });

  it("ignores page-dispatched events (no password oracle via the prompt)", () => {
    const f = form(`<input value="bob"><input type="password"><button>Sign in</button>`);
    const pw = f.querySelector("input[type=password]") as HTMLInputElement;
    const seen: string[] = [];
    const stop = watchSubmits(document, (c) => seen.push(c.password));
    pw.value = "guess";
    typeIn(pw);
    f.querySelector("button")?.click();
    submit(f);
    stop();
    expect(seen).toEqual([]);
  });

  it("reports only the password the user entered, not one a script set after", () => {
    const f = form(`<input value="bob"><input type="password"><button>Sign in</button>`);
    const pw = f.querySelector("input[type=password]") as HTMLInputElement;
    const seen: string[] = [];
    const stop = watchSubmits(document, (c) => seen.push(c.password), user);
    pw.value = "typed";
    typeIn(pw);
    pw.value = "guess"; // script write: no input event
    submit(f);
    expect(seen).toEqual([]);
    pw.value = "typed2";
    typeIn(pw);
    submit(f);
    pw.type = "text"; // "show password" while typing
    pw.value = "typed3";
    typeIn(pw);
    pw.type = "password";
    submit(f);
    stop();
    expect(seen).toEqual(["typed2", "typed3"]);
  });

  it("reports a password rs-pass generated on the user's choice, not a page's value", () => {
    const f = form(
      `<input value="new@user"><input type="password" id="a"><input type="password" id="b">`,
    );
    const [a, b] = [...f.querySelectorAll("input[type=password]")] as HTMLInputElement[];
    const seen: string[] = [];
    const stop = watchSubmits(document, (c) => seen.push(`${c.username}:${c.password}`), user);
    for (const el of [a, b] as HTMLInputElement[]) {
      el.value = "gen-1";
      markUserValue(el, "gen-1");
    }
    submit(f);
    (b as HTMLInputElement).value = "page-set";
    submit(f);
    stop();
    expect(seen).toEqual(["new@user:gen-1"]);
  });
});
