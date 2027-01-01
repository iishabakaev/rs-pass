import assert from "node:assert/strict";
import { join } from "node:path";
import { test } from "node:test";
import { packaging } from "../../preview/tests/packaging.mjs";

const task = join(import.meta.dirname, "../ci-secrets");

function rotate(t, fail, ids = "17\n25") {
  const { cwd, stub, run, file } = packaging(t, ["mktemp", "rm"]);
  file(join(cwd, "mise-tasks/apple/env.sh"), `
    match_password() { MATCH_PASSWORD=synthetic-password; }
    RS_PASS_MATCH_REPO=fixture/certs
    ASC_KEY_ID=fixture
    ASC_ISSUER_ID=fixture
    RS_PASS_TEAM_ID=fixture
    ASC_KEY_PATH="$MISE_PROJECT_ROOT/fixture.p8"
  `);
  file(join(cwd, "fixture.p8"), "synthetic-asc");
  stub("ssh-keygen", `
    key=\${!#}
    printf 'synthetic-private' > "$key"
    printf 'synthetic-public' > "$key.pub"
  `);
  stub("gh", `
    step() {
      echo "$1" >> "$LOG"
      if [ "$1" = "$FAIL" ]; then exit 7; fi
    }
    case "$1 $2 $3" in
      "repo deploy-key list")
        test "$5" = fixture/certs
        [[ "$*" == *'select(.title == "rs-pass CI (match, read-only)")'* ]]
        printf '%s\\n' "$IDS"
        step list ;;
      "repo deploy-key add")
        test "$(<"$4")" = synthetic-public
        test "$6" = fixture/certs
        [[ "$*" != *"--allow-write"* ]]
        step add ;;
      "secret set MATCH_GIT_PRIVATE_KEY")
        value=$(</dev/stdin)
        test "$value" = synthetic-private
        step set ;;
      "repo deploy-key delete")
        test "$5" = fixture/certs
        step "delete $6" ;;
      "secret set "*) step "$3" ;;
      *) exit 8 ;;
    esac
  `);
  const result = run("bash", [task], { FAIL: fail, IDS: ids });
  assert.doesNotMatch(result.stderr, /synthetic-/);
  return result;
}

const steps = ["list", "add", "set"];
for (const [index, fail] of steps.entries()) {
  test(`match keeps every old key when ${fail} fails`, t => {
    const result = rotate(t, fail);
    assert.deepEqual(result.log, steps.slice(0, index + 1));
    assert.notEqual(result.status, 0);
    if (fail !== "list") assert.match(result.stderr, /retained/);
  });
}

test("match removes only the original IDs after saving the replacement", t => {
  const result = rotate(t, "");
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.log, [...steps, "delete 17", "delete 25", "RS_PASS_MATCH_REPO",
    "MATCH_PASSWORD", "APPLE_TEAM_ID", "ASC_KEY_ID", "ASC_ISSUER_ID", "ASC_KEY_P8"]);
});

test("first setup accepts an empty list and never deletes the new key", t => {
  const result = rotate(t, "", "");
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.log.slice(0, 3), steps);
  assert.ok(result.log.every(step => !step.startsWith("delete ")));
});

test("malformed list output stops rotation before adding a key", t => {
  const result = rotate(t, "", "17\ninvalid");
  assert.notEqual(result.status, 0);
  assert.deepEqual(result.log, ["list"]);
});
