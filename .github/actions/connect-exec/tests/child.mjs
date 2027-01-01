// SPDX-License-Identifier: MPL-2.0

const [mode, ...args] = process.argv.slice(2);
console.log(`::fixture-child::${process.pid}`);
if (mode === "inspect") {
  console.log(
    `::fixture-result::${JSON.stringify({
      args,
      password: process.env.DB_PASSWORD,
      empty: process.env.EMPTY_VALUE,
      inherited: process.env.TEST_INHERITED,
      inputs: Object.keys(process.env).filter((key) => key.toUpperCase().startsWith("INPUT_")),
      tokens: Object.keys(process.env).filter((key) =>
        ["RS_PASS_CONNECT_TOKEN", "RS_PASS_SERVICE_TOKEN"].includes(key.toUpperCase()),
      ),
    })}`,
  );
} else if (mode === "exit") {
  process.exitCode = Number(args[0]);
} else {
  if (mode === "ignore-term") process.on("SIGTERM", () => {});
  setInterval(() => {}, 10000);
  console.log("::fixture-ready::");
}
