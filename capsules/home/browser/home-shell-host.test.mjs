import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("./home-shell-host.js", import.meta.url), "utf8");
const exportSource = source
  .slice(
    source.indexOf("export function passkeyStepUpResultErrorPayload"),
    source.indexOf("function isBoundedStepUpRequest"),
  )
  .replace("export function passkeyStepUpResultErrorPayload", "function passkeyStepUpResultErrorPayload");
const passkeyStepUpResultErrorPayload = vm.runInContext(
  `${exportSource}; passkeyStepUpResultErrorPayload;`,
  vm.createContext({ Error, String }),
);

test("passkey step-up error replies keep the three-key contract", () => {
  assert.equal(passkeyStepUpResultErrorPayload(new Error("Denied")).error, "Denied");
  assert.equal(
    passkeyStepUpResultErrorPayload(
      Object.assign(new Error("https://www.w3.org/TR/webauthn-2/#sctn-op-make-cred"), {
        name: "NotAllowedError",
      }),
    ).error,
    "Passkey verification was cancelled.",
  );
  assert.equal(
    passkeyStepUpResultErrorPayload(new Error("Passkey verification was cancelled.")).error,
    "Passkey verification was cancelled.",
  );
  for (const payload of [
    passkeyStepUpResultErrorPayload(new Error("Denied")),
    passkeyStepUpResultErrorPayload(
      Object.assign(new Error("cancelled"), { name: "AbortError" }),
    ),
  ]) {
    assert.deepEqual(Object.keys(payload).sort(), ["error"]);
  }
});