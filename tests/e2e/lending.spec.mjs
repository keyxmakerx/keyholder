// Lending in Chromium with a CDP virtual authenticator and a real OpenBao: raise a ceiling with a passkey,
// lower it without one, approve a new-key request on the card, let the agent read it, and take it back from
// Now, add a key and replace its value, then shut it all down and reopen with a passkey. Run through with-openbao.sh, which starts the vault; without it this file skips.

import { test, expect } from "@playwright/test";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, createWriteStream } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import http from "node:http";
import { approveReading, canRead } from "./signed.mjs";

const VAULT_ADDR = process.env.KH_E2E_VAULT_ADDR;
const VAULT_TOKEN_FILE = process.env.KH_E2E_VAULT_TOKEN_FILE;
test.skip(!VAULT_ADDR || !VAULT_TOKEN_FILE, "needs a real vault: run tests/e2e/with-openbao.sh");

const PORT = 19080 + Math.floor(Math.random() * 1000);
const ORIGIN = `http://localhost:${PORT}`;
const BIN = resolve(process.env.KH_BIN || "../../target/debug/keyholder");
const DATA = mkdtempSync(join(tmpdir(), "kh-e2e-lend-"));
const LOG = join(DATA, "server.log");
const ENV = {
  ...process.env,
  KEYHOLDER_ORIGIN: ORIGIN,
  KEYHOLDER_BIND: `127.0.0.1:${PORT}`,
  KEYHOLDER_DATA_DIR: DATA,
  KEYHOLDER_VAULT_ADDR: VAULT_ADDR,
  KEYHOLDER_VAULT_TOKEN_FILE: VAULT_TOKEN_FILE,
};
const REASON = "export the uptime dashboards for the nightly backup";
const VALUE = "e2e-grafana-value-7f3a-c91e-0b2d";
const FIRST_VALUE = "e2e-forge-first-value-2c8e-41aa";
const NEW_VALUE = "e2e-forge-new-value-9b17-d3f0";

// KH_E2E_SHOTS=dir saves screenshots of each screen along the way, for review.
const SHOTS = process.env.KH_E2E_SHOTS;
async function shot(page, name) {
  if (!SHOTS) return;
  await page.screenshot({ path: join(SHOTS, `${name}-desktop.png`), fullPage: true });
  const size = page.viewportSize();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: join(SHOTS, `${name}-phone.png`), fullPage: true });
  await page.setViewportSize(size);
}

const secrets = [VALUE, FIRST_VALUE, NEW_VALUE];
let server;
let hook;

const cli = (args) => execFileSync(BIN, args, { env: ENV, encoding: "utf8" });

// A cold debug build on a busy runner can take a while; if the server exits instead, say why at once.
async function waitForServer() {
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    if (server.exitCode !== null || server.signalCode !== null) break;
    try {
      const r = await fetch(`${ORIGIN}/healthz`);
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  let log = "";
  try {
    log = readFileSync(LOG, "utf8").split("\n").slice(-30).join("\n");
  } catch {}
  const how = server.exitCode !== null ? `exited with ${server.exitCode}` : server.signalCode ? `was killed by ${server.signalCode}` : "did not answer in 30 s";
  throw new Error(`server did not start: it ${how}\n${log}`);
}

async function addAuthenticator(page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  // How many times the passkey has signed: a step-up adds one, a plain save adds none.
  const signs = async () => {
    const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
    return credentials[0].signCount;
  };
  return { signs };
}

function watch(page) {
  const problems = [];
  page.on("request", (r) => {
    if (!r.url().startsWith(ORIGIN)) problems.push(`off-origin request: ${r.url()}`);
  });
  page.on("console", (m) => {
    if (/Content Security Policy|Refused to/i.test(m.text())) problems.push(`CSP: ${m.text()}`);
  });
  page.on("pageerror", (e) => problems.push(`page error: ${e.message}`));
  return problems;
}

function agent(token) {
  const call = async (method, path, body) => {
    const r = await fetch(`${ORIGIN}${path}`, {
      method,
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await r.text();
    return { status: r.status, text, json: JSON.parse(text) };
  };
  return { get: (p) => call("GET", p), post: (p, b) => call("POST", p, b) };
}

test.beforeAll(async () => {
  const out = createWriteStream(LOG);
  server = spawn(BIN, ["serve"], { env: ENV, stdio: ["ignore", "pipe", "pipe"] });
  server.stdout.pipe(out);
  server.stderr.pipe(out);
  await waitForServer();
  hook = http.createServer((req, res) => {
    req.resume();
    req.on("end", () => res.end("ok"));
  });
  await new Promise((r) => hook.listen(0, "127.0.0.1", r));
});

test.afterAll(async () => {
  server?.kill();
  hook?.close();
});

/** Saves the ceiling and waits for the page to reload, so the next step doesn't navigate into the reload. */
async function saveCeiling(page) {
  const reloaded = page.waitForEvent("framenavigated");
  await page.getByRole("button", { name: "Save" }).click();
  await reloaded;
}

test("ceiling, approve on the card, read, take back", async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await context.newPage();
  const problems = watch(page);
  const { signs } = await addAuthenticator(page);

  // Through the wizard to one identity.
  const code = cli(["setup-code"]).match(/Setup code: (\S+)/)[1];
  secrets.push(code);
  await page.goto(ORIGIN);
  await page.getByLabel("Setup code").fill(code);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByLabel("Your name").fill("Sam Owner");
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page).toHaveURL(`${ORIGIN}/setup/alerts`);
  await page.getByLabel("Name", { exact: true }).fill("Test receiver");
  await page.getByLabel("URL").fill(`http://127.0.0.1:${hook.address().port}/hook`);
  await page.getByRole("button", { name: "Add channel" }).click();
  await page.getByRole("button", { name: "Send a test" }).click();
  await expect(page.getByRole("status")).toContainText("Sent a test");
  await page.getByRole("link", { name: "Continue" }).click();
  const recoveryCode = (await page.locator("#recovery-code").textContent()).trim();
  secrets.push(recoveryCode);
  await page.getByLabel("I printed or saved this sheet").check();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByLabel("Name").fill("Build box");
  await page.getByRole("button", { name: "Add identity" }).click();
  const token = (await page.locator("#enrollment-token").textContent()).trim();
  secrets.push(token);
  await page.getByRole("button", { name: "Finish setup" }).click();
  await expect(page.getByText("Nothing is lent right now")).toBeVisible();
  const ai = agent(token);
  const ceiling = async () => (await ai.get("/api/v1/whoami")).json.ceiling;

  // Raise the closed ceiling: that needs a passkey tap, and the terms it signs are shown.
  await page.getByRole("link", { name: "Identities" }).click();
  await page.getByRole("link", { name: "Build box" }).click();
  await shot(page, "identity");
  await page.getByLabel("Longest loan").fill("10");
  await page.getByLabel("Unit").selectOption("60");
  await page.getByLabel("Most uses per loan").fill("3");
  await page.getByLabel("Most open loans").fill("1");
  await page.locator('input[name="kind"][value="api_key"]').check();
  const before = await signs();
  await saveCeiling(page);
  await expect.poll(async () => (await ceiling()).new_key_kinds).toEqual(["api_key"]);
  expect(await signs()).toBe(before + 1);
  const raised = await ceiling();
  expect(raised.max_terms).toEqual({ duration_secs: 600, uses: 3 });
  expect(raised.new_key_kinds).toEqual(["api_key"]);

  // Lower it: saved at once, with no tap.
  await expect(page.getByLabel("Most uses per loan")).toHaveValue("3");
  await page.getByLabel("Most uses per loan").fill("2");
  await saveCeiling(page);
  await expect.poll(async () => (await ceiling()).max_terms.uses).toBe(2);
  expect(await signs()).toBe(before + 1);

  // The agent asks for a new key.
  const asked = await ai.post("/api/v1/requests/new", {
    service: "Grafana",
    kind: "api_key",
    access: "read-only",
    duration_secs: 600,
    uses: 2,
    reason: REASON,
  });
  expect(asked.status).toBe(201);

  // Now shows it; the card puts what Keyholder knows first and the agent's reason last, as its claim.
  await page.getByRole("link", { name: "Now" }).click();
  await shot(page, "now-asking");
  await page.getByRole("link", { name: /Build box asks for/ }).click();
  await expect(page).toHaveURL(`${ORIGIN}/requests/${asked.json.id}`);
  await expect(page.getByRole("heading", { name: "What you sign" })).toBeVisible();
  await expect(page.getByText("Asks for a key that does not exist yet.")).toBeVisible();
  await expect(page.locator(".kh-claim blockquote")).toHaveText(REASON);
  const factsY = (await page.getByRole("heading", { name: "What you sign" }).boundingBox()).y;
  const claimY = (await page.locator(".kh-claim").boundingBox()).y;
  const approveY = (await page.getByRole("button", { name: "Approve with passkey" }).boundingBox()).y;
  expect(claimY).toBeLessThan(approveY);
  expect(factsY).toBeLessThan(approveY);

  await shot(page, "request");
  // Approve for 5 minutes instead of 10, entering the value.
  await expect(page.locator("#t-for")).toHaveValue("10");
  await page.locator("#t-for").fill("5");
  await page.getByLabel("Hosts").fill("service.example");
  await page.getByLabel("Value", { exact: true }).fill(VALUE);
  await canRead(page, ["5", "2", "API key", "grafana/api_key", "service.example", "GET HEAD /**", "Bearer token", asked.json.id, "Build box i_"]);
  await canRead(page, [REASON, "Grafana", "read-only"], ".kh-claim");
  const signed = await approveReading(page, "#card-terms-list", () => page.getByRole("button", { name: "Approve with passkey" }).click());
  expect([signed.duration_secs, signed.uses, signed.new_key_name, signed.reason]).toEqual(["300", "2", "grafana/api_key", REASON]);
  await expect(page).toHaveURL(`${ORIGIN}/`);
  await expect(page.getByRole("heading", { name: "Out now" })).toBeVisible();
  await expect(page.locator(".kh-keytag")).toContainText("grafana/api_key");
  await expect(page.locator(".kh-keytag")).toContainText("2 of 2 uses left");
  expect(await signs()).toBe(before + 2);

  // No route hands the value to the agent, and asking spends nothing.
  const read = await ai.post("/api/v1/read", { key: "grafana/api_key", reason: REASON });
  expect(read.status).toBe(410);
  expect(read.text).not.toContain(VALUE);
  await page.reload();
  await expect(page.locator(".kh-keytag")).toContainText("2 of 2 uses left");
  await shot(page, "now-out");

  // Take it back from Now: no passkey, and the loan is gone.
  await page.reload();
  await page.getByRole("button", { name: /Take back/ }).click();
  await expect(page).toHaveURL(`${ORIGIN}/`);
  await expect(page.getByText("Nothing is lent right now")).toBeVisible();
  await expect(page.getByRole("region", { name: "Came back in the last day" })).toContainText("taken back");
  await shot(page, "now-back");
  expect(await signs()).toBe(before + 2);

  // Add a key on the Keys screen: no passkey. Then replace its value: one signature. A loan of it
  // still hands the agent nothing.
  await page.getByRole("link", { name: "Keys" }).click();
  await page.getByRole("link", { name: "Add a key" }).click();
  await page.getByLabel("Name", { exact: true }).fill("e2e/forge");
  await expect(page.getByLabel("Name of the new folder")).toBeHidden();
  await page.getByLabel("Folder", { exact: true }).selectOption({ label: "New folder" });
  await page.getByLabel("Name of the new folder").fill("Build");
  // Only the fields that fit are shown: an SSH key has nowhere it can be sent on the web.
  await page.getByLabel("Kind").selectOption("ssh_key");
  await expect(page.getByLabel("Hosts")).toBeHidden();
  await expect(page.getByLabel("Agents may ask for it")).toBeHidden();
  await page.getByLabel("Kind").selectOption("api_key");
  await expect(page.getByLabel("Agents may ask for it")).toBeChecked();
  // A decoy needs no destination and no value.
  await page.getByLabel("It is a decoy").check();
  await expect(page.getByLabel("Hosts")).toBeHidden();
  await expect(page.getByLabel("Value", { exact: true })).toBeHidden();
  await shot(page, "key-new-decoy");
  await page.getByLabel("Agents may ask for it").check();
  await expect(page.getByLabel("Username sent with it")).toBeHidden();
  await page.getByLabel("Sent as").selectOption("basic");
  await expect(page.getByLabel("Username sent with it")).toBeVisible();
  await page.getByLabel("Sent as").selectOption("bearer");
  await page.getByLabel("Hosts").fill("forge.example/api");
  await page.getByLabel("Value", { exact: true }).fill(FIRST_VALUE);
  // A mistake is named, and the value is still in the form.
  await page.getByRole("button", { name: "Add the key" }).click();
  await expect(page.locator("#error")).toContainText("forge.example/api");
  await expect(page.getByLabel("Value", { exact: true })).toHaveValue(FIRST_VALUE);
  await page.getByLabel("Hosts").fill("forge.example");
  await shot(page, "key-new");
  await page.getByRole("button", { name: "Add the key" }).click();
  await expect(page).toHaveURL(`${ORIGIN}/keys`);
  await expect(page.getByRole("region", { name: "All keys" })).toContainText("e2e/forge");
  await shot(page, "keys");
  await page.getByLabel("Find a key").fill("FORGE.example");
  await expect(page.locator("#keys li:visible")).toHaveCount(1);
  await expect(page.locator("#find-says")).toHaveText("1 of 2 keys");
  await page.getByLabel("Find a key").fill("");
  expect(await signs()).toBe(before + 2);
  await page.getByRole("link", { name: "Replace value of e2e/forge" }).click();
  await page.getByLabel("New value").fill(NEW_VALUE);
  await shot(page, "key-replace");
  await page.getByRole("button", { name: "Replace with passkey" }).click();
  await expect(page).toHaveURL(`${ORIGIN}/keys`);
  expect(await signs()).toBe(before + 3);
  // Change where it may be sent: try a request first, then one signature.
  await page.getByRole("link", { name: "Destination of e2e/forge" }).click();
  await page.getByLabel("It may", { exact: true }).fill("GET HEAD /**\nGET /find ?q\ngit-push /me/app");
  await page.getByLabel(/^It may never/).fill("GET /admin/**");
  const tryIt = async (action, url) => {
    await page.getByLabel("Action", { exact: true }).selectOption(action);
    await page.getByLabel(/^Try a request/).fill(url);
    await page.getByRole("button", { name: "Try it" }).click();
    return page.locator("#d-try-says");
  };
  await expect(await tryIt("GET", "https://forge.example/admin/users")).toHaveText("Refused by “GET /admin/**”.");
  await expect(await tryIt("git-push", "https://forge.example/me/app.git")).toHaveText("Allowed by “git-push /me/app”.");
  await expect(await tryIt("GET", "https://forge.example/find?q=a&all=1")).toHaveText(
    "Refused: “GET HEAD /**” allows the address, but not the part after the ?.",
  );
  await expect(await tryIt("GET", "https://forge.example/find?q=a")).toHaveText("Allowed by “GET /find ?q”.");
  await shot(page, "key-destination");
  await page.getByRole("button", { name: "Save with passkey" }).click();
  await expect(page).toHaveURL(`${ORIGIN}/keys`);
  expect(await signs()).toBe(before + 4);
  // Move it to another folder: one more. "No folder" is offered, because it is in one.
  await page.getByRole("link", { name: "Move e2e/forge to another folder" }).click();
  await page.getByLabel("Move it to").selectOption({ label: "No folder" });
  await expect(page.getByLabel("Name of the new folder")).toBeHidden();
  await page.getByLabel("Move it to").selectOption({ label: "New folder" });
  await page.getByLabel("Name of the new folder").fill("Forge");
  await shot(page, "key-move");
  await page.getByRole("button", { name: "Move with passkey" }).click();
  await expect(page).toHaveURL(`${ORIGIN}/keys`);
  await expect(page.locator("#keys h2")).toContainText(["Build 0 keys", "Forge 1 key"]);
  expect(await signs()).toBe(before + 5);
  // Let Build box ask for it: adding a key to its scope raises the ceiling, so one more tap.
  await page.getByRole("link", { name: "Identities" }).click();
  await page.getByRole("link", { name: "Build box" }).click();
  await page.getByLabel(/e2e\/forge/).check();
  await saveCeiling(page);
  await expect.poll(async () => (await ceiling()).scope.keys.length).toBe(1);
  expect(await signs()).toBe(before + 6);
  const forge = await ai.post("/api/v1/requests/key", { key: "e2e/forge", duration_secs: 300, uses: 1, reason: REASON });
  expect(forge.status).toBe(201);
  await page.goto(`${ORIGIN}/requests/${forge.json.id}`);
  // The card says where it goes and that it can change things.
  await expect(page.locator(".kh-signed")).toContainText("forge.example");
  await expect(page.locator(".kh-signed")).toContainText("git-push /me/app");
  await expect(page.getByText("It can change things there, not only read them.")).toBeVisible();
  await shot(page, "request-destination");
  // Before the tap, in words: all of it but the reason stands inside the corners.
  await canRead(page, ["e2e/forge", "API key", "Brokered", "forge.example", "GET HEAD /**", "git-push /me/app", "GET /admin/**", "One request, which is one vault read", forge.json.id, "Build box i_", "0 of 1 allowed", "10 min, 2 uses"]);
  await canRead(page, [REASON], ".kh-claim");
  const [boxed] = await page.locator(".kh-signed").allInnerTexts();
  const terms = await approveReading(page, "#card-terms-list", () => page.getByRole("button", { name: "Approve with passkey" }).click());
  for (const k of ["request", "identity", "key", "destination_sha256"]) expect(boxed).toContain(terms[k]);
  await expect(page).toHaveURL(`${ORIGIN}/`);
  expect(await signs()).toBe(before + 7);
  const fresh = await ai.post("/api/v1/read", { key: "e2e/forge", reason: REASON });
  expect(fresh.status).toBe(410);
  expect(fresh.text).not.toContain(NEW_VALUE);
  // Nothing used the loan, so it is still out; give it back before the next request.
  const forgeLoan = (await ai.get(`/api/v1/requests/${forge.json.id}`)).json.loan.id;
  const back = await ai.post(`/api/v1/loans/${forgeLoan}/return`, {});
  expect(back.status).toBe(200);

  // A second request, declined from its card with no passkey.
  const again = await ai.post("/api/v1/requests/new", {
    service: "Grafana",
    kind: "api_key",
    duration_secs: 60,
    uses: 1,
    reason: REASON,
  });
  expect(again.status, again.text).toBe(201);
  await page.reload();
  await page.getByRole("link", { name: /Build box asks for/ }).click();
  await page.getByText("Add a note if you decline").click();
  await page.getByLabel("A note for the agent (optional)").fill("Not tonight.");
  await page.getByRole("button", { name: "Decline", exact: true }).click();
  await expect(page).toHaveURL(`${ORIGIN}/`);
  const declined = await ai.get(`/api/v1/requests/${again.json.id}`);
  expect(declined.json.state).toBe("declined");

  // Pause this one AI from its page: no passkey. Its loan and its waiting request are gone; the vault stays open.
  const held = await ai.post("/api/v1/requests/key", { key: "e2e/forge", duration_secs: 300, uses: 1, reason: REASON });
  expect(held.status, held.text).toBe(201);
  await page.getByRole("link", { name: "Identities" }).click();
  await shot(page, "identities");
  await page.getByRole("link", { name: "Build box" }).click();
  await page.getByRole("button", { name: "Pause Build box" }).click();
  await expect(page.locator(".kh-status")).toHaveText("Paused: by the owner");
  await shot(page, "identity-paused");
  expect(await signs()).toBe(before + 7);
  expect((await ai.get(`/api/v1/requests/${held.json.id}`)).json.state).toBe("expired");
  expect((await ai.get("/api/v1/whoami")).json.lending.open).toBe(true);
  expect((await ai.post("/api/v1/requests/new", { service: "Grafana", kind: "api_key", duration_secs: 60, uses: 1, reason: REASON })).text).toContain("identity_paused");
  await approveReading(page, "#resume-terms-list", () => page.getByRole("button", { name: "Resume with passkey" }).click());
  await expect(page.locator(".kh-status")).toHaveText("Working");
  expect(await signs()).toBe(before + 8);

  // Shut it all down: hold the button for two seconds. No passkey.
  const halt = page.getByRole("button", { name: "Shut it all down" });
  await halt.hover();
  await page.mouse.down();
  await expect(page.getByText("Lending is shut down.")).toBeVisible({ timeout: 10_000 });
  await page.mouse.up();
  expect(await signs()).toBe(before + 8);
  expect((await ai.get("/api/v1/whoami")).json.lending.open).toBe(false);
  await shot(page, "now-shut-down");

  // Reopen lending: one passkey signature.
  await page.getByRole("button", { name: "Reopen lending with passkey" }).click();
  await expect(page.getByRole("button", { name: "Reopen lending with passkey" })).toHaveCount(0);
  expect(await signs()).toBe(before + 9);
  // The vault stays sealed until its operator unseals it, and the vault's own banner says so.
  await expect
    .poll(async () => {
      await page.reload();
      return page.locator('[data-vault="down"]').count();
    }, { timeout: 20_000 })
    .toBe(1);

  // The identity stays paused until it is resumed, with one more signature.
  await page.getByRole("link", { name: "Identities" }).click();
  await page.getByRole("link", { name: "Build box" }).click();
  await page.getByRole("button", { name: "Resume with passkey" }).click();
  await expect(page.getByRole("button", { name: "Resume with passkey" })).toHaveCount(0);
  await expect(page.locator(".kh-status")).toHaveText("Working");
  expect(await signs()).toBe(before + 10);

  expect(problems).toEqual([]);
  const verify = cli(["verify"]);
  expect(verify).toContain("all links intact");
  const log = readFileSync(LOG, "utf8");
  for (const s of secrets) expect(log).not.toContain(s);
});
