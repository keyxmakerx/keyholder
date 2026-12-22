// The zero-CLI first run in Chromium with a CDP virtual authenticator: a new, uninitialised OpenBao, set up from the
// wizard (3 unseal keys, 2 needed, one typed back), then the owner, alerts, recovery and an identity, an approved loan the agent
// reads, a shutdown that seals the vault, and an unseal from the Now page with two of the keys. Run through
// with-openbao.sh, which starts the vaults; without it this file skips.

import { test, expect } from "@playwright/test";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, statSync, createWriteStream } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import http from "node:http";

const VAULT_ADDR = process.env.KH_E2E_FRESH_VAULT_ADDR;
test.skip(!VAULT_ADDR, "needs a new, uninitialised vault: run tests/e2e/with-openbao.sh");

const PORT = 19080 + Math.floor(Math.random() * 1000);
const ORIGIN = `http://localhost:${PORT}`;
const BIN = resolve(process.env.KH_BIN || "../../target/debug/keyholder");
const DATA = mkdtempSync(join(tmpdir(), "kh-e2e-first-"));
const SECRETS = mkdtempSync(join(tmpdir(), "kh-e2e-first-secrets-"));
const LOG = join(mkdtempSync(join(tmpdir(), "kh-e2e-first-log-")), "server.log");
const ENV = {
  ...process.env,
  KEYHOLDER_ORIGIN: ORIGIN,
  KEYHOLDER_BIND: `127.0.0.1:${PORT}`,
  KEYHOLDER_DATA_DIR: DATA,
  KEYHOLDER_VAULT_ADDR: VAULT_ADDR,
  KEYHOLDER_SECRETS_DIR: SECRETS,
};
const REASON = "rotate the staging webhooks before the release";
const VALUE = "e2e-first-run-value-5d1c-88b2-e7a0";

const secrets = [VALUE];
let server;
let hook;

const cli = (args) => execFileSync(BIN, args, { env: ENV, encoding: "utf8" });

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
  throw new Error(`server did not start\n${log}`);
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

// Every file under a folder, as one string, for leak checks.
function everything(dir) {
  let out = "";
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    out += statSync(p).isDirectory() ? everything(p) : readFileSync(p).toString("latin1");
  }
  return out;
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

test("a new vault set up from the wizard, a loan, and an unseal from Now", async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await context.newPage();
  const problems = watch(page);
  const { signs } = await addAuthenticator(page);

  const code = cli(["setup-code"]).match(/Setup code: (\S+)/)[1];
  secrets.push(code);
  await page.goto(ORIGIN);
  await page.getByLabel("Setup code").fill(code);
  await page.getByRole("button", { name: "Continue" }).click();

  // Step 1: the vault. Keyholder initialises it and shows the keys once.
  await expect(page).toHaveURL(`${ORIGIN}/setup/vault`);
  await expect(page.getByRole("heading", { name: "Set up the vault" })).toBeVisible();
  await page.getByLabel("Unseal keys to make").fill("3");
  await page.getByLabel("Keys needed to unseal").fill("2");
  await page.getByRole("button", { name: "Initialise the vault" }).click();
  await expect(page.locator("#vault-status")).toHaveAttribute("data-state", "done");
  const keys = (await page.locator("#unseal-keys li").allTextContents()).map((k) => k.trim());
  expect(keys).toHaveLength(3);
  secrets.push(...keys);
  // Prove the keys are saved by typing one back; the page asks for a random one.
  await page.getByRole("link", { name: "I saved them" }).click();
  await expect(page).toHaveURL(`${ORIGIN}/setup/vault/confirm`);
  await expect(page.locator("#unseal-keys")).toHaveCount(0);
  const ask = Number(await page.locator("#share").getAttribute("data-ask"));
  await page.getByLabel(`Key ${ask}`).fill(keys[ask % 3]);
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("alert")).toContainText(`That is not key ${ask}`);
  await page.getByLabel(`Key ${ask}`).fill(keys[ask - 1]);
  await page.getByRole("button", { name: "Continue" }).click();
  // The server restarts in place with its new tokens, and the wizard goes on.
  await expect(page).toHaveURL(`${ORIGIN}/setup/owner`, { timeout: 30_000 });
  for (const t of ["vault-token", "observer-token", "snapshot-token"]) {
    expect(statSync(join(SECRETS, t)).mode & 0o777).toBe(0o600);
  }

  await page.getByLabel("Your name").fill("Sam Owner");
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await expect(page).toHaveURL(`${ORIGIN}/setup/alerts`);
  await page.getByLabel("Name", { exact: true }).fill("Test receiver");
  await page.getByLabel("URL").fill(`http://127.0.0.1:${hook.address().port}/hook`);
  await page.getByRole("button", { name: "Add channel" }).click();
  await page.getByRole("button", { name: "Send a test" }).click();
  await expect(page.getByRole("status")).toContainText("Sent a test");
  await page.getByRole("link", { name: "Continue" }).click();
  secrets.push((await page.locator("#recovery-code").textContent()).trim());
  await page.getByLabel("I printed or saved this sheet").check();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByLabel("Name").fill("Build box");
  await page.getByRole("button", { name: "Add identity" }).click();
  const token = (await page.locator("#enrollment-token").textContent()).trim();
  secrets.push(token);
  await page.getByRole("button", { name: "Finish setup" }).click();
  await expect(page.getByText("Nothing is lent right now")).toBeVisible();
  // Old wizard addresses, reopened from the browser's history, lead home instead of to a bare error.
  for (const old of ["/setup/", "/setup/finish", "/setup/alerts/test", "/setup/vault"]) {
    await page.goto(`${ORIGIN}${old}`);
    await expect(page, old).toHaveURL(`${ORIGIN}/`);
  }
  expect((await page.goto(`${ORIGIN}/no-such-page`)).status()).toBe(404);
  await page.getByRole("link", { name: "Go to Keyholder" }).click();
  await expect(page).toHaveURL(`${ORIGIN}/`);
  const ai = agent(token);

  // Open the ceiling, then approve a new key the agent asks for, and let it read the value.
  await page.getByRole("link", { name: "Identities" }).click();
  await page.getByRole("link", { name: "Build box" }).click();
  await page.getByLabel("Longest loan").fill("10");
  await page.getByLabel("Unit").selectOption("60");
  await page.getByLabel("Most uses per loan").fill("2");
  await page.getByLabel("Most open loans").fill("1");
  await page.locator('input[name="kind"][value="api_key"]').check();
  await saveCeiling(page);
  await expect.poll(async () => (await ai.get("/api/v1/whoami")).json.ceiling.new_key_kinds).toEqual(["api_key"]);
  const asked = await ai.post("/api/v1/requests/new", {
    service: "Webhooks",
    kind: "api_key",
    duration_secs: 600,
    uses: 2,
    reason: REASON,
  });
  expect(asked.status).toBe(201);
  await page.goto(`${ORIGIN}/requests/${asked.json.id}`);
  await page.getByLabel("Hosts").fill("service.example");
  await page.getByLabel("Value", { exact: true }).fill(VALUE);
  await page.getByRole("button", { name: "Approve with passkey" }).click();
  await expect(page).toHaveURL(`${ORIGIN}/`);
  await expect(page.getByRole("heading", { name: "1 key out" })).toBeVisible();
  // No route hands the value to the agent.
  const read = await ai.post("/api/v1/read", { key: "webhooks/api_key", reason: REASON });
  expect(read.status).toBe(410);
  expect(read.text).not.toContain(VALUE);

  // Shut it all down, which seals the vault, and reopen lending.
  const halt = page.getByRole("button", { name: "Shut it all down" });
  await halt.hover();
  await page.mouse.down();
  await expect(page.getByText("Lending is shut down.")).toBeVisible({ timeout: 10_000 });
  await page.mouse.up();
  await page.getByRole("button", { name: "Reopen lending with passkey" }).click();
  await expect(page.getByRole("button", { name: "Reopen lending with passkey" })).toHaveCount(0);

  // Unseal from Now with two of the three keys, one passkey tap each.
  await expect
    .poll(async () => {
      await page.reload();
      return page.locator("#unseal").count();
    }, { timeout: 20_000 })
    .toBe(1);
  await expect(page.locator("#unseal-progress")).toContainText("0 of 2");
  const before = await signs();
  await page.getByLabel("Unseal key").fill(keys[2]);
  await page.getByRole("button", { name: "Enter key with passkey" }).click();
  await expect(page.locator("#unseal-progress")).toContainText("1 of 2");
  await page.getByLabel("Unseal key").fill(keys[0]);
  await page.getByRole("button", { name: "Enter key with passkey" }).click();
  // The page reloads itself once the key is in; the form goes as soon as the vault says it is open.
  await expect(page.locator("#unseal")).toHaveCount(0, { timeout: 20_000 });
  await expect
    .poll(async () => {
      await page.reload();
      return page.locator('[data-vault="down"]').count();
    }, { timeout: 20_000 })
    .toBe(0);
  expect(await signs()).toBe(before + 2);

  expect(problems).toEqual([]);
  expect(cli(["verify"])).toContain("all links intact");
  // No key, code or token is in the log or the data folder, and no unseal key is in the secrets folder.
  const log = readFileSync(LOG, "utf8");
  for (const s of secrets) expect(log).not.toContain(s);
  const data = everything(DATA);
  for (const k of keys) expect(data).not.toContain(k);
  expect(data).not.toContain(VALUE);
  const kept = everything(SECRETS);
  for (const k of keys) expect(kept).not.toContain(k);
});
