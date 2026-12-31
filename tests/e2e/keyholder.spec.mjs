// The whole first run in Chromium with a CDP virtual authenticator: setup code, owner passkey, alerts with a
// real test delivery, recovery sheet, an AI identity, logout and passkey login, a step-up, the recovery CLI,
// and `keyholder verify`. Afterwards the server log is checked for every secret the run produced.

import { test, expect } from "@playwright/test";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, writeFileSync, createWriteStream } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import http from "node:http";
import { notesOnly } from "./vault.mjs";

const PORT = 18080 + Math.floor(Math.random() * 1000);
const ORIGIN = `http://localhost:${PORT}`;
const BIN = resolve(process.env.KH_BIN || "../../target/debug/keyholder");
const DATA = mkdtempSync(join(tmpdir(), "kh-e2e-"));
const LOG = join(DATA, "server.log");
// The server needs a vault to start. Nothing here lends, so one that only keeps Keyholder's note is enough: lending
// stays halted as vault_unreachable. The token file lives outside the data directory, as it must.
const vault = await notesOnly();
const VAULT_DIR = mkdtempSync(join(tmpdir(), "kh-e2e-vault-"));
const VAULT_TOKEN = join(VAULT_DIR, "token");
writeFileSync(VAULT_TOKEN, "e2e-unused-vault-token\n", { mode: 0o600 });
const ENV = {
  ...process.env,
  KEYHOLDER_ORIGIN: ORIGIN,
  KEYHOLDER_BIND: `127.0.0.1:${PORT}`,
  KEYHOLDER_DATA_DIR: DATA,
  KEYHOLDER_VAULT_ADDR: vault.addr,
  KEYHOLDER_VAULT_TOKEN_FILE: VAULT_TOKEN,
};

const secrets = [];
let server;
let hook;
const delivered = [];

const cli = (args, input) => execFileSync(BIN, args, { env: ENV, input, encoding: "utf8" });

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
  return { cdp, authenticatorId };
}

// Every request the page makes must stay on Keyholder's own origin, and the CSP must never fire.
function watch(page) {
  const problems = [];
  page.on("request", (r) => {
    if (!r.url().startsWith(ORIGIN)) problems.push(`off-origin request: ${r.url()}`);
  });
  page.on("console", (m) => {
    if (/Content Security Policy|Refused to/i.test(m.text())) problems.push(`CSP: ${m.text()}`);
  });
  return problems;
}

test.beforeAll(async () => {
  const out = createWriteStream(LOG);
  server = spawn(BIN, ["serve"], { env: ENV, stdio: ["ignore", "pipe", "pipe"] });
  server.stdout.pipe(out);
  server.stderr.pipe(out);
  await waitForServer();
  hook = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      delivered.push({ url: req.url, body });
      res.end("ok");
    });
  });
  await new Promise((r) => hook.listen(0, "127.0.0.1", r));
});

test.afterAll(async () => {
  server?.kill();
  hook?.close();
  vault.close();
});

test("first run, login, step-up and recovery", async ({ browser }) => {
  const context = await browser.newContext();
  const page = await context.newPage();
  const problems = watch(page);
  await addAuthenticator(page);

  // The setup code page; a wrong code is refused.
  await page.goto(ORIGIN);
  await expect(page).toHaveURL(`${ORIGIN}/setup`);
  await expect(page.getByRole("heading", { name: "Set up Keyholder" })).toBeVisible();
  await page.getByLabel("Setup code").fill("AAAA-BBBB-CCCC-DDDD");
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("alert")).toContainText("no live setup code");

  const code = cli(["setup-code"]).match(/Setup code: (\S+)/)[1];
  secrets.push(code);
  await page.getByLabel("Setup code").fill(code);
  await page.getByRole("button", { name: "Continue" }).click();

  // Step 1: the owner, with a discoverable passkey and user verification.
  await expect(page).toHaveURL(`${ORIGIN}/setup/owner`);
  await page.getByLabel("Your name").fill("Sam Owner");
  await page.getByRole("button", { name: "Create a passkey" }).click();

  // Step 4: an alert channel, with a test that really arrives.
  await expect(page).toHaveURL(`${ORIGIN}/setup/alerts`);
  await expect(page.getByRole("button", { name: "Continue" })).toBeDisabled();
  await expect(page.getByRole("link", { name: "Continue" })).toHaveCount(0);
  const hookPath = "/hook/super-secret-webhook-token";
  secrets.push("super-secret-webhook-token");
  await page.getByLabel("Name", { exact: true }).fill("Test receiver");
  await page.getByLabel("URL").fill(`http://127.0.0.1:${hook.address().port}${hookPath}`);
  await page.getByRole("button", { name: "Add channel" }).click();
  await expect(page.getByText("super-secret-webhook-token")).toHaveCount(0);
  await page.getByRole("button", { name: "Send a test" }).click();
  await expect(page.getByRole("status")).toContainText("Sent a test");
  expect(delivered.some((d) => d.url === hookPath && d.body.includes("Keyholder test alert"))).toBe(true);
  await page.getByRole("link", { name: "Continue" }).click();

  // Step 5: the recovery sheet.
  await expect(page).toHaveURL(`${ORIGIN}/setup/recovery`);
  const recoveryCode = (await page.locator("#recovery-code").textContent()).trim();
  expect(recoveryCode).toMatch(/^([0-9A-Z]{4}-){5}[0-9A-Z]{4}$/);
  secrets.push(recoveryCode);
  await page.getByLabel("I printed or saved this sheet").check();
  await page.getByRole("button", { name: "Continue" }).click();

  // Step 6: an AI identity, whose token is shown once.
  await expect(page).toHaveURL(`${ORIGIN}/setup/identity`);
  await page.getByLabel("Name").fill("CI bot");
  await page.getByRole("button", { name: "Add identity" }).click();
  const token = (await page.locator("#enrollment-token").textContent()).trim();
  expect(token).toMatch(/^kh_/);
  secrets.push(token);
  await page.getByRole("button", { name: "Finish setup" }).click();
  await expect(page.locator("#counts")).toBeVisible();

  // Alerts work, so Now has nothing to say about them.
  await expect(page.locator("#alerts-broken")).toHaveCount(0);

  // On a phone, the menu along the bottom keeps the last pages and Log out behind More, and nothing sticks out.
  const size = page.viewportSize();
  await page.setViewportSize({ width: 360, height: 740 });
  await expect(page.getByRole("link", { name: "Requests" })).toBeInViewport();
  await expect(page.getByRole("link", { name: "Settings" })).toBeHidden();
  await page.getByRole("button", { name: "More" }).click();
  await expect(page.getByRole("button", { name: "Log out" })).toBeInViewport();
  await page.getByRole("link", { name: "Settings" }).click();
  await expect(page.getByRole("heading", { name: "Settings", level: 1 })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.getByRole("link", { name: "Now" }).click();
  await expect(page.locator("#counts")).toBeVisible();
  if (size) await page.setViewportSize(size);

  // Log out, and back in with the passkey and no username.
  await page.getByRole("button", { name: "Log out" }).click();
  await expect(page).toHaveURL(`${ORIGIN}/login`);
  await page.getByRole("button", { name: "Log in with a passkey" }).click();
  await expect(page.locator("#counts")).toBeVisible();

  // An identity added after setup, and a token for it: issued with a tap, shown once, then revoked.
  await page.getByRole("link", { name: "Identities" }).click();
  await page.getByLabel("New identity's name").fill("Build bot");
  await page.getByRole("button", { name: "Add identity" }).click();
  await expect(page.getByRole("heading", { name: "Build bot", exact: true })).toBeVisible();
  await page.getByLabel("Works only from this address").fill("192.0.2.7");
  await page.getByRole("button", { name: "Issue token with passkey" }).click();
  await expect(page.locator("#enrollment-token")).toHaveText(/^kh_[\w-]{43}$/);
  secrets.push((await page.locator("#enrollment-token").textContent()).trim());
  await page.reload();
  await expect(page.locator("#token")).toContainText("192.0.2.7");
  await expect(page.locator("#enrollment-token")).toHaveText("");
  if (process.env.KH_E2E_SHOTS) await page.screenshot({ path: `${process.env.KH_E2E_SHOTS}/identity-token.png`, fullPage: true });
  await page.getByRole("button", { name: "Revoke token" }).click();
  await expect(page.getByRole("button", { name: "Issue token with passkey" })).toBeVisible();

  // A step-up: the exact terms are shown, and a fresh tap replaces the recovery code.
  await page.getByRole("link", { name: "Settings" }).click();
  await page.getByRole("button", { name: "Make a new recovery code" }).click();
  await expect(page.locator("#terms")).toContainText("recovery.rotate");
  await expect(page.locator("#new-recovery-code")).toContainText("New recovery code");
  const rotated = (await page.locator("#new-recovery-code").textContent()).match(/New recovery code: (\S+)/)[1];
  secrets.push(rotated);
  await expect(page.locator("#terms-list")).toContainText("Sam Owner");

  // Alert channels stay in Settings after setup. The signed terms name the server, never the URL.
  await page.getByLabel("Channel name").fill("Second receiver");
  secrets.push("second-webhook-token");
  await page.locator("#ch-url").fill(`http://127.0.0.1:${hook.address().port}/hook/second-webhook-token`);
  await page.getByRole("button", { name: "Add channel with passkey" }).click();
  await expect(page.locator("#channels")).toContainText("Second receiver");
  await expect(page.getByText("second-webhook-token")).toHaveCount(0);
  await expect.poll(() => delivered.filter((d) => d.body.includes("alert channel added")).length).toBe(2);
  await page.getByRole("button", { name: "Send a test to Second receiver" }).click();
  await expect(page.locator("#channels li", { hasText: "Second receiver" })).toContainText("arrived");
  // One channel can get only the important alerts. The signed terms say so.
  await page.getByRole("button", { name: "Send only important ones to Second receiver" }).click();
  await expect(page.locator("#channels li", { hasText: "Second receiver" })).toContainText("Gets important alerts only");
  await expect.poll(() => delivered.filter((d) => d.body.includes("now gets only important alerts")).length).toBe(2);
  if (process.env.KH_E2E_SHOTS) await page.screenshot({ path: `${process.env.KH_E2E_SHOTS}/settings-alerts.png`, fullPage: true });
  await page.getByRole("button", { name: "Remove Second receiver" }).click();
  await expect(page.locator("#channels")).not.toContainText("Second receiver");

  // The old recovery code no longer works; the new one does, once, from inside the container.
  expect(() => cli(["recover"], `${recoveryCode}\n`)).toThrow();
  const out = cli(["recover"], `${rotated}\n`);
  const link = out.match(/(http:\/\/\S+\/recover\/\S+)/)[1];
  secrets.push(link.split("/recover/")[1]);
  expect(() => cli(["recover"], `${rotated}\n`)).toThrow();

  // Recovery in a fresh browser with a new authenticator, as if every old passkey were lost.
  const lost = await browser.newContext();
  const page2 = await lost.newPage();
  const problems2 = watch(page2);
  await addAuthenticator(page2);
  await page2.goto(link);
  await page2.getByRole("button", { name: "Create a new passkey" }).click();
  await expect(page2).toHaveURL(`${ORIGIN}/settings`);
  await expect(page2.locator("#passkeys")).toContainText("Added by recovery");
  // The passkey from before is named, the old browser is logged out, and removing the passkey clears the notice.
  await expect(page2.locator("#before-recovery")).toContainText("First passkey");
  if (process.env.KH_E2E_SHOTS) await page2.screenshot({ path: `${process.env.KH_E2E_SHOTS}/settings-recovered.png`, fullPage: true });
  await page.goto(`${ORIGIN}/settings`);
  await expect(page).toHaveURL(`${ORIGIN}/login`);
  await page2.getByRole("button", { name: "Remove First passkey" }).click();
  await expect(page2.locator("#before-recovery")).toHaveCount(0);
  await page2.getByRole("button", { name: "Log out everywhere" }).click();
  await expect(page2).toHaveURL(`${ORIGIN}/login`);
  // The link worked once.
  await page2.goto(link);
  await expect(page2.getByRole("alert")).toContainText("used or has expired");
  expect(delivered.some((d) => d.body.includes("passkey added through recovery"))).toBe(true);

  expect(problems).toEqual([]);
  expect(problems2).toEqual([]);

  // The chain is intact and the step-up signature re-verifies from the database alone.
  const verify = cli(["verify"]);
  expect(verify).toContain("all links intact");
  expect(verify).toContain("Step-ups: 6 checked, 0 failed.");

  // Nothing secret reached the server log.
  const log = readFileSync(LOG, "utf8");
  expect(log.length).toBeGreaterThan(0);
  for (const s of secrets) expect(log).not.toContain(s);

  // The webhook URL is sealed at rest: no file in the data directory holds it.
  for (const e of readdirSync(DATA, { recursive: true, withFileTypes: true })) {
    if (!e.isFile()) continue;
    const f = join(e.parentPath, e.name);
    expect(readFileSync(f).includes("super-secret-webhook-token"), f).toBe(false);
  }
});
