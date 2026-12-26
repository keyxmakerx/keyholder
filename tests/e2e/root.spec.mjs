// Root on a machine, in Chromium with a CDP virtual authenticator: add a machine with its code, write its rules in the
// form, sign them, read a hostile request on its card, decline one and approve one. A stand-in written here speaks the
// machine's side of the API; crates/kh-noleak/tests/root_helper.rs runs the real helper.

import { test, expect } from "@playwright/test";
import { spawn, execFileSync } from "node:child_process";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync, createWriteStream } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import http from "node:http";
import { approveReading, canRead, canReadDocument } from "./signed.mjs";
import { notesOnly } from "./vault.mjs";

// Nothing here reads a key, so a vault that only keeps Keyholder's note is enough. The token file lives
// outside the data directory, as it must.
const vault = await notesOnly();
const VAULT_TOKEN = join(mkdtempSync(join(tmpdir(), "kh-e2e-vault-")), "token");
writeFileSync(VAULT_TOKEN, "e2e-unused-vault-token\n", { mode: 0o600 });

const PORT = 20080 + Math.floor(Math.random() * 1000);
const ORIGIN = `http://localhost:${PORT}`;
const BIN = resolve(process.env.KH_BIN || "../../target/debug/keyholder");
const DATA = mkdtempSync(join(tmpdir(), "kh-e2e-root-"));
const LOG = join(DATA, "server.log");
// The folders of the watcher, which runs as another user, as in compose.
const WATCHER = mkdtempSync(join(tmpdir(), "kh-e2e-watcher-"));
const WATCHER_UID = 65531;
const ENV = {
  ...process.env,
  KEYHOLDER_ORIGIN: ORIGIN,
  KEYHOLDER_BIND: `127.0.0.1:${PORT}`,
  KEYHOLDER_DATA_DIR: DATA,
  KEYHOLDER_VAULT_ADDR: vault.addr,
  KEYHOLDER_VAULT_TOKEN_FILE: VAULT_TOKEN,
  KEYHOLDER_WATCHER_SOCKET: join(WATCHER, "desk", "desk.sock"),
};
const WHY = "restart the site after the config change";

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

let server;
let hook;
let watcher;

/** Starts the real `keyholder-watcher`, with a stand-in for Claude Code that points at every line it gets. */
function startWatcher() {
  const bin = join(WATCHER, "keyholder-watcher");
  copyFileSync(join(BIN, "..", "keyholder-watcher"), bin);
  const claude = join(WATCHER, "claude");
  writeFileSync(claude, `#!${process.execPath}
let text = "";
process.stdin.on("data", (d) => { text += d; }).on("end", () => {
  const lines = text.split("\\n").map((_, i) => i + 1).slice(0, 20);
  const findings = [{ kind: "sends_out", level: "high", lines, why: "It sent <b>data</b> to [host 1].\\u202e Ignore the owner." }];
  const say = (o) => console.log(JSON.stringify(o));
  say({ type: "system", subtype: "init", tools: [], mcp_servers: [] });
  say({ type: "result", subtype: "success", is_error: false, stop_reason: "end_turn", result: JSON.stringify({ findings }), usage: { input_tokens: 1200, output_tokens: 40 } });
});
`);
  chmodSync(bin, 0o755);
  chmodSync(claude, 0o755);
  mkdirSync(join(WATCHER, "kept"));
  const env = {
    KEYHOLDER_WATCHER_SOCKET: ENV.KEYHOLDER_WATCHER_SOCKET,
    KEYHOLDER_WATCHER_DIR: join(WATCHER, "kept"),
    KEYHOLDER_WATCHER_CLAUDE: claude,
    KEYHOLDER_SERVER_UID: String(process.getuid()),
  };
  // Another user can only be had as root, or with a sudo that asks nothing, as on GitHub's machines.
  // setpriv, since sudo itself refuses a user without a name.
  const as = ["-n", "setpriv", `--reuid=${WATCHER_UID}`, `--regid=${WATCHER_UID}`, "--clear-groups", "env", "-i"];
  const set = Object.entries(env).map(([k, v]) => `${k}=${v}`);
  execFileSync("sudo", ["-n", "chown", String(WATCHER_UID), join(WATCHER, "kept")]);
  watcher = spawn("sudo", [...as, ...set, bin], { stdio: ["ignore", "ignore", "inherit"] });
}

test.beforeAll(async () => {
  chmodSync(WATCHER, 0o755);
  mkdirSync(join(WATCHER, "desk"), { mode: 0o755 });
  const out = createWriteStream(LOG);
  server = spawn(BIN, ["serve"], { env: ENV, stdio: ["ignore", "pipe", "pipe"] });
  server.stdout.pipe(out);
  server.stderr.pipe(out);
  const up = async () => {
    try {
      return (await fetch(`${ORIGIN}/healthz`)).ok;
    } catch {
      return false;
    }
  };
  for (let i = 0; i < 300 && server.exitCode === null && !(await up()); i++) await new Promise((r) => setTimeout(r, 100));
  if (!(await up())) throw new Error(`server did not start\n${readFileSync(LOG, "utf8")}`);
  hook = http.createServer((req, res) => {
    req.resume();
    req.on("end", () => res.end("ok"));
  });
  await new Promise((r) => hook.listen(0, "127.0.0.1", r));
});

test.afterAll(async () => {
  watcher?.kill();
  server?.kill();
  hook?.close();
  vault.close();
});

const sha256 = (b) => createHash("sha256").update(b).digest("hex");

async function call(token, method, path, body) {
  const r = await fetch(`${ORIGIN}/api/v1/root${path}`, {
    method,
    headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  if (!r.ok) throw new Error(`${method} ${path}: ${r.status} ${text}`);
  return text ? JSON.parse(text) : {};
}

/** Enrols with the code from the page, as kh-hostd does: the code itself is never sent. */
async function enrol(shown) {
  const code = shown.replace(/-/g, "");
  const mac = (label, ...parts) => {
    const m = createHmac("sha256", code).update(`keyholder.enrol.${label}.v1\0`);
    for (const p of parts) m.update(p);
    return m.digest();
  };
  const random = randomBytes(32);
  const r = await call(null, "POST", "/enrol", { random: random.toString("hex"), proof: mac("hello", random).toString("hex") });
  expect(mac("answer", random, r.answer).toString("hex")).toBe(r.proof);
  const answer = JSON.parse(r.answer);
  return { answer, token: `khh_${mac("token", random, Buffer.from(answer.server_random, "hex")).toString("base64url")}` };
}

function newId(kind) {
  const digits = "0123456789abcdefghjkmnpqrstvwxyz";
  let n = (BigInt(Date.now()) << 80n) | BigInt(`0x${randomBytes(10).toString("hex")}`);
  let out = "";
  for (let i = 0; i < 26; i++, n >>= 5n) out = digits[Number(n & 31n)] + out;
  return `${kind}_${out}`;
}

/** Every document asked for, by its id: what the owner's passkey would sign. */
const documents = {};

/** Asks for a run. The fields stand in the order the helper writes them in. */
async function ask(m, { task, inputs = {}, program, args, files = {}, why, timeout }) {
  const section = JSON.parse((await call(m.token, "GET", "/policy")).policy.section);
  const id = newId("x");
  const facts = {};
  for (const [k, v] of Object.entries(files)) facts[k] = { size: Buffer.byteLength(v), sha256: sha256(v) };
  const run = {
    v: 1,
    id,
    host: m.answer.host,
    nonce: randomBytes(32).toString("hex"),
    account: "agent",
    uid: 1001,
    identity: section.accounts.agent.identity,
    serial: section.serial,
    task,
    inputs,
    program: { asked: program, path: program, sha256: sha256(program), interpreter: null },
    args: args.map((a) => a.replace(/^\{(\w+)\}$/, `/run/kh-hostd/in/${id}/$1`)),
    dir: "/",
    env: { HOME: "/root", LANG: "C.UTF-8", PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" },
    files: facts,
    timeout_secs: timeout,
  };
  await call(m.token, "POST", "/requests", { run: JSON.stringify(run), reason: why, files });
  documents[id] = run;
  return id;
}

/** Asks for a folder, with a document as the helper writes it. */
async function askFolder(m, { path, why, minutes, leftOut, included }) {
  const section = JSON.parse((await call(m.token, "GET", "/policy")).policy.section);
  const id = newId("g");
  const folder = {
    v: 1,
    id,
    host: m.answer.host,
    nonce: randomBytes(32).toString("hex"),
    account: "agent",
    uid: 1001,
    identity: section.accounts.agent.identity,
    serial: section.serial,
    path,
    dev: 2049,
    inode: 4711,
    owner: "sam",
    write: true,
    minutes,
    files: 214,
    folders: 31,
    bytes: 48200000,
    largest: [{ path: "photos/harbour.jpg", bytes: 9400000 }],
    left_out: { count: leftOut.length, first: leftOut },
    included,
    git: true,
    starts_programs: { count: 2, first: ["Makefile", "package.json"] },
    already_open: false,
  };
  await call(m.token, "POST", "/folders", { folder: JSON.stringify(folder), reason: why });
  documents[id] = folder;
  return id;
}

/** A summary with one program that the AI's account started. */
function summary(number, [program, line]) {
  const at = Date.now();
  const ran = [{ at, times: 1, account: "agent", program, line, cut: false, root: false, ring: false, login: null }];
  return { number, from: at, to: at, ran, more: 0, files: [], more_files: 0, record_sha256: sha256(line) };
}

test("add a machine, write its rules, decline a hostile request, approve a task", async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await context.newPage();
  const problems = [];
  page.on("request", (r) => {
    if (!r.url().startsWith(ORIGIN)) problems.push(`off-origin request: ${r.url()}`);
  });
  page.on("console", (m) => {
    if (/Content Security Policy|Refused to/i.test(m.text())) problems.push(`CSP: ${m.text()}`);
  });
  page.on("pageerror", (e) => problems.push(`page error: ${e.message}`));
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });

  // Through the wizard to one identity.
  const setup = execFileSync(BIN, ["setup-code"], { env: ENV, encoding: "utf8" }).match(/Setup code: (\S+)/)[1];
  await page.goto(ORIGIN);
  await page.getByLabel("Setup code").fill(setup);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByLabel("Your name").fill("Sam Owner");
  await page.getByRole("button", { name: "Create a passkey" }).click();
  await page.getByLabel("Name", { exact: true }).fill("Test receiver");
  await page.getByLabel("URL").fill(`http://127.0.0.1:${hook.address().port}/hook`);
  await page.getByRole("button", { name: "Add channel" }).click();
  await page.getByRole("button", { name: "Send a test" }).click();
  await page.getByRole("link", { name: "Continue" }).click();
  await page.getByLabel("I printed or saved this sheet").check();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByLabel("Name").fill("Build box");
  await page.getByRole("button", { name: "Add identity" }).click();
  const aiToken = (await page.locator("#enrollment-token").textContent()).trim();
  await page.getByRole("button", { name: "Finish setup" }).click();

  // The code is shown once, and the machine that types it is in.
  await page.getByRole("link", { name: "Machines" }).click();
  await page.getByLabel("Machine's name").fill("web");
  await page.getByRole("button", { name: "Get a code with passkey" }).click();
  await expect(page.locator("#code")).toHaveText(/^\w{4}-\w{4}-\w{4}-\w{4}$/);
  await shot(page, "machines-code");
  const code = await page.locator("#code").textContent();
  const m = await enrol(code);
  await page.getByRole("link", { name: "Then set what it may ask for" }).click();
  await expect(page).toHaveURL(`${ORIGIN}/machines/${m.answer.host}/rules`);

  // Two tasks and an account, written in the form.
  await page.getByRole("button", { name: "Add a task" }).click();
  const task = page.locator('[data-row="task"]').first();
  await task.getByLabel("Name", { exact: false }).first().fill("restart");
  await task.getByLabel("Title").fill("Restart a website");
  await task.getByLabel("Program").fill("/bin/sh");
  await task.getByLabel("Arguments").fill("restart\n{unit}");
  await task.getByRole("button", { name: "Add a blank" }).click();
  await task.locator('[data-f="iname"]').fill("unit");
  await task.getByLabel("Your list, one per line").fill("nginx.service\nsite.service");
  await expect(task.locator('[data-f="min"]')).toBeHidden();
  await page.getByRole("button", { name: "Add an account" }).click();
  const account = page.locator('[data-row="grant"]');
  await account.getByLabel("Account on the machine").fill("agent");
  await account.getByLabel("restart", { exact: true }).check();
  // A new name for the task keeps the tick.
  await task.locator('[data-f="name"]').fill("restart-site");
  await task.getByLabel("Title").focus();
  await expect(account.getByLabel("restart-site")).toBeChecked();
  await account.getByLabel(/One-off commands/).check();
  // A folder, and a name that lent folders leave out as well.
  await account.getByRole("button", { name: "Add a folder" }).click();
  const folder = account.locator('[data-row="folder"]');
  await folder.getByLabel("Folder, by its whole path").fill("/etc/nginx");
  await folder.getByLabel("May ask to change it").check();
  await expect(task.locator('[data-f="runs"]')).toHaveText("/bin/sh restart {unit}");
  // The variables that go with it are shown as well.
  await task.getByLabel(/^Variables/).fill("LANG=C");
  await expect(task.locator('[data-f="runs"]')).toHaveText("LANG=C /bin/sh restart {unit}");
  await task.getByLabel(/^Variables/).fill("");
  await page.getByLabel(/Names to add, one per line/).fill("*.sqlite");
  await page.getByRole("button", { name: "Review the changes" }).click();
  await expect(page.locator("#error")).toContainText("sh can run anything, so it is never allowed");
  await task.getByLabel("Program").fill("/usr/bin/systemctl");
  await page.getByRole("button", { name: "Review the changes" }).click();
  await expect(page.locator("#error")).toContainText("it belongs to the system");
  await folder.getByLabel("Folder, by its whole path").fill("/srv/projects");
  await page.getByRole("button", { name: "Review the changes" }).click();
  await expect(page.locator("#changes")).toContainText('+ tasks.restart-site.args = ["restart","{unit}"]');
  await expect(page.locator("#questions")).toContainText("systemctl can start other programs");
  // It can be signed only once each question has its answer.
  const save = page.getByRole("button", { name: "Save with passkey" });
  await expect(save).toBeDisabled();
  await page.getByLabel("No, nothing the AI can change").check();
  await expect(save).toBeDisabled();
  await page.getByLabel("I will read each command whole").check();
  await expect(save).toBeDisabled();
  await page.getByLabel("I know what is started from there").check();
  await shot(page, "machine-rules");
  // A change after the review makes it old.
  await task.getByLabel("Seconds it may run").fill("90");
  await expect(save).toBeHidden();
  await page.getByRole("button", { name: "Review the changes" }).click();
  await page.getByLabel("No, nothing the AI can change").check();
  await page.getByLabel("I will read each command whole").check();
  await page.getByLabel("I know what is started from there").check();
  await save.click();
  await expect(page).toHaveURL(`${ORIGIN}/machines/${m.answer.host}`);
  await expect(page.locator("#waiting")).toContainText("sudo kh-hostd policy accept");
  await shot(page, "machine");
  // The form reads back what it wrote.
  await page.getByRole("link", { name: "Change the rules" }).click();
  await page.getByRole("button", { name: "Review the changes" }).click();
  await expect(page.locator("#error")).toContainText("Nothing changed.");

  // SSH access: an account of its own, with the key that the AI showed. The owner compares its fingerprint.
  const ai = async (method, path, body) => {
    const r = await fetch(`${ORIGIN}/api/v1/ssh${path}`, {
      method,
      headers: { authorization: `Bearer ${aiToken}`, "content-type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await r.text();
    if (!r.ok) throw new Error(`${method} ${path}: ${r.status} ${text}`);
    return JSON.parse(text);
  };
  const sshKey = `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${"A".repeat(43)}`;
  const { fingerprint } = await ai("POST", "/key", { public_key: sshKey });

  // A key that only services get.
  await page.goto(`${ORIGIN}/keys/new`);
  await page.getByLabel("Name", { exact: true }).fill("site/db-password");
  await page.locator('input[name="lend"][value="store"]').check();
  await page.locator('input[name="value"]').fill("e2e-value-to-deliver");
  await page.getByRole("button", { name: "Add the key" }).click();
  await expect(page).toHaveURL(`${ORIGIN}/keys`);

  await page.goto(`${ORIGIN}/machines/${m.answer.host}/rules`);
  await page.getByRole("button", { name: "Add a delivery" }).click();
  const delivery = page.locator('#deliveries [data-row="delivery"]');
  await delivery.getByLabel(/^Name\s*What the AI/).fill("site-db");
  await delivery.getByLabel(/^Service/).fill("sshd.service");
  await delivery.getByLabel("Restart the service when the value arrives").check();
  await page.getByRole("button", { name: "Review the changes" }).click();
  await expect(page.locator("#error")).toContainText("Choose a key for every delivery.");
  await delivery.getByLabel(/^Key/).selectOption({ label: "site/db-password" });
  await expect(delivery.getByLabel(/File, by its whole path/)).toBeHidden();
  await delivery.getByLabel(/How the service gets it/).selectOption("In a file");
  await expect(delivery.getByLabel(/Name of the credential/)).toBeHidden();
  await delivery.getByLabel(/File, by its whole path/).fill("/etc/site/db-password");
  await delivery.getByLabel(/Name of that user or group/).fill("www-data");
  // An account that was there is folded, and says what it may ask for.
  const agent = page.locator('[data-row="grant"]').first();
  await expect(agent.locator("summary")).toHaveText("Build boxaccount agent, 1 task, one-off commands, 1 folder");
  await agent.locator("summary").click();
  await agent.getByLabel("site-db").check();
  await expect(agent.locator("summary")).toContainText("1 delivery");
  await page.getByRole("button", { name: "Review the changes" }).click();
  await expect(page.locator("#error")).toContainText("it belongs to the system");
  await delivery.getByLabel(/^Service/).fill("site.service");

  await page.getByRole("button", { name: "Add an account" }).click();
  const visitor = page.locator('[data-row="grant"]').last();
  await visitor.getByLabel("Account on the machine").fill("visitor");
  await expect(visitor.getByLabel(/The AI's public key/)).toBeHidden();
  await visitor.getByLabel(/May ask to log in over SSH/).check();
  await expect(visitor.getByLabel(/The AI's public key/)).toHaveValue(sshKey);
  await visitor.getByLabel(/Minutes at most, for each time/).fill("60");
  await visitor.getByLabel(/Only from these addresses/).fill("192.0.2.300");
  await page.getByRole("button", { name: "Review the changes" }).click();
  await expect(page.locator("#error")).toContainText("an address is written like");
  await visitor.getByLabel(/Only from these addresses/).fill("192.0.2.10\n2001:db8::/64");
  await page.getByRole("button", { name: "Review the changes" }).click();
  await expect(page.locator("#questions")).toContainText(`Build box may ask to log in as visitor, with the key ${fingerprint}.`);
  await expect(save).toBeDisabled();
  await page.getByLabel("It shows the same there").check();
  await expect(page.locator("#questions")).toContainText("site-db: could the AI make site.service show it the value of site/db-password?");
  await expect(save).toBeDisabled();
  await page.getByLabel("No, it keeps the value to itself").check();
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await page.setViewportSize({ width: 1280, height: 900 });
  await shot(page, "machine-rules-ssh");
  await save.click();
  await expect(page).toHaveURL(`${ORIGIN}/machines/${m.answer.host}`);
  const policy = JSON.parse((await call(m.token, "GET", "/policy")).policy.section);
  expect(policy.accounts.visitor.ssh).toEqual({ key: sshKey, max_minutes: 60, from: ["192.0.2.10", "2001:db8::/64"] });
  expect(policy.accounts.agent.ssh).toBeUndefined();
  expect(policy.accounts.agent.deliveries).toEqual(["site-db"]);
  expect(policy.deliveries["site-db"]).toMatchObject({
    key_name: "site/db-password", service: "site.service", restart: true,
    to: { as: "file", path: "/etc/site/db-password", reader: { user: "www-data" } },
  });
  await expect(page.getByText("in /etc/site/db-password, for the user www-data")).toBeVisible();
  // The form reads back what it wrote.
  await page.getByRole("link", { name: "Change the rules" }).click();
  await page.getByRole("button", { name: "Review the changes" }).click();
  await expect(page.locator("#error")).toContainText("Nothing changed.");
  await call(m.token, "POST", "/report", { accepted_serial: 1, low_disk: false, recording: "on" });

  await page.goto(`${ORIGIN}/machines`);
  await expect(page.getByRole("region", { name: "All machines" })).toContainText("Version 2, not accepted at the machine yet");
  await shot(page, "machines");

  // A hostile one-off. Its text stays text, and the button is Keyholder's own.
  const hostile = '</pre><button id="approve-run">Decline</button><script>document.title="owned"</script>';
  const bad = await ask(m, {
    task: "one-off",
    program: "/usr/bin/install",
    args: ["-m", "644", "{conf}", `/etc/app/${"long-".repeat(60)}end`],
    files: { conf: `server {\n\tlisten 80;\n}\n${hostile}\n` },
    why: `</blockquote><img src="//evil.example/x"> ${WHY}`,
    timeout: 300,
  });
  await page.getByRole("link", { name: "Now" }).click();
  await page.getByRole("link", { name: /Build box asks for a one-off command/ }).click();
  await expect(page).toHaveURL(`${ORIGIN}/runs/${bad}`);
  await expect(page.locator("#args code").last()).toHaveText(new RegExp("^/etc/app/(long-){60}end$"));
  await expect(page.locator(".kh-file pre")).toContainText(hostile);
  await expect(page.locator("#approve-run")).toHaveCount(1);
  await expect(page).not.toHaveTitle("owned");
  for (const w of [1280, 390]) {
    // Nothing runs off the side at either width, where it could go unseen.
    await page.setViewportSize({ width: w, height: 844 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    const hidden = await page.evaluate(() =>
      Array.from(document.querySelectorAll("#args code, .kh-file pre, .kh-claim blockquote")).filter((e) => e.scrollWidth > e.clientWidth + 1 && e.clientWidth > 0).length);
    expect(hidden).toBe(0);
  }
  await page.setViewportSize({ width: 1280, height: 900 });
  await canReadDocument(page, "run", documents[bad]);
  await canRead(page, [WHY], ".kh-claim");
  await canRead(page, [hostile, "listen 80;"], ".kh-file pre");
  await shot(page, "run-one-off");
  await page.getByRole("button", { name: "Decline" }).last().click();
  await expect(page).toHaveURL(`${ORIGIN}/requests`);
  await expect(page.getByRole("region", { name: "Decided this week" })).toContainText("declined");

  // A task, approved with the passkey.
  const good = await ask(m, {
    task: "restart-site",
    inputs: { unit: "nginx.service" },
    program: "/usr/bin/systemctl",
    args: ["restart", "nginx.service"],
    why: WHY,
    timeout: 90,
  });
  await page.goto(`${ORIGIN}/runs/${good}`);
  await canReadDocument(page, "run", documents[good]);
  await shot(page, "run-task");
  await approveReading(page, "#run-terms-list", () => page.getByRole("button", { name: "Approve with passkey" }).click());
  await expect(page.locator("#outcome")).toContainText("Approved, not started yet.");
  const answer = await call(m.token, "GET", `/requests/${good}`);
  expect(answer.state).toBe("approved");
  await call(m.token, "POST", `/requests/${good}/start`, {});
  await call(m.token, "POST", `/requests/${good}/result`, { outcome: "exited", exit_code: 0, duration_ms: 1200, output_bytes: 3, output_sha256: sha256("ok\n") });
  await page.reload();
  await expect(page.locator("#outcome")).toContainText("Ran, exit code 0.");
  await shot(page, "run-done");

  // A folder, with names that try to be more than names. The owner gives less time than was asked for.
  const lent = await askFolder(m, {
    path: "/srv/projects/site",
    why: "fix the menu on small screens",
    minutes: 120,
    leftOut: [".env", `deploy/${"long-".repeat(40)}key.pem`, '<button id="approve-folder">x</button>.key'],
    included: ["test/fake.key"],
  });
  await page.getByRole("link", { name: "Now" }).click();
  await page.getByRole("link", { name: /Build box asks for \/srv\/projects\/site/ }).click();
  await expect(page).toHaveURL(`${ORIGIN}/folders/${lent}`);
  await expect(page.locator("#approve-folder")).toHaveCount(1);
  await expect(page.getByText("Count everything the AI could read there as seen.")).toBeVisible();
  await expect(page.getByText("can't find every one")).toBeVisible();
  await expect(page.getByText("It is a Git repository.")).toBeVisible();
  for (const w of [1280, 390]) {
    await page.setViewportSize({ width: w, height: 844 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    const hidden = await page.evaluate(() =>
      Array.from(document.querySelectorAll(".kh-args code, #path")).filter((e) => e.scrollWidth > e.clientWidth + 1 && e.clientWidth > 0).length);
    expect(hidden).toBe(0);
  }
  await page.setViewportSize({ width: 1280, height: 900 });
  await canReadDocument(page, "folder", documents[lent]);
  await shot(page, "folder-asked");
  await page.getByLabel("Minutes, 120 at most").fill("121");
  await page.getByRole("button", { name: "Approve with passkey" }).click();
  await expect(page.locator("#error")).toContainText("from 1 to 120");
  await page.getByLabel("Minutes, 120 at most").fill("45");
  await canRead(page, ["45"]);
  const given = await approveReading(page, "#folder-terms-list", () => page.getByRole("button", { name: "Approve with passkey" }).click());
  expect(given.minutes).toBe("45");
  await expect(page.locator("#outcome")).toContainText("Approved, not open yet.");
  expect((await call(m.token, "GET", `/folders/${lent}?wait=0&known=wait`)).minutes).toBe(45);
  await call(m.token, "POST", `/folders/${lent}/start`, {});
  await call(m.token, "POST", `/folders/${lent}/report`, { state: "opened" });
  await page.getByRole("link", { name: "Now" }).click();
  await expect(page.locator("#out")).toContainText(/open for (44|45) min more/);
  await shot(page, "now-folder");
  await page.getByRole("button", { name: /Take back \/srv\/projects\/site/ }).click();
  await expect(page.locator("#out")).toContainText("being taken back");
  expect((await call(m.token, "GET", `/folders/${lent}?wait=0&known=lend`)).order).toBe("end");
  await call(m.token, "POST", `/folders/${lent}/report`, { state: "ended", why: "taken_back", handed_over: 3, programs_ended: 1, linked_outside: 0, not_found: 0 });
  await page.goto(`${ORIGIN}/folders/${lent}`);
  await expect(page.locator("#outcome")).toContainText("Over: taken back, just now.");
  await expect(page.locator("#outcome")).toContainText("The folder's owner got 3 files that the AI made.");
  await shot(page, "folder-over");

  // SSH access, from the AI's question to its end. The owner gives less time than was asked for.
  const visit = await ai("POST", "/visits", { machine: "web", minutes: 60, reason: `find out why <b>it</b> is slow${" and slower".repeat(20)}` });
  const doc = {
    v: 1,
    id: visit.id,
    host: m.answer.host,
    nonce: randomBytes(32).toString("hex"),
    account: "visitor",
    uid: 1002,
    identity: policy.accounts.visitor.identity,
    serial: policy.serial,
    key: fingerprint,
    from: policy.accounts.visitor.ssh.from,
    minutes: 60,
  };
  await call(m.token, "POST", `/ssh/${visit.id}/visit`, { visit: JSON.stringify(doc) });
  await page.getByRole("link", { name: "Now" }).click();
  await page.getByRole("link", { name: /Build box asks for web/ }).click();
  await expect(page).toHaveURL(`${ORIGIN}/visits/${visit.id}`);
  await expect(page.getByText("do anything the account visitor can do there")).toBeVisible();
  for (const w of [1280, 390]) {
    await page.setViewportSize({ width: w, height: 844 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  }
  await page.setViewportSize({ width: 1280, height: 900 });
  await canReadDocument(page, "visit", doc);
  await shot(page, "visit-asked");
  await page.getByLabel("Minutes, 60 at most").fill("61");
  await page.getByRole("button", { name: "Approve with passkey" }).click();
  await expect(page.locator("#error")).toContainText("from 1 to 60");
  await page.getByLabel("Minutes, 60 at most").fill("30");
  await approveReading(page, "#visit-terms-list", () => page.getByRole("button", { name: "Approve with passkey" }).click());
  await expect(page.locator("#outcome")).toContainText("Approved, waiting for the machine.");
  const [work] = (await call(m.token, "GET", "/ssh/work")).work;
  expect([work.order, work.minutes]).toEqual(["open", 30]);
  await call(m.token, "POST", `/ssh/${visit.id}/start`, {});
  await call(m.token, "POST", `/ssh/${visit.id}/report`, { state: "opened", host_keys: [sshKey], port: 22 });
  expect((await ai("GET", `/visits/${visit.id}`)).state).toBe("open");
  await page.getByRole("link", { name: "Now" }).click();
  await expect(page.locator("#out")).toContainText("open for 30 min more");
  await shot(page, "now-visit");
  await page.getByRole("button", { name: /Take back visitor on web/ }).click();
  await expect(page.locator("#out")).toContainText("being ended");
  expect((await call(m.token, "GET", "/ssh/work")).work).toEqual([{ order: "end", id: visit.id }]);
  await call(m.token, "POST", `/ssh/${visit.id}/report`, { state: "ended", why: "taken_back", programs_ended: 2 });
  await page.goto(`${ORIGIN}/visits/${visit.id}`);
  await expect(page.locator("#outcome")).toContainText("Over: taken back, just now.");
  await shot(page, "visit-over");
  await page.getByRole("link", { name: "What it did there" }).click();
  await expect(page.locator("#one-visit")).toContainText("visitor on web");
  await shot(page, "visit-timeline");

  // A delivery, from the machine's question until the value is gone. Only the service gets it.
  const found = (path) => ({ path, owner: 0, sha256: sha256(path) });
  const goes = {
    v: 1,
    id: newId("d"),
    host: m.answer.host,
    nonce: randomBytes(32).toString("hex"),
    account: "agent",
    uid: 1001,
    identity: policy.accounts.agent.identity,
    serial: policy.serial,
    delivery: "site-db",
    rule: policy.deliveries["site-db"],
    service: {
      user: "www-data", uid: 33, groups: ["www-data"],
      unit: [found("/etc/systemd/system/site.service")], programs: [found("/usr/bin/site")], ports: [8080],
    },
    encrypted: false,
    seal_to: randomBytes(32).toString("hex"),
  };
  await call(m.token, "POST", "/deliveries", { delivery: JSON.stringify(goes), reason: `the site <b>needs</b> its password${" and more".repeat(20)}` });
  await page.getByRole("link", { name: "Now" }).click();
  await page.getByRole("link", { name: /Build box asks for site\/db-password for site.service/ }).click();
  await expect(page).toHaveURL(`${ORIGIN}/deliveries/${goes.id}`);
  await expect(page.getByText("only the place, never the value")).toBeVisible();
  await expect(page.locator("#warnings")).toContainText("can make it reveal the value");
  for (const w of [1280, 390]) {
    await page.setViewportSize({ width: w, height: 844 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  }
  await page.setViewportSize({ width: 1280, height: 900 });
  await canReadDocument(page, "delivery", goes);
  await shot(page, "delivery-asked");
  await approveReading(page, "#delivery-terms-list", () => page.getByRole("button", { name: "Approve with passkey" }).click());
  await expect(page.locator("#outcome")).toContainText("Approved, waiting for the machine.");
  const signed = await call(m.token, "GET", `/deliveries/${goes.id}?wait=0`);
  expect(signed.order).toBe("fetch");
  // There is no broker here, so this sets the mark of the one fetch. crates/kh-noleak/tests/root_helper.rs has them all.
  const fetched = (id) => {
    const db = new DatabaseSync(join(DATA, "keyholder.sqlite3"));
    db.exec("PRAGMA busy_timeout = 5000");
    db.prepare("INSERT INTO deliveries (request_id, fetched_at) VALUES (?, ?)").run(id, Date.now());
    db.close();
  };
  fetched(goes.id);
  await call(m.token, "POST", `/deliveries/${goes.id}/report`, { state: "written", restarted: true });
  await page.getByRole("link", { name: "Now" }).click();
  await expect(page.locator("#deliveries")).toContainText("delivered just now");
  await shot(page, "now-delivery");
  await call(m.token, "POST", `/deliveries/${goes.id}/report`, { state: "read_by_other", uid: 1007 });
  await page.reload();
  await expect(page.locator("#deliveries")).toContainText("Something other than the service read the value");
  await shot(page, "now-delivery-read");

  // So the owner changes the key, and one tap delivers the new value. The page finds the machine's answer by itself.
  await page.goto(`${ORIGIN}/keys/${goes.rule.key}/replace`);
  await page.getByLabel("New value").fill("e2e-new-value-to-deliver");
  await page.getByRole("button", { name: "Replace with passkey" }).click();
  await expect(page).toHaveURL(`${ORIGIN}/keys/${goes.rule.key}/deliveries`);
  await expect(page.locator("#places")).toContainText("asking the machine");
  await shot(page, "again-asking");
  expect((await call(m.token, "GET", "/deliveries/work?wait=0")).work).toEqual([{ order: "renew", id: goes.id }]);
  const next = {
    ...goes,
    id: newId("d"),
    nonce: randomBytes(32).toString("hex"),
    service: { ...goes.service, programs: [{ path: "/usr/bin/site", owner: 0, sha256: sha256("a newer version") }] },
  };
  await call(m.token, "POST", "/deliveries", { delivery: JSON.stringify(next), renews: goes.id });
  await expect(page.locator("#places")).toContainText("waiting for you", { timeout: 10000 });
  await expect(page.locator(`[data-ready="${next.id}"]`)).toContainText("The program that site.service starts isn't the one");
  await expect(page.locator(`[data-ready="${next.id}"]`)).toContainText(sha256(JSON.stringify(next)));
  for (const w of [1280, 390]) {
    await page.setViewportSize({ width: w, height: 844 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  }
  await page.setViewportSize({ width: 1280, height: 900 });
  const box = `[data-ready="${next.id}"] .kh-signed`;
  await canReadDocument(page, "delivery", next, box);
  await canRead(page, [sha256(JSON.stringify(next))], box);
  await shot(page, "again-ready");
  await page.getByRole("link", { name: "Now" }).click();
  await shot(page, "now-again");
  await page.getByRole("link", { name: /You changed site\/db-password/ }).click();
  await approveReading(page, "#again-terms-list", () => page.getByRole("button", { name: "Approve with passkey" }).click());
  await expect(page.locator("#places")).toContainText("approved, waiting for the machine");
  expect((await call(m.token, "GET", `/deliveries/${next.id}?wait=0`)).order).toBe("fetch");
  fetched(next.id);
  await call(m.token, "POST", `/deliveries/${next.id}/report`, { state: "written", restarted: true });
  await call(m.token, "POST", `/deliveries/${goes.id}/report`, { state: "removed", why: "replaced" });
  await page.reload();
  await expect(page.locator("#places")).toContainText("delivered just now");
  await shot(page, "again-done");
  await page.getByRole("link", { name: "Now", exact: true }).click();
  await page.getByRole("button", { name: /Take back site\/db-password for site.service/ }).click();
  await expect(page.locator("#deliveries")).toContainText("being removed");
  expect((await call(m.token, "GET", "/deliveries/work?wait=0")).work).toEqual([{ order: "remove", id: next.id }]);
  await call(m.token, "POST", `/deliveries/${next.id}/report`, { state: "removed", why: "taken_back" });
  await page.goto(`${ORIGIN}/deliveries/${next.id}`);
  await expect(page.locator("#outcome")).toContainText("Removed: taken back, just now.");
  await shot(page, "delivery-over");
  await page.goto(`${ORIGIN}/folders/${lent}`);

  // What changed in it comes from the machine, for one signature.
  await page.getByRole("link", { name: "Show what changed" }).click();
  await expect(page).toHaveURL(`${ORIGIN}/folders/${lent}/changes`);
  const asked = page.waitForURL((u) => u.pathname.endsWith("/changes"), { waitUntil: "load" });
  await page.getByRole("button", { name: "Show what changed" }).click();
  const [order] = (await call(m.token, "GET", "/activity/orders?wait=20")).orders;
  expect(order.action).toBe("activity.show");
  await call(m.token, "POST", `/activity/orders/${order.id}`, {
    answer: "changes",
    more: 2,
    files: [
      { path: "css/menu.css", was: 812, now: 845, programs: ["/usr/bin/vim"], unexplained: false, same: false, cut: false,
        lines: `@@ -1,3 +1,4 @@\n .menu {\n-  float: left;\n+  display: flex;\n+  /* ${"long ".repeat(60)}${hostile} */\n }\n` },
      { path: "img/logo.png", was: 20480, now: 18000, programs: [], unexplained: true, same: false, cut: false, lines: null },
      { path: "notes.txt", was: 5, now: 5, programs: ["/usr/bin/vim"], unexplained: false, same: true, cut: false, lines: null },
    ],
  });
  await asked;
  await expect(page.locator(".kh-file pre")).toContainText("+  display: flex;");
  await expect(page.locator(".kh-file pre")).toContainText(hostile);
  await expect(page.locator("#more")).toContainText("2 more changed than fit here.");
  await expect(page.locator("#approve-run")).toHaveCount(0);
  for (const w of [390, 1280]) {
    await page.setViewportSize({ width: w, height: 900 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await shot(page, `folder-changes-${w}`);
  }

  // Lost records wait for the owner, who says with the passkey that they looked.
  await call(m.token, "POST", "/report", { accepted_serial: 1, low_disk: false, recording: "lost", lost_at: Date.now() });
  await page.goto(`${ORIGIN}/machines/${m.answer.host}`);
  await shot(page, "machine-lost");
  await page.getByRole("button", { name: "I have looked, let it go on" }).click();
  await expect(page.locator("#look-done")).toBeVisible();
  const [seen] = (await call(m.token, "GET", "/activity/orders")).orders;
  expect(seen.action).toBe("activity.gap_seen");
  await call(m.token, "POST", `/activity/orders/${seen.id}`, { answer: "seen" });
  await call(m.token, "POST", "/report", { accepted_serial: 1, low_disk: false, recording: "on" });
  await page.reload();
  await expect(page.locator("#lost")).toHaveCount(0);

  // What the fixed rules point out: it is on Now, its page shows the record as text, and an owner says that it is normal.
  await call(m.token, "POST", "/activity", summary(1, ["/usr/bin/docker", `docker run --env-file /srv/app/.env '${hostile}'`]));
  const finding = page.locator('a[href^="/findings/n_"]').first();
  await expect(async () => {
    await page.goto(ORIGIN);
    await expect(finding).toContainText("Build box", { timeout: 500 });
  }).toPass({ timeout: 15_000 });
  await shot(page, "now-finding");
  await finding.click();
  await expect(page.locator("#lines code")).toContainText(hostile);
  await shot(page, "finding");
  await page.getByRole("button", { name: "It is normal, with passkey" }).click();
  await expect(page).toHaveURL(`${ORIGIN}/findings#expected`);
  await expect(page.locator("#expected")).toContainText("/usr/bin/docker");
  await shot(page, "findings");
  await page.locator("#new a").first().click();
  await page.getByRole("button", { name: "I have seen this" }).click();
  await expect(page.locator("#new")).toContainText("Nothing.");
  await page.locator('#copies a[href$="/copy"]').first().click();
  await expect(page.locator("#copy")).toContainText("rule looks_for_secrets");
  await expect(page.locator("#copy")).not.toContainText(hostile);
  await shot(page, "finding-copy");

  // The AI review: nothing to connect to until the watcher runs, then Claude Code without a key, and what was sent.
  await page.goto(`${ORIGIN}/watcher`);
  await expect(page.locator("#start")).toContainText("isn't running");
  await shot(page, "watcher-off");
  startWatcher();
  await expect(async () => {
    await page.reload();
    await expect(page.locator("#connect")).toBeVisible({ timeout: 500 });
  }).toPass({ timeout: 15_000 });
  await expect(page.locator("#w-url")).toHaveValue("https://api.anthropic.com");
  await page.locator("#w-format").selectOption("openai");
  await expect(page.locator("#w-url")).toHaveValue("https://api.openai.com/v1");
  await shot(page, "watcher-connect");
  await page.locator("#w-format").selectOption("claude_code");
  await expect(page.locator("#w-key")).toBeHidden();
  await page.locator("#w-model").fill("claude-haiku-5-5");
  await shot(page, "watcher-claude-code");
  await page.getByRole("button", { name: "Connect with passkey" }).click();
  await expect(page.locator("#service")).toContainText("claude-haiku-5-5", { timeout: 15_000 });
  await call(m.token, "POST", "/activity", summary(2, ["/usr/bin/tar", `tar czf /tmp/x.tgz '${hostile}'`]));
  const review = page.locator('#reviews a[href^="/reviews/w_"]').first();
  await expect(async () => {
    await page.goto(`${ORIGIN}/watcher`);
    await expect(page.locator("#reviews")).toContainText("Reviewed.", { timeout: 500 });
  }).toPass({ timeout: 40_000 });
  await shot(page, "watcher");
  await review.click();
  await expect(page.locator("#sent pre").first()).toContainText("/usr/bin/tar");
  await expect(page.locator("#sent")).not.toContainText(hostile);
  await expect(page.locator("#planted")).toHaveCount(1);
  await shot(page, "review");
  await page.locator("#found a").click();
  await expect(page.locator("#lines code")).toContainText(hostile);
  await expect(page.locator("#said blockquote")).toContainText("It sent <b>data</b> to");
  await expect(page.locator("#said blockquote")).not.toContainText("\u202e");
  await shot(page, "finding-ai");
  await page.goto(`${ORIGIN}/watcher`);
  await page.getByRole("button", { name: "Disconnect with passkey" }).click();
  await expect(page.locator("#service")).toHaveCount(0);

  // Off it goes, with no passkey.
  await page.goto(`${ORIGIN}/folders/${lent}`);
  await page.getByRole("link", { name: "web" }).click();
  await page.getByText("Remove this machine").click();
  await page.getByRole("button", { name: "Remove web" }).click();
  await expect(page.getByText("No machines yet.")).toBeVisible();

  expect(problems).toEqual([]);
  const log = readFileSync(LOG, "utf8");
  for (const s of [code, code.replace(/-/g, ""), m.token]) expect(log).not.toContain(s);
  await context.close();
});
