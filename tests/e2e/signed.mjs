// Can a person read what their passkey signs? Every question page runs through this: each field of the signed document
// has to stand inside the corner marks, and each term has to be on the page again while the passkey is asked for.
// "Can be read" means on the page without opening anything, not clipped or covered, at least 15px, and at 7:1 or more.

import { expect } from "@playwright/test";

/** Runs in the page. Returns what can't be read of `texts` inside `within`, and why. */
function look({ texts, within }) {
  const flat = (s) => s.replace(/\s+/g, " ").trim().toLowerCase();
  const rgb = (c) => {
    const n = c.match(/^rgba?\(([^)]+)\)$/)?.[1].split(/[\s,/]+/).map(Number);
    return n && { c: n.slice(0, 3), a: n[3] ?? 1 };
  };
  const light = ([r, g, b]) => {
    const f = (v) => ((v /= 255) <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
    return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
  };
  const behind = (el) => {
    for (let e = el; e; e = e.parentElement) {
      const s = getComputedStyle(e);
      if (s.backgroundImage !== "none") return null;
      const b = rgb(s.backgroundColor);
      if (!b || (b.a > 0 && b.a < 1)) return null;
      if (b.a === 1) return b.c;
    }
    return null;
  };
  /** Why the text drawn by `el` itself can't be read, or "". */
  const why = (el, rects) => {
    if (!el.checkVisibility({ opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true })) return "hidden";
    for (let e = el; e; e = e.parentElement) if (getComputedStyle(e).opacity !== "1") return "see-through";
    const s = getComputedStyle(el);
    if (parseFloat(s.fontSize) < 15) return `only ${s.fontSize}`;
    const [fg, bg] = [rgb(s.color), behind(el)];
    if (!fg || fg.a !== 1 || !bg) return "colours that can't be compared";
    const [a, b] = [light(fg.c), light(bg)].sort((x, y) => y - x);
    const ratio = (a + 0.05) / (b + 0.05);
    if (ratio < 7) return `contrast ${ratio.toFixed(2)}`;
    el.scrollIntoView({ block: "center" });
    const all = rects();
    if (!all.length || all.some((r) => r.width <= 0 || r.height <= 0)) return "no size";
    for (const r of all) {
      if (r.left < -1 || r.right > innerWidth + 1) return "off the side";
      for (let e = el; e; e = e.parentElement) {
        const o = getComputedStyle(e);
        const box = e.getBoundingClientRect();
        if (o.overflowX !== "visible" && e !== document.documentElement && e !== document.body && (r.left < box.left - 1 || r.right > box.right + 1)) return "clipped";
        if (o.overflowY !== "visible" && e !== document.documentElement && e !== document.body && (r.top < box.top - 1 || r.bottom > box.bottom + 1)) return "clipped";
      }
      const [x, y] = [r.left + r.width / 2, r.top + r.height / 2];
      if (y > 0 && y < innerHeight) {
        const top = document.elementFromPoint(x, y);
        if (!top || !(el.contains(top) || top.contains(el))) return `covered by ${top?.tagName}`;
      }
    }
    return "";
  };
  const root = document.querySelector(within);
  if (!root) return [`${within} is not on the page`];
  const all = [root, ...root.querySelectorAll("*")].filter((e) => !["SCRIPT", "STYLE", "OPTION"].includes(e.tagName));
  const isField = (e) => ["INPUT", "SELECT", "TEXTAREA"].includes(e.tagName);
  const said = (e) => flat(isField(e) ? (e.tagName === "SELECT" ? e.selectedOptions[0]?.textContent ?? "" : e.value) : e.textContent);
  return texts.flatMap((text) => {
    const want = flat(text);
    const hits = all.filter((e) => said(e).includes(want) && (isField(e) || ![...e.children].some((c) => said(c).includes(want))));
    if (!want || !hits.length) return [`“${text}” is not there`];
    const reasons = hits.map((hit) => {
      if (isField(hit)) return why(hit, () => [hit.getBoundingClientRect()]);
      const walk = document.createTreeWalker(hit, NodeFilter.SHOW_TEXT);
      for (let n = walk.nextNode(); n; n = walk.nextNode()) {
        if (!n.data.trim()) continue;
        const bad = why(n.parentElement, () => {
          const r = document.createRange();
          r.selectNodeContents(n);
          return [...r.getClientRects()].filter((q) => q.width > 0);
        });
        if (bad) return bad;
      }
      return "";
    });
    return reasons.includes("") ? [] : [`“${text}”: ${reasons.join(", ")}`];
  });
}

const THEMES = ["light", "dark"];

/** Every one of `texts` can be read inside `within`, in both themes, on a computer and on a phone. */
export async function canRead(page, texts, within = ".kh-signed", widths = [1280, 390]) {
  const size = page.viewportSize();
  expect(await page.evaluate(look, { texts: ["text that no page has"], within })).toHaveLength(1);
  for (const width of widths) {
    if (width) await page.setViewportSize({ width, height: 844 });
    for (const colorScheme of THEMES) {
      await page.emulateMedia({ colorScheme });
      const bad = await page.evaluate(look, { texts, within });
      expect(bad, `on ${page.url()}, ${width || size.width} wide, ${colorScheme}`).toEqual([]);
    }
  }
  await page.emulateMedia({ colorScheme: null });
  await page.setViewportSize(size);
}

/** Every value in `doc` with its path. An empty list or object is a value too: it says "none". */
function leaves(doc, path = []) {
  if (doc === null || typeof doc !== "object" || !Object.keys(doc).length) return [[path, doc]];
  return Object.entries(doc).flatMap(([k, v]) => leaves(v, [...path, k]));
}

const yes = (b) => (b ? "yes" : "no");
const itself = (v) => String(v);
const mb = (n) => `${(n / 1e6).toFixed(1)} MB`;
const COMMON = {
  v: (v) => `version ${v}`,
  id: itself,
  host: itself,
  nonce: itself,
  account: itself,
  uid: (v, _, d) => `${d.account} (${v})`,
  identity: itself,
  serial: (v) => `version ${v}`,
};
/** How each page writes each field of its document. A field without an entry here fails the test. `*` is any key. */
const WORDS = {
  run: {
    ...COMMON,
    task: itself,
    inputs: null,
    "inputs.*": (v, [, k]) => `${k}=${v}`,
    "program.asked": itself,
    "program.path": itself,
    "program.sha256": (v) => `SHA-256 ${v}`,
    "program.interpreter": null,
    "args.*": itself,
    dir: itself,
    "env.*": (v, [, k]) => `${k}=${v}`,
    files: null,
    "files.*.size": (v) => `${v} bytes`,
    "files.*.sha256": (v, [, k]) => `SHA-256 ${v} ${k}`,
    timeout_secs: (v) => (v % 60 ? `${v} s` : `${v / 60} min`),
  },
  folder: {
    ...COMMON,
    path: itself,
    dev: (v) => `on device ${v}`,
    inode: (v) => `inode ${v}`,
    owner: itself,
    write: (v) => (v ? "read, change, add and delete files" : "read files, and change nothing"),
    minutes: (v) => `Minutes, ${v} at most`,
    files: (v) => `${v} files`,
    folders: (v) => `${v} folders`,
    bytes: (v) => `${v} bytes`,
    largest: null,
    "largest.*.path": itself,
    "largest.*.bytes": mb,
    "left_out.count": (v) => (v ? `stay closed: ${v}` : "none found"),
    "left_out.first": null,
    "left_out.first.*": itself,
    included: () => "none found",
    "included.*": itself,
    git: yes,
    "starts_programs.count": (v) => (v ? `start programs: ${v}` : "none found"),
    "starts_programs.first": null,
    "starts_programs.first.*": itself,
    already_open: yes,
  },
  visit: {
    ...COMMON,
    key: itself,
    from: () => "any address",
    "from.*": itself,
    minutes: (v) => `Minutes, ${v} at most`,
  },
  delivery: {
    ...COMMON,
    delivery: itself,
    "rule.key": itself,
    "rule.key_name": itself,
    "rule.service": itself,
    "rule.to.as": (v) => (v === "file" ? "in the file" : "as its systemd credential"),
    "rule.to.name": (v) => `systemd credential ${v}`,
    "rule.to.path": (v) => `in the file ${v}`,
    "rule.to.reader.user": (v) => `the user ${v} can read it`,
    "rule.to.reader.group": (v) => `the group ${v} can read it`,
    "rule.restart": yes,
    "service.user": (v) => `runs as ${v}`,
    "service.uid": itself,
    "service.groups.*": itself,
    "service.unit.*.path": itself,
    "service.unit.*.owner": (v) => (v ? `account number ${v}` : "(root's)"),
    "service.unit.*.sha256": itself,
    "service.programs.*.path": itself,
    "service.programs.*.owner": (v) => (v ? `account number ${v}` : "(root's)"),
    "service.programs.*.sha256": itself,
    "service.ports": () => "none",
    "service.ports.*": itself,
    encrypted: yes,
    seal_to: itself,
  },
};

/** Everything in a document that a passkey is about to sign can be read inside the corner marks. */
export async function canReadDocument(page, kind, doc, within = ".kh-signed") {
  const words = WORDS[kind];
  const texts = leaves(doc).flatMap(([path, value]) => {
    const name = path.join(".");
    const key = [name, ...Object.keys(words).filter((w) => w.includes("*") && new RegExp(`^${w.replaceAll(".", "\\.").replaceAll("*", "[^.]+")}$`).test(name))].find((k) => k in words);
    if (!key) throw new Error(`the ${kind} page has no words for the signed field ${name}`);
    return words[key] ? [words[key](value, path, doc)] : [];
  });
  await canRead(page, texts, within);
}

/**
 * Presses Approve with `act`, and before the signature goes back, reads the terms on the page: all that the server
 * asked the passkey to sign has to be there. Returns those terms.
 */
export async function approveReading(page, list, act) {
  let go;
  const held = new Promise((r) => (go = r));
  await page.route("**/auth/step-up/finish", async (route) => {
    await held;
    await route.continue();
  });
  const starts = page.waitForResponse((r) => r.url().endsWith("/auth/step-up/start"));
  await act();
  const { terms } = await (await starts).json();
  await expect(page.locator(list)).toBeVisible();
  expect(terms.length).toBeGreaterThan(1);
  const said = terms.filter(([, v]) => v !== "");
  await canRead(page, said.flatMap(([k, v]) => [k.replaceAll("_", " "), v]), list);
  go();
  return Object.fromEntries(terms);
}
