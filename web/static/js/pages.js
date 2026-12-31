// Page behaviour, chosen by <body data-page>. All text is set with textContent, never innerHTML.
"use strict";

document.addEventListener("DOMContentLoaded", () => {
  const page = document.body.dataset.page;
  const $ = (id) => document.getElementById(id);
  const busy = (btn, on) => { if (btn) btn.disabled = on; };

  async function register(startUrl, startBody, finishUrl) {
    const { ceremony, options } = await KH.post(startUrl, startBody);
    const credential = await KH.create(options);
    return KH.post(finishUrl, { ceremony, credential });
  }

  // A step-up: show the exact terms, then ask for a fresh passkey tap whose signature covers them.
  // `opts.box` and `opts.list` name where the terms go (default "terms" and "terms-list");
  // `opts.value` is a new key's value, sent only with the finish.
  async function stepUp(action, subject, input, opts) {
    const o = opts || {};
    const start = await KH.post("/auth/step-up/start", { action, subject, input: input || {} });
    const box = $(o.box || "terms");
    const list = $(o.list || "terms-list");
    if (box && list) {
      list.replaceChildren();
      for (const [k, v] of start.terms) {
        const row = document.createElement("div");
        const dt = document.createElement("dt");
        dt.textContent = k.replace(/_/g, " ");
        const dd = document.createElement("dd");
        dd.textContent = v;
        row.append(dt, dd);
        list.append(row);
      }
      box.hidden = false;
      box.scrollIntoView({ block: "nearest" });
    }
    const credential = await KH.get(start.options);
    const finish = { action, ceremony: start.ceremony, credential };
    if (o.value !== undefined) finish.value = o.value;
    return KH.post("/auth/step-up/finish", finish);
  }

  // "Shut it all down": hold the button for two seconds, by pointer or by keyboard.
  const halt = $("halt");
  if (halt) {
    const HOLD_MS = 2000;
    let timer = null;
    const cancel = () => {
      if (timer) clearTimeout(timer);
      timer = null;
      halt.classList.remove("is-holding");
    };
    const begin = () => {
      if (timer || halt.disabled) return;
      halt.classList.add("is-holding");
      timer = setTimeout(async () => {
        timer = null;
        halt.classList.remove("is-holding");
        halt.disabled = true;
        try {
          const r = await KH.post("/shutdown");
          window.location.assign(r.next || "/");
        } catch (e) {
          halt.disabled = false;
          KH.showError(e);
        }
      }, HOLD_MS);
    };
    halt.addEventListener("pointerdown", begin);
    for (const ev of ["pointerup", "pointerleave", "pointercancel"]) halt.addEventListener(ev, cancel);
    halt.addEventListener("keydown", (ev) => {
      if ((ev.key === "Enter" || ev.key === " ") && !ev.repeat) { ev.preventDefault(); begin(); }
    });
    halt.addEventListener("keyup", (ev) => { if (ev.key === "Enter" || ev.key === " ") cancel(); });
    halt.addEventListener("contextmenu", (ev) => ev.preventDefault());
  }

  if (page === "login") {
    const btn = $("login");
    btn.addEventListener("click", async () => {
      KH.clearError();
      busy(btn, true);
      try {
        const { ceremony, options } = await KH.post("/auth/login/start");
        const credential = await KH.get(options);
        const r = await KH.post("/auth/login/finish", { ceremony, credential });
        window.location.assign(r.next);
      } catch (e) {
        KH.showError(e);
      } finally {
        busy(btn, false);
      }
    });
  }

  if (page === "setup-owner") {
    const form = $("owner-form");
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      KH.clearError();
      const btn = $("create-passkey");
      busy(btn, true);
      try {
        const r = await register("/setup/owner/start", { name: $("name").value }, "/setup/owner/finish");
        window.location.assign(r.next);
      } catch (e) {
        KH.showError(e);
      } finally {
        busy(btn, false);
      }
    });
  }

  if (page === "setup-recovery" || page === "setup-vault") {
    const p = $("print-sheet");
    if (p) p.addEventListener("click", () => window.print());
  }

  // After vault setup the server restarts in place; wait until it answers with its vault token.
  if (page === "setup-vault" && $("vault-wait")) {
    const poll = async () => {
      try {
        const r = await fetch("/setup/vault/ready", { credentials: "same-origin", cache: "no-store" });
        if (r.ok && (await r.json()).ready) {
          window.location.assign("/setup/owner");
          return;
        }
      } catch (e) {
        // The server is between its two starts.
      }
      setTimeout(poll, 1000);
    };
    setTimeout(poll, 500);
  }

  if (page === "recover") {
    const btn = $("recover");
    if (btn) {
      btn.addEventListener("click", async () => {
        KH.clearError();
        busy(btn, true);
        try {
          const r = await register("/recover/start", { token: btn.dataset.token }, "/recover/finish");
          window.location.assign(r.next);
        } catch (e) {
          KH.showError(e);
        } finally {
          busy(btn, false);
        }
      });
    }
  }

  // The halt banner's button: "Reopen lending" after a shut-down, "Acknowledge" after vault drift. Both give
  // access back, so both need a passkey. So does "I have seen this" on a missed part of the vault's log. The action
  // name comes from the server's own page.
  for (const name of ["halt", "gap"]) {
    const btn = $(`${name}-action`);
    if (!btn) continue;
    btn.addEventListener("click", async () => {
      KH.clearError();
      busy(btn, true);
      try {
        await stepUp(btn.dataset.action, null, {}, { box: `${name}-terms`, list: `${name}-terms-list` });
        window.location.reload();
      } catch (e) {
        KH.showError(e);
      } finally {
        busy(btn, false);
      }
    });
  }

  // The unseal form on Now: one key per passkey tap. The key goes only in the finish, as its value, and the
  // field is cleared whatever happens.
  const unseal = $("unseal");
  if (unseal) {
    unseal.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      KH.clearError();
      const field = $("unseal-key");
      const btn = $("unseal-btn");
      const value = field.value;
      field.value = "";
      busy(btn, true);
      try {
        await stepUp("vault.unseal", null, {}, { box: "unseal-terms", list: "unseal-terms-list", value });
        window.location.reload();
      } catch (e) {
        KH.showError(e);
      } finally {
        busy(btn, false);
      }
    });
  }

  // Where a key may be sent: the fields shared by three pages (destination_fields.html).
  const destination = {
    // Shows the fields that fit how the key is sent. `kind` is the key's.
    sync(kind) {
      const as = $("d-as");
      const login = kind === "login";
      for (const o of as.options) o.hidden = o.disabled = (o.value === "login") !== login;
      if (login) as.value = "login";
      else if (as.value === "login" || !as.value) as.value = "bearer";
      $("d-user-field").hidden = as.value !== "basic";
      $("d-header-field").hidden = as.value !== "header";
      $("d-prefix-field").hidden = as.value !== "header";
    },
    read() {
      return {
        hosts: $("d-hosts").value,
        sent_as: $("d-as").value,
        basic_user: $("d-user").value,
        header_name: $("d-header").value,
        header_prefix: $("d-prefix").value,
        allow: $("d-allow").value,
        deny: $("d-deny").value,
        ca_pem: $("d-ca").value,
      };
    },
    // Has the server read it. True when it may go on: it is valid, and any warning has been on
    // the screen since the last press.
    async check(kind) {
      const { warnings } = await KH.post("/keys/destination/check", { kind, destination: this.read() });
      const box = $("d-warnings");
      const text = warnings.join("\n");
      const seen = !box.hidden && box.dataset.text === text;
      box.replaceChildren();
      for (const w of warnings) {
        const p = document.createElement("p");
        p.textContent = w;
        box.append(p);
      }
      if (warnings.length > 0) {
        const p = document.createElement("p");
        p.textContent = "Press the button again to go on.";
        box.append(p);
      }
      box.dataset.text = text;
      box.hidden = warnings.length === 0;
      if (warnings.length > 0 && !seen) box.scrollIntoView({ block: "center" });
      return warnings.length === 0 || seen;
    },
  };

  // "Try a request": the server runs the broker's own check on the rules as they are typed.
  const attempt = async (kind) => {
    KH.clearError();
    const says = $("d-try-says");
    says.hidden = true;
    try {
      const r = await KH.post("/keys/destination/check", {
        kind,
        destination: destination.read(),
        attempt: { action: $("d-try-action").value, url: $("d-try-url").value },
      });
      says.textContent = r.text;
      says.hidden = false;
    } catch (e) {
      KH.showError(e);
    }
  };
  if ($("d-try")) {
    const kindNow = () => ($("k-kind") ? $("k-kind").value : $("d-fields").closest("form").dataset.kind);
    $("d-try").addEventListener("click", () => attempt(kindNow()));
    // Enter here tries the request. It must not send the form around it.
    $("d-try-url").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") { ev.preventDefault(); attempt(kindNow()); }
    });
  }

  if (page === "request") {
    const form = $("approve");
    const valueField = $("nk-value-field");
    const sources = document.querySelectorAll('input[name="value_source"]');
    const source = () => {
      const c = document.querySelector('input[name="value_source"]:checked');
      return c ? c.value : null;
    };
    const syncValue = () => { if (valueField) valueField.hidden = source() !== "entered"; };
    for (const r of sources) r.addEventListener("change", syncValue);
    syncValue();
    if (form && $("d-fields")) {
      const kind = form.dataset.kind;
      destination.sync(kind);
      $("d-as").addEventListener("change", () => destination.sync(kind));
    }
    if (form) {
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        KH.clearError();
        const btn = $("approve-btn");
        const dur = $("t-for");
        const input = {
          duration_secs: Number(dur.value) * Number(dur.dataset.unit),
          uses: Number($("t-uses").value),
        };
        const opts = { box: "card-terms", list: "card-terms-list" };
        if ($("nk-name")) {
          input.new_key = {
            name: $("nk-name").value,
            folder: $("nk-folder").value || null,
            tier: "brokered",
            admin: $("nk-admin").checked,
            value_source: source(),
            destination: destination.read(),
          };
          if (source() === "entered") {
            if (!$("nk-value").value) {
              KH.showError(new Error("Give the new key's value, or choose Generate one."));
              return;
            }
            const login = form.dataset.kind === "login";
            if (login && !$("nk-user").value) {
              KH.showError(new Error("Give the username."));
              return;
            }
            opts.value = login
              ? JSON.stringify({ username: $("nk-user").value, password: $("nk-value").value })
              : $("nk-value").value;
          }
        }
        busy(btn, true);
        try {
          if (input.new_key && !(await destination.check(form.dataset.kind))) return;
          await stepUp("request.approve", form.dataset.request, input, opts);
          if ($("nk-value")) $("nk-value").value = "";
          window.location.assign("/");
        } catch (e) {
          KH.showError(e);
        } finally {
          busy(btn, false);
        }
      });
    }
  }

  // Keys: narrow the list while typing. Everything stays on the page.
  if (page === "keys" && $("find")) {
    const rows = [...document.querySelectorAll("#keys [data-find]")];
    const text = rows.map((r) => r.dataset.find.toLowerCase());
    $("find-field").hidden = false;
    $("find").addEventListener("input", () => {
      const words = $("find").value.toLowerCase().split(/\s+/).filter(Boolean);
      let n = 0;
      rows.forEach((r, i) => {
        r.hidden = !words.every((w) => text[i].includes(w));
        if (!r.hidden) n += 1;
      });
      for (const g of document.querySelectorAll("#keys [data-group]")) g.hidden = words.length > 0 && !g.querySelector("[data-find]:not([hidden])");
      $("find-says").textContent = words.length ? `${n} of ${rows.length} keys` : "";
    });
  }

  // The name of a new folder shows only while "New folder" is chosen.
  const folder = $("k-folder");
  if (folder && $("k-new-folder")) {
    const sync = () => {
      const isNew = folder.value === "new";
      $("k-new-folder-field").hidden = !isNew;
      $("k-new-folder").required = isNew;
    };
    folder.addEventListener("change", sync);
    sync();
  }

  if (page === "key-new") {
    // Show only the value fields that fit the kind and where the value comes from.
    const kind = $("k-kind");
    const web = () => ["password", "login", "api_key", "token"].includes(kind.value);
    const use = (v) => document.querySelector(`input[name="lend"][value="${v}"]`);
    const lent = () => web() && use("broker").checked;
    const decoy = () => use("decoy").checked;
    // Whether "Only keep it" was chosen here, for a kind that cannot be sent.
    let kept = false;
    const sync = () => {
      $("k-broker").hidden = !web();
      if (!web() && use("broker").checked) {
        use("store").checked = true;
        kept = true;
      } else if (web() && kept) {
        if (use("store").checked) use("broker").checked = true;
        kept = false;
      }
      $("k-not-web").hidden = web() || decoy();
      $("k-decoy").hidden = !decoy();
      $("k-value-set").hidden = decoy();
      $("k-admin").hidden = decoy();
      $("d-fields").hidden = !lent();
      destination.sync(kind.value);
      const login = kind.value === "login";
      const c = document.querySelector('input[name="value_source"]:checked');
      const entered = !c || c.value === "entered";
      $("k-user-field").hidden = !login;
      $("k-value-field").hidden = login || !entered;
      $("k-pass-field").hidden = !login || !entered;
    };
    kind.addEventListener("change", sync);
    for (const r of document.querySelectorAll('input[name="value_source"], input[name="lend"]')) r.addEventListener("change", sync);
    $("d-as").addEventListener("change", sync);
    sync();
    // Checked first, so a warning shows while the value is still in the form.
    const form = $("new-key");
    form.addEventListener("submit", async (ev) => {
      if (!lent()) return;
      ev.preventDefault();
      KH.clearError();
      busy($("add-key"), true);
      try {
        if (await destination.check(kind.value)) form.submit();
      } catch (e) {
        KH.showError(e);
      } finally {
        busy($("add-key"), false);
      }
    });
  }

  if (page === "key-destination") {
    const form = $("destination");
    if (form) {
      const kind = form.dataset.kind;
      destination.sync(kind);
      $("d-as").addEventListener("change", () => destination.sync(kind));
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        KH.clearError();
        const btn = $("destination-btn");
        busy(btn, true);
        try {
          if (!(await destination.check(kind))) return;
          await stepUp("key.destination", form.dataset.key, { destination: destination.read() }, { box: "destination-terms", list: "destination-terms-list" });
          window.location.assign("/keys");
        } catch (e) {
          KH.showError(e);
        } finally {
          busy(btn, false);
        }
      });
    }
  }

  // "Let it go on" on a paused loan. It gives access back, so it needs a passkey.
  for (const btn of document.querySelectorAll(".loan-resume")) {
    btn.addEventListener("click", async () => {
      KH.clearError();
      busy(btn, true);
      try {
        await stepUp("loan.resume", btn.dataset.loan, {}, { box: "resume-terms", list: "resume-terms-list" });
        window.location.reload();
      } catch (e) {
        KH.showError(e);
      } finally {
        busy(btn, false);
      }
    });
  }

  if (page === "key-move") {
    $("move").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      KH.clearError();
      const btn = $("move-btn");
      busy(btn, true);
      try {
        await stepUp("key.move", $("move").dataset.key, { folder: folder.value, new_folder: $("k-new-folder").value }, { box: "move-terms", list: "move-terms-list" });
        window.location.assign("/keys");
      } catch (e) {
        KH.showError(e);
      } finally {
        busy(btn, false);
      }
    });
  }

  if (page === "finding" && $("expect")) {
    const form = $("expect");
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      KH.clearError();
      const btn = $("expect-btn");
      busy(btn, true);
      try {
        const input = { program: $("e-program").value, days: Number($("e-days").value) };
        const r = await stepUp("watch.expect", form.dataset.finding, input);
        window.location.assign(r.next);
      } catch (e) {
        KH.showError(e);
      } finally {
        busy(btn, false);
      }
    });
  }

  if (page === "watcher") {
    const form = $("connect");
    if (form) {
      const format = $("w-format");
      const url = $("w-url");
      const usual = [...format.options].map((o) => o.dataset.url);
      // An address that the person gave stays. Claude Code has its own address and its own login.
      const local = () => format.value === "claude_code";
      const fields = () => {
        $("w-claude-code").hidden = !local();
        for (const id of ["w-url", "w-key"]) {
          $(`${id}-field`).hidden = local();
          $(id).disabled = local();
        }
      };
      fields();
      format.addEventListener("change", fields);
      format.addEventListener("change", () => { if (url.value === "" || usual.includes(url.value)) url.value = usual[format.selectedIndex]; });
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        KH.clearError();
        const btn = $("connect-btn");
        busy(btn, true);
        $("connect-wait").hidden = false;
        try {
          const input = {
            format: format.value, url: url.value, model: $("w-model").value,
            reviews_a_day: Number($("w-reviews").value), tokens_a_day: Number($("w-tokens").value),
          };
          const r = await stepUp("watch.connect", null, input, { value: local() ? undefined : $("w-key").value, box: "connect-terms", list: "connect-terms-list" });
          $("w-key").value = "";
          window.location.assign(r.next);
        } catch (e) {
          KH.showError(e);
        } finally {
          busy(btn, false);
          $("connect-wait").hidden = true;
        }
      });
    }
    const off = $("disconnect-btn");
    if (off) {
      off.addEventListener("click", async () => {
        KH.clearError();
        busy(off, true);
        try {
          const r = await stepUp("watch.disconnect", null, {}, { box: "disconnect-terms", list: "disconnect-terms-list" });
          window.location.assign(r.next);
        } catch (e) {
          KH.showError(e);
          busy(off, false);
        }
      });
    }
  }

  if (page === "key-replace") {
    const form = $("replace");
    if (form) {
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        KH.clearError();
        const btn = $("replace-btn");
        let value;
        if (form.dataset.login === "1") {
          value = JSON.stringify({ username: $("r-user").value, password: $("r-pass").value });
        } else {
          value = $("r-value").value;
        }
        busy(btn, true);
        try {
          const r = await stepUp("key.replace_value", form.dataset.key, {}, { value, box: "replace-terms", list: "replace-terms-list" });
          for (const id of ["r-value", "r-pass"]) if ($(id)) $(id).value = "";
          window.location.assign(r.next || "/keys");
        } catch (e) {
          KH.showError(e);
        } finally {
          busy(btn, false);
        }
      });
    }
  }

  if (page === "identity") {
    const resume = $("resume");
    if (resume) {
      resume.addEventListener("click", async () => {
        KH.clearError();
        busy(resume, true);
        try {
          await stepUp("identity.resume", resume.dataset.identity, {}, { box: "resume-terms", list: "resume-terms-list" });
          window.location.reload();
        } catch (e) {
          KH.showError(e);
        } finally {
          busy(resume, false);
        }
      });
    }
    // Issue or replace the token. It comes back once, in the finish's answer, and is shown until the page is left.
    const issue = $("issue-token");
    issue.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      KH.clearError();
      const btn = $("issue-token-btn");
      busy(btn, true);
      try {
        const input = { days: Number($("t-days").value), machine: $("t-machine").value.trim() || null };
        const r = await stepUp("token.issue", issue.dataset.identity, input, { box: "token-terms", list: "token-terms-list" });
        $("enrollment-token").textContent = r.token;
        $("token-terms").hidden = true;
        $("new-token").hidden = false;
        issue.hidden = true;
      } catch (e) {
        KH.showError(e);
      } finally {
        busy(btn, false);
      }
    });
    const form = $("ceiling");
    const minute = (t) => {
      const [h, m] = (t || "00:00").split(":").map(Number);
      return h * 60 + m;
    };
    const checked = (name) =>
      Array.from(document.querySelectorAll(`#ceiling input[name="${name}"]:checked`), (i) => i.value);
    const ceiling = () => {
      const tier = document.querySelector('#ceiling input[name="tier"]:checked');
      return {
        max_terms: {
          duration_secs: Number($("c-ttl").value) * Number($("c-ttl-unit").value),
          uses: Number($("c-uses").value),
        },
        max_open_loans: Number($("c-open").value),
        scope: { folders: checked("folder"), keys: checked("key") },
        max_tier: tier ? tier.value : "brokered",
        new_key_kinds: checked("kind"),
        allow_ssh: $("c-ssh").checked,
        allow_admin: $("c-admin").checked,
        max_requests_per_hour: $("c-rate").value ? Number($("c-rate").value) : null,
        max_refusals_per_hour: $("c-refused").value ? Number($("c-refused").value) : null,
        hours: $("c-any").checked ? null : { start: minute($("c-from").value), end: minute($("c-to").value) },
      };
    };
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      KH.clearError();
      const saved = $("saved");
      saved.hidden = true;
      const btn = $("ceiling-save");
      busy(btn, true);
      try {
        const c = ceiling();
        const id = form.dataset.identity;
        const r = await KH.post(`/identities/${encodeURIComponent(id)}/ceiling`, c);
        if (r.needs_passkey) {
          await stepUp("identity.ceiling", id, c, { box: "ceiling-terms", list: "ceiling-terms-list" });
          window.location.reload();
          return;
        }
        saved.textContent = r.saved ? "Saved. It applies now." : "Nothing changed.";
        saved.hidden = false;
        if (r.saved) window.location.reload();
      } catch (e) {
        KH.showError(e);
      } finally {
        busy(btn, false);
      }
    });
  }

  // The card for a run as root. Its only script is the passkey call.
  if (page === "run" && $("approve-run")) {
    const btn = $("approve-run");
    btn.addEventListener("click", async () => {
      KH.clearError();
      busy(btn, true);
      try {
        await stepUp("root.approve", btn.dataset.run, {}, { box: "run-terms", list: "run-terms-list" });
        window.location.reload();
      } catch (e) {
        KH.showError(e);
        busy(btn, false);
      }
    });
  }

  // The cards for a folder, for SSH access and for a delivery: the passkey call, with the minutes the owner gives if the
  // card has them.
  for (const [kind, action] of [["folder", "grant.approve"], ["visit", "ssh.approve"], ["delivery", "delivery.approve"]]) {
    const btn = $(`approve-${kind}`);
    if (page !== kind || !btn) continue;
    btn.addEventListener("click", async () => {
      KH.clearError();
      busy(btn, true);
      try {
        const field = $("minutes");
        const input = {};
        if (field) {
          input.minutes = Number(field.value);
          if (field.value === "" || !Number.isInteger(input.minutes) || input.minutes < 1 || input.minutes > Number(field.max)) {
            throw new Error(`Give a whole number of minutes from 1 to ${field.max}.`);
          }
        }
        await stepUp(action, btn.dataset[kind], input, { box: `${kind}-terms`, list: `${kind}-terms-list` });
        window.location.reload();
      } catch (e) {
        KH.showError(e);
        busy(btn, false);
      }
    });
  }

  // A changed key's new value for its services: one signature for every machine that is ready. While a machine hasn't
  // answered, the page looks again, but not under a passkey's prompt.
  if (page === "key-deliveries") {
    const btn = $("approve-again");
    let again = null;
    if ($("asking")) again = setTimeout(() => window.location.reload(), 4000);
    if (btn) {
      btn.addEventListener("click", async () => {
        clearTimeout(again);
        KH.clearError();
        busy(btn, true);
        try {
          const input = { deliveries: btn.dataset.deliveries.split(" ") };
          await stepUp("delivery.renew", btn.dataset.key, input, { box: "again-terms", list: "again-terms-list" });
          window.location.reload();
        } catch (e) {
          KH.showError(e);
          busy(btn, false);
        }
      });
    }
  }

  // A button that asks for one signature, without any choices.
  for (const btn of document.querySelectorAll("[data-step-up]")) {
    btn.addEventListener("click", async () => {
      KH.clearError();
      busy(btn, true);
      try {
        const r = await stepUp(btn.dataset.stepUp, btn.dataset.subject, {}, { box: "look-terms-list", list: "look-terms-list" });
        const done = $(btn.dataset.done);
        if (!done) {
          window.location.assign(r.next || window.location.href);
          return;
        }
        done.hidden = false;
      } catch (e) {
        KH.showError(e);
        busy(btn, false);
      }
    });
  }

  if (page === "machines") {
    // The code comes back once, in the finish's answer, and is shown until the page is left.
    const form = $("enrol");
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      KH.clearError();
      const btn = $("enrol-btn");
      busy(btn, true);
      try {
        const r = await stepUp("host.enrol", null, { name: $("m-name").value }, { box: "enrol-terms", list: "enrol-terms-list" });
        $("code").textContent = r.code;
        $("enrol-next").href = `/machines/${encodeURIComponent(r.host)}/rules`;
        $("enrol-terms").hidden = true;
        $("enrol-code").hidden = false;
        form.hidden = true;
      } catch (e) {
        KH.showError(e);
      } finally {
        busy(btn, false);
      }
    });
    for (const btn of document.querySelectorAll(".vouch")) {
      btn.addEventListener("click", async () => {
        KH.clearError();
        busy(btn, true);
        try {
          await stepUp("host.trust", btn.dataset.passkey, {}, { box: "vouch-terms", list: "vouch-terms-list" });
          window.location.reload();
        } catch (e) {
          KH.showError(e);
          busy(btn, false);
        }
      });
    }
  }

  // A machine's rules: the form is read into JSON, the server checks it and says what changes, and a passkey signs it.
  if (page === "machine-rules") {
    const form = $("rules");
    const review = $("review");
    const f = (row, name) => row.querySelector(`[data-f="${name}"]`);
    const rows = (box, kind) => Array.from(box.querySelectorAll(`[data-row="${kind}"]`));
    const lines = (field) => field.value.split("\n").filter((l) => l.trim() !== "");
    const make = (tag, text, cls) => {
      const el = document.createElement(tag);
      if (text !== undefined) el.textContent = text;
      if (cls) el.className = cls;
      return el;
    };
    const whole = (field, what) => {
      const n = Number(field.value);
      if (field.value === "" || !Number.isSafeInteger(n)) throw new Error(`${what} must be a whole number.`);
      return n;
    };
    const nameOf = (row) => f(row, "name").value.trim();
    // What an account may ask for by name: the row's kind, the box with all of them, where an account keeps its ticks, and
    // the field that shows them.
    const NAMED = {
      task: { all: "tasks", may: "may", none: "No tasks yet." },
      delivery: { all: "deliveries", may: "may-deliver", none: "No deliveries yet." },
    };

    // Each account's boxes follow the tasks and deliveries on the page.
    const syncGrants = () => Object.keys(NAMED).forEach(syncNamed);
    const syncNamed = (kind) => {
      const { all, may, none } = NAMED[kind];
      const names = [...new Set(rows($(all), kind).map(nameOf).filter(Boolean))];
      for (const g of rows($("grants"), "grant")) {
        const has = new Set(g.dataset[all].split(" "));
        const box = f(g, may);
        box.replaceChildren();
        for (const n of names) {
          const label = make("label", undefined, "kh-check");
          const tick = make("input");
          tick.type = "checkbox";
          tick.value = n;
          tick.checked = has.has(n);
          tick.addEventListener("change", () => {
            g.dataset[all] = Array.from(box.querySelectorAll("input:checked"), (i) => i.value).join(" ");
          });
          label.append(tick, make("span", n));
          box.append(label);
        }
        if (names.length === 0) box.append(make("p", none, "kh-muted"));
      }
    };
    // What a folded row says about itself.
    const many = (n, one, more) => (n === 0 ? "" : n === 1 ? `1 ${one}` : `${n} ${more}`);
    const about = {
      task: (row) => [f(row, "title").value.trim() || nameOf(row) || "New task", nameOf(row)],
      delivery: (row) => {
        const key = f(row, "key");
        const what = key.value === "" ? "" : key.selectedOptions[0].dataset.name ?? row.dataset.keyName;
        return [nameOf(row) || "New delivery", [what, f(row, "service").value.trim()].filter(Boolean).join(" to ")];
      },
      grant: (row) => {
        const ticks = (name) => f(row, name).querySelectorAll("input:checked").length;
        const account = f(row, "account").value.trim();
        return [f(row, "identity").selectedOptions[0]?.textContent ?? "New account", [
          account && `account ${account}`,
          many(ticks("may"), "task", "tasks"),
          f(row, "one-off").checked ? "one-off commands" : "",
          many(rows(row, "folder").length, "folder", "folders"),
          f(row, "ssh").checked ? "SSH" : "",
          many(ticks("may-deliver"), "delivery", "deliveries"),
        ].filter(Boolean).join(", ")];
      },
    };
    const top = () => [...rows($("grants"), "grant"), ...rows($("tasks"), "task"), ...rows($("deliveries"), "delivery")];
    const syncSays = () => {
      for (const row of top()) {
        const [name, says] = about[row.dataset.row](row);
        f(row, "says-name").textContent = name;
        f(row, "says").textContent = says;
        if (row.dataset.row === "task") f(row, "runs").replaceChildren(...runs(row));
      }
    };
    // The command as it runs, with the owner's variables on lines of their own before it. An argument with a space in it
    // gets quotes, so that each stands apart.
    const runs = (row) => {
      const parts = [...lines(f(row, "env")).map((l) => `${l}\n`), f(row, "program").value.trim() || "…"];
      for (const arg of lines(f(row, "args"))) {
        const [, fixed, blank] = arg.match(/^(.*?)(\{[^{}]*\})?$/);
        const quote = /\s/.test(arg) ? '"' : "";
        parts.push(` ${quote}${fixed}`);
        if (blank) parts.push(make("u", blank));
        parts.push(quote);
      }
      return parts;
    };
    const syncInput = (row) => {
      for (const part of row.querySelectorAll("[data-for]")) part.hidden = part.dataset.for !== f(row, "kind").value;
    };
    const wire = (row) => {
      if (row.dataset.row === "input" || row.dataset.row === "delivery") {
        syncInput(row);
        f(row, "kind").addEventListener("change", () => syncInput(row));
      }
      if (row.dataset.row === "grant") {
        // The key goes with the AI: the one it showed Keyholder last is filled in, for the owner to compare.
        const known = () => f(row, "identity").selectedOptions[0]?.dataset.sshKey ?? "";
        f(row, "ssh").addEventListener("change", (ev) => {
          f(row, "ssh-parts").hidden = !ev.target.checked;
          if (ev.target.checked && f(row, "ssh-key").value === "") f(row, "ssh-key").value = known();
        });
        f(row, "identity").addEventListener("change", () => {
          f(row, "ssh-key").value = f(row, "ssh").checked ? known() : "";
        });
      }
      if (row.dataset.row in NAMED) {
        const { all } = NAMED[row.dataset.row];
        const name = f(row, "name");
        name.dataset.was = nameOf(row);
        name.addEventListener("change", () => {
          // One that gets a new name keeps its ticks.
          for (const g of rows($("grants"), "grant")) {
            g.dataset[all] = g.dataset[all].split(" ").map((t) => (t && t === name.dataset.was ? nameOf(row) : t)).join(" ");
          }
          name.dataset.was = nameOf(row);
          syncGrants();
        });
        for (const i of rows(row, "input")) wire(i);
      }
    };
    const add = (kind, box) => {
      const row = $(`blank-${kind}`).content.firstElementChild.cloneNode(true);
      box.append(row);
      wire(row);
      syncGrants();
      const fold = row.querySelector("details");
      if (fold) fold.open = true;
      syncSays();
      row.querySelector("input").focus();
    };
    top().forEach(wire);
    syncGrants();
    syncSays();
    $("add-task").addEventListener("click", () => add("task", $("tasks")));
    $("add-delivery").addEventListener("click", () => add("delivery", $("deliveries")));
    $("add-grant").addEventListener("click", () => add("grant", $("grants")));
    // Anything that changes the form makes the review old, with the answers given in it.
    const old = () => {
      review.hidden = true;
      $("questions").replaceChildren();
    };
    form.addEventListener("click", (ev) => {
      if (ev.target.closest('[data-add="folder"]')) add("folder", f(ev.target.closest('[data-row="grant"]'), "folders"));
      if (ev.target.closest('[data-add="input"]')) add("input", f(ev.target.closest('[data-row="task"]'), "inputs"));
      if (ev.target.closest("[data-drop]")) {
        ev.target.closest("[data-row]").remove();
        syncGrants();
        syncSays();
      }
      if (ev.target.closest("[data-add], [data-drop], #add-task, #add-delivery, #add-grant")) old();
    });
    form.addEventListener("input", old);
    form.addEventListener("input", syncSays);
    form.addEventListener("change", syncSays);

    const put = (into, key, value, what) => {
      if (!key) throw new Error(`Give every ${what} a name.`);
      if (Object.hasOwn(into, key)) throw new Error(`There are two with the name ${key}. Give each ${what} its own.`);
      into[key] = value;
    };
    const readInput = (row) => {
      const type = f(row, "kind").value;
      if (type === "choice") return { type, values: lines(f(row, "values")) };
      if (type === "int") return { type, min: whole(f(row, "min"), "The lowest number"), max: whole(f(row, "max"), "The highest number") };
      return { type };
    };
    const read = () => {
      const rules = { accounts: Object.create(null), tasks: Object.create(null), alarms: lines($("alarms")).map((l) => l.trim()), leave_out: lines($("leave-out")).map((l) => l.trim()), deliveries: Object.create(null) };
      for (const t of rows($("tasks"), "task")) {
        const inputs = Object.create(null);
        for (const i of rows(t, "input")) put(inputs, f(i, "iname").value.trim(), readInput(i), "blank");
        const env = Object.create(null);
        for (const l of lines(f(t, "env"))) {
          const at = l.indexOf("=");
          if (at < 1) throw new Error(`Write each variable as NAME=value, not ${l}.`);
          put(env, l.slice(0, at), l.slice(at + 1), "variable");
        }
        put(rules.tasks, nameOf(t), {
          title: f(t, "title").value.trim(),
          program: f(t, "program").value.trim(),
          args: lines(f(t, "args")),
          inputs,
          env,
          dir: f(t, "dir").value.trim(),
          timeout_secs: whole(f(t, "timeout"), "The seconds a task may run"),
        }, "task");
      }
      for (const d of rows($("deliveries"), "delivery")) {
        const key = f(d, "key");
        if (key.value === "") throw new Error("Choose a key for every delivery.");
        put(rules.deliveries, nameOf(d), {
          key: key.value,
          // The rule keeps the name that the key had, so that a new name of the key alone changes nothing.
          key_name: key.value === d.dataset.key ? d.dataset.keyName : key.selectedOptions[0].dataset.name,
          service: f(d, "service").value.trim(),
          to: f(d, "kind").value === "credential"
            ? { as: "credential", name: f(d, "credential").value.trim() }
            : { as: "file", path: f(d, "path").value.trim(), reader: { [f(d, "reader-kind").value]: f(d, "reader").value.trim() } },
          restart: f(d, "restart").checked,
        }, "delivery");
      }
      for (const g of rows($("grants"), "grant")) {
        const folders = Object.create(null);
        for (const d of rows(g, "folder")) {
          put(folders, f(d, "path").value.trim(), { write: f(d, "write").checked, max_minutes: whole(f(d, "minutes"), "The minutes for a folder") }, "folder");
        }
        const account = f(g, "account").value.trim();
        const grant = {
          identity: f(g, "identity").value,
          tasks: Array.from(f(g, "may").querySelectorAll("input:checked"), (i) => i.value),
          deliveries: Array.from(f(g, "may-deliver").querySelectorAll("input:checked"), (i) => i.value),
          one_off: f(g, "one-off").checked,
          folders,
        };
        if (f(g, "ssh").checked) {
          grant.ssh = {
            key: f(g, "ssh-key").value.trim(),
            max_minutes: whole(f(g, "ssh-minutes"), "The minutes for SSH"),
            from: lines(f(g, "ssh-from")).map((l) => l.trim()),
          };
        }
        put(rules.accounts, account, grant, "account");
      }
      return rules;
    };

    const machine = form.dataset.machine;
    const after = Number(form.dataset.after);
    let checked = null;
    const syncSign = () => {
      $("sign-btn").disabled = checked === null || $("questions").querySelector("input:not(:checked)") !== null;
    };
    const ask = (title, notes, answer) => {
      const box = make("div", undefined, "kh-rule");
      box.append(make("p", title));
      for (const n of notes) box.append(make("p", n, "kh-muted"));
      const label = make("label", undefined, "kh-check");
      const tick = make("input");
      tick.type = "checkbox";
      tick.addEventListener("change", syncSign);
      label.append(tick, make("span", answer));
      box.append(label);
      $("questions").append(box);
    };
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      KH.clearError();
      old();
      checked = null;
      const btn = $("review-btn");
      busy(btn, true);
      try {
        const rules = read();
        const r = await KH.post(`/machines/${encodeURIComponent(machine)}/rules/check`, { rules, after });
        if (r.changes.length === 0) throw new Error("Nothing changed.");
        checked = rules;
        $("changes").replaceChildren(...r.changes.map((l) => {
          const li = make("li");
          li.append(make("code", l));
          return li;
        }));
        for (const t of r.tasks) {
          ask(`${t.name}: does ${t.command} run or install anything the AI can change?`,
            [...t.warnings, "Think of scripts, settings and folders its account can write to. If it can change one, it can become root with this task."],
            "No, nothing the AI can change");
        }
        for (const a of r.one_off) {
          ask(`${a} may ask for any command.`, ["You are the only check on what it asks for."], "I will read each command whole before I approve it");
        }
        for (const w of r.writes) {
          ask(`${w.account} may ask to change ${w.path}.`,
            ["If you, a service or a schedule starts a program or script from there, the AI decides what it does."],
            "I know what is started from there");
        }
        for (const k of r.ssh_keys) {
          ask(`${k.identity} may ask to log in as ${k.account}, with the key ${k.fingerprint}.`,
            ["Run kh ssh key on the AI's machine and compare. With another key, someone else could log in when you approve."],
            "It shows the same there");
        }
        for (const d of r.deliveries) {
          ask(`${d.name}: could the AI make ${d.service} show it the value of ${d.key}?`,
            ["The machine checks that the AI can't change the service. It can't check what the service does. An app with a debug page, or one that logs its settings, gives the value away."],
            "No, it keeps the value to itself");
        }
        $("widens").hidden = !r.widens;
        $("rules-terms").hidden = true;
        syncSign();
        review.hidden = false;
        review.focus();
      } catch (e) {
        KH.showError(e);
        $("error").scrollIntoView({ block: "center" });
      } finally {
        busy(btn, false);
      }
    });
    $("sign-btn").addEventListener("click", async () => {
      KH.clearError();
      busy($("sign-btn"), true);
      try {
        await stepUp("root.policy", null, { machines: { [machine]: checked }, after }, { box: "rules-terms", list: "rules-terms-list" });
        window.location.assign(`/machines/${encodeURIComponent(machine)}`);
      } catch (e) {
        KH.showError(e);
        $("error").scrollIntoView({ block: "center" });
        syncSign();
      }
    });
  }

  if (page === "settings") {
    $("add-passkey").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      KH.clearError();
      try {
        const { grant } = await stepUp("passkey.add", null, { nickname: $("nickname").value });
        await register("/settings/passkeys/register/start", { grant }, "/settings/passkeys/register/finish");
        window.location.reload();
      } catch (e) {
        KH.showError(e);
      }
    });
    for (const btn of document.querySelectorAll(".remove-passkey")) {
      btn.addEventListener("click", async () => {
        KH.clearError();
        try {
          const r = await stepUp("passkey.remove", btn.dataset.id);
          window.location.assign(r.next);
        } catch (e) {
          KH.showError(e);
        }
      });
    }
    // The URL is a secret: only its server is in the signed terms, and the URL goes in the finish.
    const addChannel = $("add-channel");
    if (addChannel) {
      addChannel.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        KH.clearError();
        const btn = $("add-channel-btn");
        busy(btn, true);
        try {
          const value = $("ch-url").value.trim();
          const kind = addChannel.querySelector('input[name="kind"]:checked').value;
          const r = await stepUp("alerts.add", null, { kind, name: $("ch-name").value, server: new URL(value).origin }, { value });
          window.location.assign(r.next);
        } catch (e) {
          KH.showError(e);
        } finally {
          busy(btn, false);
        }
      });
    }
    for (const btn of document.querySelectorAll(".scope-channel")) {
      btn.addEventListener("click", async () => {
        KH.clearError();
        try {
          const r = await stepUp("alerts.scope", btn.dataset.id, { important_only: btn.dataset.important === "true" });
          window.location.assign(r.next);
        } catch (e) {
          KH.showError(e);
        }
      });
    }
    for (const btn of document.querySelectorAll(".remove-channel")) {
      btn.addEventListener("click", async () => {
        KH.clearError();
        try {
          const r = await stepUp("alerts.remove", btn.dataset.id);
          window.location.assign(r.next);
        } catch (e) {
          KH.showError(e);
        }
      });
    }
    $("rotate-recovery").addEventListener("click", async () => {
      KH.clearError();
      try {
        const r = await stepUp("recovery.rotate");
        const out = $("new-recovery-code");
        out.textContent = `New recovery code: ${r.recovery_code}\nSave it now. It is not shown again.`;
        out.hidden = false;
      } catch (e) {
        KH.showError(e);
      }
    });
  }
});
