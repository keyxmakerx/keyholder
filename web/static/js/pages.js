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

  if (page === "key-new") {
    // Show only the value fields that fit the kind and where the value comes from.
    const kind = $("k-kind");
    const web = () => ["password", "login", "api_key", "token"].includes(kind.value);
    const lent = () => web() && document.querySelector('input[name="lend"]:checked').value === "broker";
    const sync = () => {
      $("k-lend").hidden = !web();
      $("k-not-web").hidden = web();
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
          await stepUp("key.replace_value", form.dataset.key, {}, { value, box: "replace-terms", list: "replace-terms-list" });
          for (const id of ["r-value", "r-pass"]) if ($(id)) $(id).value = "";
          window.location.assign("/keys");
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
          await stepUp("passkey.remove", btn.dataset.id);
          window.location.reload();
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
