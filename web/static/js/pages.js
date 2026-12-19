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
  async function stepUp(action, subject, input) {
    const start = await KH.post("/auth/step-up/start", { action, subject, input: input || {} });
    const box = $("terms");
    const list = $("terms-list");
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
    return KH.post("/auth/step-up/finish", { action, ceremony: start.ceremony, credential });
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

  if (page === "setup-recovery") {
    const p = $("print-sheet");
    if (p) p.addEventListener("click", () => window.print());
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
