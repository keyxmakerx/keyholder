// Passkey helpers shared by every page. No inline script: this file is loaded with a CSP of script-src 'self'.
"use strict";

window.KH = (() => {
  const toBuf = (s) => {
    const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
    const pad = b64.length % 4 ? "=".repeat(4 - (b64.length % 4)) : "";
    const bin = atob(b64 + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  };
  const toB64 = (buf) => {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const csrf = () => document.querySelector('meta[name="csrf-token"]').content;

  async function post(url, body) {
    const r = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "content-type": "application/json", "x-csrf-token": csrf() },
      body: JSON.stringify(body || {}),
    });
    const text = await r.text();
    if (!r.ok) throw new Error(text || `Request failed (${r.status})`);
    return text ? JSON.parse(text) : {};
  }

  async function create(options) {
    const pk = options.publicKey;
    pk.challenge = toBuf(pk.challenge);
    pk.user.id = toBuf(pk.user.id);
    for (const c of pk.excludeCredentials || []) c.id = toBuf(c.id);
    const cred = await navigator.credentials.create({ publicKey: pk });
    return {
      id: cred.id,
      rawId: toB64(cred.rawId),
      type: cred.type,
      response: {
        attestationObject: toB64(cred.response.attestationObject),
        clientDataJSON: toB64(cred.response.clientDataJSON),
        transports: cred.response.getTransports ? cred.response.getTransports() : undefined,
      },
      extensions: cred.getClientExtensionResults(),
    };
  }

  async function get(options) {
    const pk = options.publicKey;
    pk.challenge = toBuf(pk.challenge);
    for (const c of pk.allowCredentials || []) c.id = toBuf(c.id);
    const cred = await navigator.credentials.get({ publicKey: pk });
    const r = cred.response;
    return {
      id: cred.id,
      rawId: toB64(cred.rawId),
      type: cred.type,
      response: {
        authenticatorData: toB64(r.authenticatorData),
        clientDataJSON: toB64(r.clientDataJSON),
        signature: toB64(r.signature),
        userHandle: r.userHandle ? toB64(r.userHandle) : null,
      },
      extensions: cred.getClientExtensionResults(),
    };
  }

  function explain(err) {
    if (err && err.name === "NotAllowedError") return "The passkey prompt was closed or timed out. Try again.";
    if (err && err.name === "InvalidStateError") return "That authenticator already has a passkey for Keyholder.";
    return (err && err.message) || "Something went wrong.";
  }

  function showError(err) {
    const el = document.getElementById("error");
    if (!el) return;
    const p = document.createElement("p");
    p.textContent = explain(err);
    el.replaceChildren(p);
    el.hidden = false;
    el.scrollIntoView({ block: "nearest" });
  }

  function clearError() {
    const el = document.getElementById("error");
    if (el) el.hidden = true;
  }

  return { post, create, get, showError, clearError };
})();
