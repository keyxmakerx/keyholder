# Login, step-up and setup

How a person gets into Keyholder, how an approval is tied to what was approved, and how to get back in after
losing every passkey. Spec sections 4.1 and 6.2; threat model rules 3, 6 and 7.

## The web shell

Every response carries a strict Content Security Policy:

```
default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self';
manifest-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'
```

There is no inline script or style anywhere. The pages use the product stylesheet `web/static/css/keyholder.css`
and its components, the scripts in `web/static/js/`, and the bundled fonts in `web/static/fonts/` (Inter and
JetBrains Mono, both under the SIL Open Font License). All of them are compiled into the binary and served
at `/static/`. Nothing is loaded from another origin, and `tests/web/check-static.sh` checks the templates as
well as `web/`.

Each request goes through these checks, in order:

1. **Host.** The `Host` header must equal the host of `KEYHOLDER_ORIGIN`. Anything else gets 421, which stops DNS
   rebinding.
2. **Origin.** A request that changes something (anything but GET, HEAD and OPTIONS) must carry
   `Origin: <KEYHOLDER_ORIGIN>`, and `Sec-Fetch-Site: same-origin` when the browser sends that header.
3. **Credentials apart.** `/api/` requests lose their `Cookie` header; every other request loses
   `Authorization`. The API ignores cookies and the UI ignores bearer tokens.
4. **Body size.** At most 16 KiB. Two routes take 512 KiB, because a machine's root rules may be long: checking those
   rules, and starting a step-up. Both do nothing without a signed-in person.
5. **Session.** The cookie is `__Host-kh_session` with `Secure; HttpOnly; SameSite=Strict; Path=/`. Its value
   is 32 random bytes and only their SHA-256 is stored. A browser that isn't logged in gets a cookie but no row: its
   CSRF token is an HMAC of the cookie with a key made at every start. Person sessions end after 30 idle minutes or 12 hours.
   Logging in, entering the setup code and finishing recovery each replace the session with a new one.
   Removing a passkey ends every other session of that person and every step they had started, such as a passkey
   being added, in the same transaction as the removal. The session that removed it stays only if a different passkey
   approved it. It doesn't end what the passkey lent: Settings lists those keys, folders, SSH access and deliveries, with Take back, until they
   are over, and the alert says how many there are. Recovery ends all of the person's old sessions the same way, and Settings then names the passkeys that
   were there before it. **Log out everywhere** in Settings ends them all, the current one included. Adding a passkey
   sends an alert.
6. **CSRF.** Every session has a token. A changing request must send it as `X-CSRF-Token` (from scripts) or as
   the `_csrf` form field, and it is compared in constant time.

A refusal is one line of plain text. A browser opening a page gets it as a page with a link home instead
(`web/lost.rs`). An address with a stray trailing `/`, and one that only takes a form, such as a finished wizard step,
redirects to where the person belongs.

`KEYHOLDER_ORIGIN` must be `https://…`. Plain `http://` is accepted only for `localhost`, because browsers allow
passkeys nowhere else without TLS.

## Passkeys

Keyholder uses [webauthn-rs-core](https://docs.rs/webauthn-rs-core) 0.6 directly rather than the `webauthn-rs`
wrapper. Version 0.6 is pure Rust (0.5 needs OpenSSL, which `deny.toml` bans). The wrapper cannot express three
things Keyholder needs:

- **Discoverable credentials** with no username, so Bitwarden, 1Password, iCloud, Google and hardware keys all
  work.
- **User verification as an owner setting.** It is required by default. `keyholder no-pin` turns it off for
  authenticators that cannot do a PIN. The library's per-credential UV memory is cleared at registration, so
  the setting decides at every tap, and Keyholder records separately whether UV happened at registration.
- **Challenges that are not random** (see step-up).

Everything else (origin, RP id hash, signature, counter, user presence, a change in backup eligibility) is
checked by the library.

## Step-up: the signature covers the exact terms

Adding or removing a passkey or an alert channel, choosing which alerts a channel gets, and replacing the recovery code, each need a fresh passkey tap. Approving a request
will too (wave 2). Taking access away never does.

1. The server builds the **terms** from its own records, never from what the browser sends. They are a JSON
   array of `[key, value]` pairs, action first, for example
   `[["action","passkey.remove"],["person","p_…"],["person_name","Sam"],["passkey","pk_…"],["nickname","Laptop"],["created_at","…"]]`.
2. `terms_hash = SHA-256("keyholder.terms.v1" 0x00 terms_text)`, and the WebAuthn challenge is
   `SHA-256("keyholder.step_up.v1" 0x00 terms_hash nonce)` with a fresh 32-byte nonce. The page shows the terms
   before the tap.
3. At finish, the server checks that the signed client data carries exactly that challenge and verifies the
   assertion. Then, inside the same `BEGIN IMMEDIATE` write transaction that will apply the action, it
   **rebuilds the terms from its records again** and refuses if the hash changed, so nothing can change between
   the check and the write. Two removals started together cannot both leave a person with no passkey. A step-up for
   one action cannot finish another, and each ceremony is deleted the moment it is used, whether or not it
   succeeds.
4. The proof (terms text, hash, nonce, the signed assertion and the passkey's public key) goes into
   `step_up_proofs`, which triggers make append-only. The `auth.step_up` event holds the SHA-256 of the
   assertion, not the assertion.

Each action is a `StepUpAction` (`crates/kh-server/src/auth/actions.rs`) with four parts: `prepare` checks the
subject and the browser's `input` (for example a new passkey's nickname, kept on the ceremony as `input_json`),
`fields` reads the action's terms from the database, and `apply` makes the change inside the transaction. Every
action's terms start with `action`, `person` and `person_name`. The lending core adds `request.approve` the
same way.

Each proof also records `uv_required`: whether the ceremony demanded user verification (a PIN or fingerprint),
which is the instance setting at the start of the ceremony. `keyholder verify` re-checks every proof from the
database alone: the terms hash, the challenge derivation, the UV flag in the signed authenticator data when UV
was required, and the signature against the stored public key.

## The setup wizard

| Step | What happens |
| --- | --- |
| Setup code | `docker exec -it keyholder keyholder setup-code` prints a code that works once, for 15 minutes. Issuing one revokes the previous one, five wrong guesses revoke it, and codes are refused once an owner exists. |
| 1. Owner | A name and a discoverable passkey, with user verification required by default. |
| 2 and 3 | Connecting and checking the vault; these arrive with the vault client. |
| 4. Alerts | A webhook (Discord, Slack or any JSON receiver) or an ntfy topic. The wizard waits until a test arrives. URLs must be `https`, or `http` to a private IP; they are never shown in full or logged. |
| 5. Recovery sheet | Instance details, the recovery steps and a recovery code, shown once and stored as an Argon2id hash. |
| 6. AI identity | Optional. The enrollment token is shown once and stored as a SHA-256. It lasts 30 days and binds to the first address that uses it, within an hour. More identities can be added later from the AI identities page (see `docs/lending.md`, Agent tokens). |

The spec says the setup code is "printed in the container log". Threat model rule 6 says it must never reach the
log stack, and the container log is usually what the log stack reads. So the server only logs how to get a code,
and the code goes to the terminal that ran `keyholder setup-code`.

## Recovery commands

All run inside the container, print to the terminal that ran them, write an event and send an alert.

| Command | Does |
| --- | --- |
| `keyholder recover [--person NAME]` | Reads the recovery code from the terminal (never from the command line), uses it up, and prints a link that adds one passkey within 15 minutes. |
| `keyholder no-pin` / `--restore` | Stops requiring a PIN or fingerprint on each tap, after typing `no-pin` to confirm, or requires it again. |
| `keyholder verify` | Walks the event chain, compares it with the outside copy if one is set up, and re-verifies every step-up proof. |
| `keyholder setup-code` | See above. |
| `keyholder restored` | Run after a backup of the database was put back (see `deploy/README.md`). Lists the passkeys in this copy and removes the ones you pick, but never a person's last one. Then does the same with the machines. After typing `restored` to confirm, it ends every agent token, loan, waiting request and enrolment code, pauses every AI identity, deletes every session, marks a recovery code used unless it is the one the vault last knew, and writes `store.restored`. |
| `keyholder reset-owner` | The last resort when every passkey and the recovery sheet are lost. After typing `reset-owner` to confirm, it ends every loan (`shutdown`, by `recovery`), expires pending requests, pauses every AI identity, removes every person, passkey, session and unused recovery code, sets setup back to not complete, writes `recovery.owner_reset`, alerts every channel and prints a fresh setup code. Alert channels and history are kept. With a vault configured it first runs "Shut it all down": every loan token is revoked (or queued), and the vault is sealed. Lending stays shut down until an owner reopens it. |

## Storage

A webhook or ntfy URL is a credential: whoever holds it can post fake "approve this" messages into the channel the
approver trusts. So alert channel URLs are sealed with AES-256-GCM (`crates/kh-server/src/sealed.rs`, migration
`0102_sealed_alert_channels.sql`). The key is derived with HKDF-SHA256 from Keyholder's vault token file
(`KEYHOLDER_VAULT_TOKEN_FILE`, which must be outside the data directory), with salt `keyholder alert channels`
and info `KHA1 aes-256-gcm`, and the channel id is the associated data. Only the scheme and host are stored in
plain text, for display. If the vault token is replaced rather than renewed, sealed URLs no longer open: the
alerts page marks those channels "Can't be read", alerts to them fail with that reason, and they must be added
again. Without a vault configured, channels cannot be added.

Channels are managed in **Settings** after setup. Adding (`alerts.add`), removing one (`alerts.remove`) and choosing what it
gets (`alerts.scope`) each need a passkey. The signed terms name the channel and its server, never the URL, which comes with the finish and must be on
that server. Every channel is told about either change, a removed one included. `alert_deliveries` keeps how the last
message to each went, and the Now page names every channel that can't be read or didn't take its last message.

A channel gets every alert, or only the important ones. Which alerts are important is fixed in the code (`Weight` in
`crates/kh-server/src/alerts.rs`), and each alert has to say. Important is everything that needs the owner soon: an AI
waits for an approval, lending stopped or an AI was paused, something may be tampering or a break-in, a passkey, the
recovery, a channel or the AI service for reviews changed, or the vault, its backups or a machine needs a person. The
rest is an AI's token that expires in a week, a finding below "high", a vault that is open again, and an AI review that
reached its limit. A review that stopped or keeps failing is important: someone who wants to go unseen would stop it.
An AI's requests send one alert (`asks.rs`), and what the same AI asks in the five minutes after it sends none, as long
as something from before still waits.

The tables are in `crates/kh-store/migrations/0100_people_and_passkeys.sql`. Every change that matters writes
an event through `kh-store`'s `WriteTx` in the same transaction, with the `auth.*`, `setup.*`, `recovery.*`,
`alerts.*` and `identity.*` kinds listed in `crates/kh-server/src/events.rs`. Step 6 creates a row in the
`identities` table with `Ceiling::closed()`, so the new identity can ask for nothing until the owner sets a
ceiling.

## Known gaps

- Without a vault configured, `keyholder reset-owner` ends loans in the database only; there are no tokens it can
  reach. With one, it revokes them (see `docs/lending.md`).
- One address may start 30 logins and finish 10 in five minutes.
- Rate limits key on the client's address. Behind a reverse proxy that is the proxy, unless
  `KEYHOLDER_TRUSTED_PROXIES` names it.
