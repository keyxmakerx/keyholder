# Threat model

This page says who Keyholder defends against, what each control stops, and what it does not. Every design
change that touches secrets, tokens, approvals or logs must keep this page true, or change it in the same pull
request.

It folds in the findings of the design review of 2026-12-19, the OpenBao behaviour verified in
[decision 0001](decisions/0001-per-key-loans-without-policy-writes.md), and the rework decided on 2026-12-21.

## The rule

**Keyholder never hands a stored secret to an agent.** No answer to an agent, success or error, holds a stored
value, and there is no setting that turns this off. An agent gets use of a service through Keyholder, a
short-lived credential made for one loan, or one approved action carried out for it, never the value itself.

The rule is enforced, not promised:

- No route returns a value. `POST /api/v1/read`, which did until 0.1.0-beta.2, answers `410 values_not_given`
  and reads nothing. `kh run` and `kh get` are gone, and no `kh` command receives a value.
- The no-leak suite (`crates/kh-noleak/tests/agent_api.rs`) stores marker values, calls every operation in the
  agent API contract with good and bad inputs, and fails the build if a marker appears anywhere in an answer. It
  also fails if the contract gains an operation it does not call.

The rule is worded about what Keyholder hands out, because that can be tested. It does not claim the agent can
never see a secret: a service, an app or a command the agent controls can reveal its own.

**Every key lent with 0.1.0-beta.1 or 0.1.0-beta.2 was handed to the agent's host. Treat it as known and
rotate it.**

## What is being protected

| Asset | Where it lives |
| --- | --- |
| Secret values | OpenBao KV, under one prefix that only loan tokens can read; never sent to an agent |
| Keyholder's own vault token | a file mounted outside `/data` |
| Loan tokens | one encrypted file per loan in `/data`; the database holds only the accessor |
| Agent bearer tokens (`kh_…`) | on the agent's host; Keyholder stores only a hash |
| Approver passkeys | the approver's authenticator; Keyholder stores public keys |
| The record of what happened | OpenBao's audit log, and Keyholder's hash-chained event log |

## Who the attackers are

| Attacker | Can do | In scope |
| --- | --- | --- |
| **A1. A hijacked, confused or careless agent** | anything its host and its `kh_` token allow; write any text Keyholder shows | yes, the main one |
| **A2. Other software on the agent's host** | copy the agent's `kh_` token and anything a loaned command received | yes |
| **A3. Someone on the private network** | reach the UI and API, replay or forge requests | yes |
| **A4. Someone who reads a backup, a log stack or the data directory** | read files at rest | yes |
| **A5. Someone who runs code inside the Keyholder process** | use Keyholder's vault token | partly: the blast radius is bounded, not removed |
| **A6. A malicious update or dependency** | ship code to every install | yes, through signed releases and review |
| Root on the Keyholder or vault host, or a compromised approver device | everything | no |

## Exposure tiers

How much a loan gives away depends on how the agent uses it. Every key and every loan shows its tier, and the
approval card states it before anything else.

| Tier | How the agent uses it | What a hijacked agent gets | State |
| --- | --- | --- | --- |
| **Brokered** | a separate broker process adds the credential to the agent's request, only towards the hosts, methods and paths the key allows | use of the service while the loan lasts, never the value | built |
| **Minted** | an issuer creates a short-lived, narrow credential for this loan, such as a database login that lasts minutes | a credential that dies at take-back or expiry | planned |
| **Root task** | a root-owned helper on the machine runs a task the owner defined, after a passkey approval it verifies itself | one approved command | built |

There is no Exposed tier for agents. How the broker works, and what it does not stop, is in
[decision 0002](decisions/0002-broker-as-a-separate-process.md).

## Controls, and what they do not stop

| Control | Stops | Does not stop |
| --- | --- | --- |
| Ceiling checked on the server before a request reaches a person | A1 asking for more than it may ever have, even with a careless approver | a request inside the ceiling |
| Loan tokens scoped to one key path, with a fixed TTL and number of uses, issued by the vault | A1 and A5 reading other keys with a loan token; reading after expiry, take-back or the last use | anything done with a value already read |
| Keyholder's vault token cannot read values or write policies | A4 or A5 reading values directly; A5 widening a loan policy | A5 minting a loan for any lendable key and reading it, overwriting values, or revoking other tokens (bounded to the dedicated instance) |
| Refusing HashiCorp Vault 1.x unless `allow_weak_vault` is set; strict lower-case key ids before any vault call | A1 or A5 getting a loan whose alias globs to every key (Vault 1.21 treats `*` in a templated path as a glob) | an owner who turns on `allow_weak_vault`, leaving the key id check as the only guard |
| Hourly drift check with a separate read-only observer token; drift halts lending and reading until a person acknowledges it with a passkey, and the next check halts again if it is still there | A5 or a careless admin widening the loan policy, the `kh-loan` role, a key's entity or the audit devices without anyone noticing | a change made and undone between two checks (the vault audit log still shows it); an owner who runs without the observer token, which the Now page warns about |
| Unsealing from the Now page: one unseal key per passkey step-up, which signs the vault address and the unseal progress; the key is sent once to `sys/unseal` and never stored, logged or put in an event; five refused keys in 15 minutes stop the form | A3 unsealing with a stolen session; a key landing in `/data`, events or logs; guessing keys through the form | an owner's unseal keys stolen from wherever they keep the sheet; anyone with the vault's own API, which needs no Keyholder at all |
| Root requests, Keyholder's side: a machine enrols with an 80-bit one-time code that is never sent; its helper's token reaches only the root routes. A run document is checked against the newest policy an owner signed before a person sees it. Approving needs an owner's passkey with PIN or fingerprint, covers the exact document and lasts 15 minutes. Root requests share the flood and decline brakes with key requests, and end when the AI is paused or everything is shut down | A1 asking for a task or command it was not given, or asking until someone taps; a stolen agent token used as a machine; someone on the network swapping the owner's keys at enrolment; a hacked machine getting another machine's AI paused | a hacked Keyholder that lies on the card, which the helper's own checks and the machine's console are for (next row); an owner who approves without reading |
| The root approval card: what will run comes first, from the document the passkey signs, with every argument and file whole, wrapped and as text, and warnings for one-offs, programs that start others, files the agent wrote, look-alike letters and long gaps; the agent's reason comes last, labelled. The rules page asks for each new or changed task whether it runs anything the AI can change, and refuses to save over rules that changed since it was opened | A1 hiding part of a command off the page, passing its text off as Keyholder's, or putting markup next to the approve button | an owner who approves without reading; A5, which can draw any page it likes (the machine's own checks and console are for that) |
| Folder requests, Keyholder's side: a folder document is checked against the folders and minutes an owner signed before a person sees it. Approving needs an owner's passkey with PIN or fingerprint and covers the exact document and the number of minutes, which can be fewer than asked and never more. An AI can have three folders at once on a machine. Pausing the AI, shutting everything down or taking a folder back tells the machine to close it, and an owner is alerted if the machine doesn't say that it did | A1 asking for a folder it was not given, or for longer; a hacked machine getting another machine's AI paused; A5 or a hacked machine stretching the time an owner signed | **what the AI read during a loan counts as seen**: taking a folder back does not take back what was read or sent on; a machine that lies about having closed a folder; an owner who approves without reading. |
| Folder loans, the machine's side (`kh-hostd`): one access entry for the AI's account on each file, set through a handle that was opened with no links and no other mounts; a mount at a place that only that account can enter, so a closed home stays closed. Files that look like secrets get an entry that gives nothing, and it stays until nobody is inside any more. Refused: accounts with other uids for containers, folders that reach outside through a hard link or a mount, devices, and for writing anything of root's, setuid programs and folders that a task, unit or cron job names. What each file was before is on the disk first, so a crash can be undone. At the end the entries go, programs that are still inside are ended, whether through an open file or folder, the folder they work in, or mounts of their own (their cgroup, or a login session, stands still for 2 seconds at most meanwhile, and is let go when the service stops if the helper dies). That look has a limit of time, after which every program of the account is ended, and accounts don't wait for each other. What the AI made with write access goes to the folder's owner without setuid | A1 reaching files next to the folder, keeping access after the end, making the owner's or root's account run a file with its rights, or leading the helper elsewhere with links and swapped names | copies; a changed script, Git hook or dependency that the owner runs later; a secret whose name and contents show nothing; a file that the owner moves out during a loan, which keeps the entry; a handle passed to a third account. |
| A folder loan's life (`kh folder`, `kh-hostd`): the helper verifies the owner's signature over the exact folder and minutes with the keys pinned at the console, and lends only a folder that is still the one accepted there. Right before it opens, recording is tested and Keyholder must have recorded the start. It closes when recording stops, when Keyholder halts or doesn't answer for 5 minutes, and when the helper ends, also after a crash. It ends when time is up by a clock that nobody can set, at a restart of the machine, and when the account or the owner's rules stop allowing it. What can't be taken back is tried again every minute and the owner is alerted. The console can end every loan without Keyholder | A5 lending a folder with no tap, or another one or for longer than was signed; A1 keeping a folder by stopping the recording, the helper or the network, or by changing the clock; a folder swapped for another at the same path | the 5 minutes in which a folder stays open without Keyholder; the seconds after a crash of the machine until the helper runs |
| The folder pages: the card shows what the signed document says, with file names as text and hidden characters written out, what looks like a secret, what can start programs, and that what the AI reads counts as seen. The owner picks the minutes, and the passkey signs them. Open folders stand on Now until the machine says that they are over. Taking one back needs no passkey | A1 putting markup, look-alike letters or very long names in file names to change what the owner sees; an owner who thinks a folder is taken back while the machine still has it open | an owner who approves without reading; a machine that was removed while a folder was open, which can't say any more that it is over |
| `kh-hostd`, on each machine: a root process with no network access that writes the run document itself, and checks the owner's signature, the policy, the account and the program with what was pinned at that machine's console, again right before the start. Accounts, passkeys and anything a policy adds wait for someone at that console. A second process without root holds the connection to Keyholder. The program runs from the file that was hashed, in a cgroup that is ended with it; the agent gets the exit code only, and the output stays on the machine for root. The start and its approval are on the machine's own disk before anything runs | A1 running anything that wasn't signed, changing it after the approval, replaying an approval, or reading a root command's output; A5 starting a run, adding an account or a passkey, or widening what a machine allows; a break-in at the network process becoming root | what an approved command does, or fetches from places A1 controls; a file named inside another file; a command that moves itself out of its cgroup; A5 together with A1, inside what that machine already accepted; other ways to root on the machine, which `kh-hostd doctor` only lists |
| The key of an AI for SSH: the AI makes the pair itself and only the public half leaves its machine. The key counts on a machine only through that machine's rules, and a new key, a longer time or more addresses wait for its console, where the owner compares the fingerprint with the one on the AI's machine. A visit document names the account, the key, the addresses and the minutes, and the machine checks the owner's signature over it itself. Keyholder passes requests on and keeps the signed approval. The helper makes the document itself, and nobody but the owner can make the signature. `kh ssh` lets nothing from Keyholder become a setting of the AI's own `ssh` | A5 putting a key of its own in place of the AI's, or stretching a visit; A1 using a new key without the owner | an owner who accepts without comparing; A2 copying the private key from the AI's machine |
| The SSH server's settings for accounts that an AI may visit: `kh-hostd ssh setup`, at the console only, writes one file that names those accounts and nobody else. Outside a visit nobody gets in to them: their own `authorized_keys`, passwords and certificates don't count. It compares what the server does for everyone else before and after, tries the lock with a key made for that, and puts the old state back if anything is wrong | A1 leaving a key of its own in the account; the owner being locked out by a mistake of ours | settings of the owner's that come first for some addresses only, which `doctor` sees just for the addresses in the rules; another SSH server on the machine, which `doctor` knows only by name; the milliseconds in which any server that reloads takes no new connection |
| A visit over SSH: the helper opens it by one line for one key, in a file that only root can write, after it has checked the owner's signature, the rules, the account, the SSH server and the recording again. It opens once. It ends when the time is up, when it is taken back, and when the rules, the account, the server, the recording or Keyholder (for 5 minutes) no longer hold, and then every program of the account is ended. Outside a visit nothing may run under the account | A1 staying after the time, or leaving a program behind; A5 opening a visit without the owner, or a longer one | what the AI saw or left in files; a program stuck in the kernel, which the owner is told of; up to 3 seconds in which a stray program runs; a hacked Keyholder that keeps a visit going to its approved end after the owner took it back, which `kh-hostd ssh end` at the machine still ends |
| Recording on each machine: `kh-hostd` puts its own audit rules in the kernel, first in the list, and reads the records itself: every program that an added account starts, every program that an approved root command starts, and each file that they read, make, change, rename or delete in a lent folder, and each refused try to open one. The owner gets an alert when it was a file that the loan leaves out, at most one an hour for each loan. It also compares the whole folder with an earlier look every 5 minutes and at the end, and marks a change that no record explains as not known. Before each run it starts a program as that account and waits for its record. No root command starts while auditing is off, a rule hides things, `io_uring` or x32 calls could go unrecorded, a process of the account is from before the recording, records were lost, or summaries haven't reached Keyholder for an hour; Keyholder itself refuses starts for a machine that hasn't said in the last 5 minutes that it records. Summaries are numbered without gaps, and the event log keeps their hashes and those of the machine's own record; after a loss, only the owner lets it go on, at the console or with a passkey whose signature the helper checks. What changed in a lent folder leaves the machine only for such a signature, which the helper takes once, also over a restart, and Keyholder holds it in memory for 10 minutes | A1 doing something under its own account that nobody can see later; A1 flooding the kernel to lose records and carrying on; a careless change of the audit rules that hides A1 | what happens inside a program; which files are used outside lent folders; what is done through another account or machine; root on the machine, or an approved root command, which can change all of it; secrets of an unknown shape in arguments, which reach Keyholder's database and its backups; A1 making so much to look at that some of it is only counted, or marked as not looked at |
| Vault setup from the wizard: Keyholder holds root once, at init, in memory only. Its first call trades the init root token for an orphan root token that lives at most 15 minutes and cannot be renewed, then revokes the init token and confirms the revoke; the layout, the three token mints and any retry use the short token, which is revoked and the revoke confirmed before done (or on Stop). Only a setup session with no owner yet can start it, and only on a vault that is not initialised. The unseal keys stay in memory, never stored, logged or put in an event, until the owner types back one picked at random (checked against its SHA-256 in constant time); then they are dropped and the server restarts | A4 finding root or an unseal key in `/data`, the secrets folder, events or logs; a crash or an abandoned tab leaving a root token that lives forever; A3 initialising the vault without the setup code; a vault that can never be unsealed because the sheet was never saved | A5 already inside the process during those minutes, which gets root; a crash in the first call, between init and the trade, which leaves the init root token valid until it is revoked with a new root token; a person who saves the sheet and later loses it |
| Audit match: Keyholder follows the vault's own audit file, and halts and alerts on a key read with no recorded use of that loan in the minute before, or a loan token made with no loan; it revokes the loan token. It also halts when the file can't be read or a loan never appears in it | A5 with Keyholder's vault token minting or reading quietly; A4 using a stolen loan token; an administrator reading a key unnoticed | the first read, which is over before it is found; a stolen vault token, which stays valid until it is replaced; a value replaced in the vault without Keyholder, because only reads and loan tokens are matched (the vault audit log shows the write); A5 inside the server process, who can record false uses or stop the check; root on the vault's host, who can change the file; a stolen loan token used within a minute of a real use whose own read failed |
| Passkey step-up, with the WebAuthn challenge bound to a hash of the exact terms | A3 approving with a stolen session; an XSS or session bug changing the terms; anyone denying an approval later | an approver who approves a bad request |
| Server-known facts first on the approval card, the agent's reason last and labelled | the agent's wording hiding what is being lent | an approver who does not read |
| `kh_` tokens hashed at rest; each lasts at most 90 days, works from one address, and is replaced with a passkey or revoked in one click; use from any other address is refused, recorded and alerted | A4 reusing a token from a backup; A2 using a copied token from another machine, or after it expired or was replaced | A2 on the same machine, or on another machine that can take the bound address on the network or sits behind the same NAT; a thief who uses an unbound token before its own machine does, within the hour (the real agent is then refused and the owner alerted) |
| No answer to an agent holds a stored value, checked by the no-leak suite over every contract operation | A1 and A2 learning a value from Keyholder, now or after the loan | misuse of brokered access while the loan lasts |
| The broker: its own process, user and origin, with no vault token; it asks the server over a Unix socket where each end checks the other's user id, and sends a key only to the hosts, methods and paths approved for that loan | A1 sending a key to another host, or using it for more than was approved; a service's page running as Keyholder in the approver's browser; a bug in handling hostile traffic reaching the approvals, the database or Keyholder's vault token | what the approved rules allow; a service that changes the key's form in its answer, because scrubbing answers is a backstop; someone inside the broker process using the loans that pass through it while they are there |
| Every brokered request recorded before the vault is read, and its result after; one request uses one vault use; a loan pauses after too many requests or refusals in an hour | silent extra reads, and A1 probing a service or a rule at speed | a result the broker misreports; what a request's body meant to the service |
| Hash-chained event log; its head is sent to a receiver on another machine that only adds, and compared at every start and daily; a difference halts lending until a passkey; OpenBao audit shipped off the host directly | quiet edits to Keyholder's history, cutting off its newest events, or rewriting it all, by A4 or anyone who can write the database | events of the last minute, not sent yet; A5 inside the server process, who can write false events, write none, or stop the check (the vault audit log is the independent trail); someone who also controls the receiver's machine; an owner who runs without a receiver |
| Token files encrypted with a key derived from Keyholder's token, which is not in `/data` | A4 reading loan tokens from a copy of `/data` | A4 holding both `/data` and the token file |
| Strict CSP, CSRF tokens, `SameSite=Strict`, origin checks; the API ignores cookies | A3 cross-site attacks | an attacker with the approver's unlocked device |
| Text from agents is bounded, single-line, and refused if it holds control, zero-width or direction characters | A1 spoofing the interface with crafted text | persuasive but plain text |
| Decoy keys, which the owner adds and nothing should ask for, and the flood and decline brakes pause the identity and alert | A1 probing or flooding | an owner who adds no decoy; A1 causing an outage on purpose; that is accepted, because it fails closed |
| Signed releases, SBOM, `cargo deny`, `cargo audit`, digest pinning in the docs | A6 tampering after release | a malicious change that passes review |

## Rules that follow from this

1. Agents never run on the Keyholder host or the vault host. The setup wizard warns if an agent connects from
   the Keyholder host.
2. An agent runs under its own operating-system account: never root, never the owner's own login, and with no
   sudo rights and no root-equivalent groups such as `docker`. An agent in the owner's account can plant a fake
   `sudo` and catch the owner's password.
3. Keyholder gets its own OpenBao instance. Sealing it in "Shut it all down" then affects nothing else.
4. Keyholder never holds an admin token and never writes vault policies. The owner's setup script creates one
   fixed loan policy and one loan role; see decision 0001.
5. Issuer admin credentials are not stored where Keyholder's token or a loan token can read them. OpenBao's own
   engines come first, because their root credentials never leave the vault.
6. Chat integrations use link buttons only. Notifications offer a minimal-content mode, and ntfy is documented
   with authentication.
7. The setup code is single use, expires after 15 minutes, and is never sent to the log stack.
8. Password and OIDC login stay off by default and can never approve without a passkey.

## Open items

- SSH access to other machines, [decision 0006](decisions/0006-ssh-access.md), has no pages yet. The calls for asking, approving
  and ending work, and the owner can't approve a visit on a page or add one to the rules there yet.
- The audit match does not cover writes: someone with Keyholder's vault token could replace a stored value, and only the vault's
  audit log would show it. Matching vault writes with approved changes is on the list for 1.0.
- The audit match and the comparison with the outside copy run inside Keyholder, so whoever controls that process controls both. Shipping the vault's
  stdout audit copy to another host keeps a trail that neither can change.
- Behind a mesh or reverse proxy, `kh_` tokens are bound to the address a proxy named in
  `KEYHOLDER_TRUSTED_PROXIES` reports. A binding stronger than an address, such as a key held in the machine's
  hardware, is not designed yet.
