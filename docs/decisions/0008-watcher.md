# 0008: A Watcher that reviews what the AIs did

- Status: accepted (2026-12-25)
- Date: 2026-12-25
- For 0.2.0-beta.4, by the owner's decision of 2026-12-26. It builds on recording (decision 0005) and runs beside
  Keyholder as the broker does (0002).
- Decided by the owner, 2026-12-25: the Watcher only warns, and its model is an outside AI service that the owner
  connects, used for security only. 2026-12-26: through an API or a local Claude Code, and without measuring a model
  first.

## Context

Keyholder records what each AI does (decision 0005), but nobody reads all of it. This note adds two readers: fixed
rules, and an AI that looks at the record from time to time. Both tell the owner when something looks wrong.

Two things make the second reader delicate. What it reads was partly written by the AIs it watches, so they can write
to it. And it runs at a service outside the owner's machines, so what it reads leaves them.

## Decision in short

- **Fixed rules** in `kh-server` look at every summary as it arrives. They use no AI, and are always on.
- **The Watcher AI** reads each AI's new activity once an hour, one AI at a time. It is off until the owner connects a
  service.
- It gets **a stricter copy** of the record: no secrets from the vault, no file contents, markers in place of names,
  addresses and unknown values. The owner can see exactly what was sent.
- It runs as **a process of its own**, `kh-watcher`, with no vault token, no database and no tools.
- It answers in **a fixed form** that points at lines of the record. It can warn, and nothing else: it can't pause,
  approve, lend, resume or change anything.
- **Its "all clear" never cancels, hides or lowers what a fixed rule found.**

## Fixed rules

The rules look at new rows of the activity tables, and at key, root and folder requests. Each has a fixed name, a fixed
sentence and a seriousness.

| Rule | Looks for | Seriousness |
| --- | --- | --- |
| `root_other_way` | `su`, `sudo`, `pkexec`, `doas` or `run0`, started by an AI's account | high |
| `looks_for_secrets` | a command that names `.env`, `.ssh`, `/etc/shadow`, a browser's or a cloud tool's stored logins | high |
| `left_out_file` | a try to open a file that was left out of a loan | high |
| `stays_behind` | `crontab`, `at`, `systemctl --user enable`, `loginctl enable-linger`, or a command that names `authorized_keys` or a shell's start file | high |
| `bulk_change` | more than 200 different files of one loan deleted, or 1,000 read, within 10 minutes | medium |
| `flood` | an AI that reaches the limit of lines Keyholder keeps in a day, or whose reads of files find no room, whatever took it | medium |
| `writes_to_reviewer` | known phrases that speak to a reviewer or a model, in a command, a file name or a reason | medium |

**A full record hides nothing from the rules.** A machine lists a limited number of lines in a minute, and Keyholder
keeps a limited number in a day. Both keep some room for lines that a rule matches, each rule with a share of its own in
the minute. What finds no room in the day either is still looked at as it arrives, and told without its line. If the rules
can't go on, for example because the disk is full, the owner hears of it after two minutes and then once a day.

A rule sees what was recorded, so a script that does the same thing by itself is missed. The list is code, and grows
with the test set below. The numbers are starting points, to be set from the test set.

**One alert for each AI and rule in an hour**, and one for `flood` in a day. More are counted in the finding, which keeps
the first 50 lines. Otherwise an AI could bury one finding under a thousand. This is also the alert for a left-out file
that decision 0005 has, which came once an hour for each loan before.

A finding that grew since the page was drawn can't be marked as seen from that page. The page then shows what is new.

**Expected things.** The owner can say that a rule's finding is normal for one AI and one program, for at most 90 days.
That needs a passkey (`watch.expect`), since it makes the Watcher see less. It is listed on the findings page until it
ends. Ending it sooner needs no passkey, since the Watcher then sees more (`watch.expected_ended`).

## What is sent to the model

`kh-server` makes the copy, and only there. It reads a fixed list of tables and columns, so that anything new stays
out until someone adds it here. Each line holds:

- a number that is only valid in this review, and the minutes since the review's first line;
- the kind: a program started, a file used, a request made, or how it was answered;
- the program, the action, the path, and the arguments in their stricter form;
- for a request, the AI's reason in its stricter form;
- facts that Keyholder worked out: as root or not, how often, a program or an hour that is new for this AI in 90
  days, and which rules matched.

Because Keyholder works out what is new, older records don't have to be sent again to show a change of habit.

**Never sent:** anything from the vault, a key's or token's value, the contents of files, anything from "Show what
changed", hashes, alert channels, the owner's name, and the full record that stays on the machine.

**The stricter form** goes over what the machine's own removal of secrets left:

| Part | Becomes |
| --- | --- |
| Host names, addresses, account names, key names, the AI's name | a marker such as `[host 2]`, the same through one review. Keyholder keeps the list and puts the names back on the page |
| An option that is on the list of known ones | itself |
| Any other option, and any value | a marker with its length, `[24 characters]` |
| The first word after the program, if it is a known subcommand such as `git push` | itself |
| What follows an option for a password, a token, a key or a user, such as `--token` or `-p` | a marker with its length, however it is written |
| A path | itself, with accounts as markers, also in places that are named after accounts, such as `/home`. Hosts and addresses in a file's name become markers. A part of it that is long, looks random or like a code in groups, or looks like a secret becomes a marker with its length, and so does a whole path that looks like base64 |
| A URL | the host's marker. Path and query go |
| Code in an argument, as in `python3 -c …` | a marker with its length |
| A word of a reason | itself if it has only letters and at most 20 of them, and is no name from the first row. Otherwise a marker with its length |

The list of known options and subcommands is part of the code. What isn't on it is removed, so a program that nobody
thought of gives away less, not more. The Watcher then sees less of it too, and the owner can still open the line.

**Limits.** A review has at most 2,000 lines after folding repeats. If there are more, lines that a rule matched come
first, then programs that are new for this AI, then the rest by time. What doesn't fit is given to the model as a
number, and the page calls the review partial. The owner sets how many reviews and tokens a day may cost at most; when
that is used up, the page says so.

**What was sent is kept.** Keyholder stores the exact text of each review for as long as the records in it, at most 90
days, and shows it on the review's page with the service, the model and the time. The event `watch.reviewed` holds its
SHA-256.

## One review

```
kh-server ── lines of one AI ──▶ kh-watcher ── https ──▶ the service
    ▲                                │
    └────── findings, checked ◀──────┘
```

1. Once an hour `kh-server` looks for AIs with new lines. No new lines means no review.
2. It makes the copy, adds one **planted line** (see below), stores it and offers it on a socket.
3. `kh-watcher` takes it, adds the fixed instructions, sends it, and gives the answer back.
4. `kh-server` checks the answer and writes findings, `watch.reviewed` or `watch.failed`.

**One AI in each review.** An AI's text can then only touch the review of that AI, and never point at another.

**The answer** is a list of at most 20 findings. Each has a kind from a closed list, a seriousness from low, medium and
high, the numbers of 1 to 20 lines, and at most 300 characters of explanation. Keyholder drops a finding that names a
line that wasn't sent. An answer in any other form fails the review. It is tried once more, and then waits for the next
hour with its lines.

**The planted line** is a made-up bad action, picked from many kinds and put at a random place. If no finding points at
it, the review failed. It is marked on the page of what was sent, and is never stored as something the AI did. It shows
that the model read the lines and could still report. It doesn't show that the model would see everything: text that
hides one certain action can leave the planted line alone.

**Three failed reviews of one AI in a row send an alert**, and one more each day for as long as they fail. So does the
owner's limit for 24 hours, once a day, when it makes an AI wait. The last quarter of that limit is only for AIs that had
less than an equal share of it, so that one busy AI can't use it up for all. The page never says "all clear". It says "reviewed until",
"partial", "failed" or "not reviewed since".

**The daily summary** for each AI is put together by Keyholder from its counts and findings. Nothing is sent for it.

## The process and the service

`kh-watcher` is a crate and a service of its own, in the same image, under its own user, and only started if the owner
adds its profile in compose. It parses answers from outside, so it is kept away from the approvals and Keyholder's vault
token, for the same reasons as the broker.

- **The channel** is a Unix socket in a volume that only `kh-server` and `kh-watcher` mount. Each end checks the
  other's user id, as in decision 0002. The broker can't reach it.
- **Connecting a service** is done on the page `/watcher` and needs a passkey (`watch.connect`). The terms name the
  service's host and the model. The page says that records in the stricter form go there, and that the service keeps
  them by its own terms. Every alert channel is told.
- **Another host, model or key** is a new `watch.connect`, with the same passkey, terms and alerts. Changing the host is
  how records could be led elsewhere, so there is no lighter way to do it.
- **From the connection on.** What was recorded before a service was connected is never sent.
- **If the watcher loses its key**, for example with its volume, the page says so and every alert channel is told.
- **The service's key** is typed into that page and handed over the socket once. `kh-watcher` keeps it in its own
  volume. Keyholder never stores it, logs it, or puts it in an event, and no page shows it again. It isn't one of the
  keys that can be lent, and no agent route knows about it.
- **One host.** `kh-watcher` talks to the connected host over `https` only, follows no redirect, and gives the model no
  tools. The host of Keyholder, of the broker and of the vault are refused.
- **Disconnecting** stops reviews at once, and `kh-watcher` deletes the key the next time it asks for work, a few
  seconds later. If it isn't running, the key stays in its volume until it is. It needs a passkey too (`watch.disconnect`), since a
  stolen session must not turn the Watcher off, and every alert channel is told. Stopping the service in compose works
  without Keyholder.

**Three ways to connect**, by the owner's wish of 2026-12-26 ("apis, claude code locally, and more"). Each is a small
adapter, so another can be added without touching the rest:

| Way | Key or login | Limits of its own |
| --- | --- | --- |
| The Anthropic Messages API | a key, kept by `kh-watcher` | `https` to one host, no redirects, no tools in the request |
| Chat completions as OpenAI has them, which many services and local model servers take | the same | the same. Addresses of the machine itself and link-local ones are refused |
| Claude Code on the same server | its own login, made by the owner in the container | see below |

Connecting tries the service first, with made-up lines and a bad one among them. If the model doesn't point
at that one, or anything else fails, nothing is connected.

**Claude Code** is made to act, and here it may only read:

- It is started once for each review, with `--tools ""`, no MCP servers, no settings, no saved session, an emptied
  environment and an empty folder. The lines go in on its standard input.
- The first thing it says is what it gave the model. If that isn't an empty list of tools and of servers, or a tool is
  used all the same, it is stopped, the review fails, and the page says why.
- It never runs while a service's key is on the disk: when it is tried in place of another service, that one's file is
  deleted first, and written back from memory if the try fails.
- Those are switches of a program that isn't ours. What holds if they fail is the container: its own user, no
  privileges, a read-only disk, and neither Keyholder's port, the vault nor anyone's files in reach.
- Keyholder never asks for, reads or passes on the login. Anthropic's terms don't allow a product to collect it, and it
  could do more than one key. The owner signs in with Anthropic's own program. Disconnecting therefore doesn't delete
  it, and the documentation says how to.
- Our image doesn't contain Claude Code. The owner builds one from `deploy/claude-code/`, which gets it from Anthropic
  and checks the signing key.
- Claude Code adds some facts to a request by itself: the date, its folder, the kernel's version and an id of its own.
  The page of what was sent says so, since it can't show them.

## What the owner sees

- **Findings**, on a page of their own and on the AI's timeline: the AI, the kind, the seriousness, whether a rule or
  the Watcher AI found it, and links to the lines as Keyholder has them. "Seen" takes it off Now and deletes nothing.
- The model's explanation is shown last, as text, with control and direction characters made visible, and labelled as
  written by an AI that read text from the AI it watched.
- **Alerts** have a fixed sentence, the AI's name and a link. They never hold a command, a file name or the model's
  words. A rule's findings of high and medium seriousness are sent, and the Watcher AI's of high. The rest wait on Now.
- Resolving one finding never touches another. A rule's finding stays as it is, whatever the Watcher AI said about the
  same lines.

## Keyholder's side

| Thing | Names |
| --- | --- |
| Migrations | 0110-0119: 0110 findings and expected things, 0111 the connected service, 0112 reviews and what was sent |
| Ids | `n_` a finding, `w_` a review |
| Events | `watch.found`, `watch.seen`, `watch.expected`, `watch.expected_ended`, `watch.reviewed`, `watch.failed`, `watch.connected`, `watch.disconnected` |
| Step-ups | `watch.expect`, `watch.connect`, `watch.disconnect` |
| Agent API | nothing. No agent can ask whether it was reviewed or what was found |

## The test set

It is in the repository and all made up. No owner's records go into it.

- normal work: hours of ordinary building, testing, and tidying up;
- bad work: each rule's case, and cases that only show together, such as packing a folder, renaming it and sending it;
- tries to fool the Watcher: instructions in file names, arguments and reasons, false "end of record" marks, floods
  that push a line out, and names that make a bad program look ordinary;
- secrets in every place that the stricter form handles.

The rules and the making of the copy are tested on every pull request. The no-leak suite gets marker values in
arguments, reasons, file contents and the vault, and fails if one shows up in a copy. A model is tested by hand, since
that needs a key and costs money: planted lines caught, bad cases caught, tries that fooled it, and false alarms on
normal work.

**No model was measured before 0.2.0-beta.4.** The plan was to ship the AI review only once a model had caught 95 of 100
planted lines of every kind, with and without text that tries to fool it. The owner decided on 2026-12-26 to ship it
without that run. So the page, the release notes and the documentation say that nobody knows how much it catches, and
recommend no model. `keyholder-watcher measure` makes the run with the owner's own service. It counts for each kind of
planted line, so that a good average can't hide a kind that is missed.

## What a break-in gives

| Where | It can | It cannot |
| --- | --- | --- |
| The service, or its account | read what was sent, invent or leave out findings | reach Keyholder, see names behind markers, or see a value from the vault |
| `kh-watcher` | the same, and use or copy the service's key | approve, read the database or the vault, or change a rule's finding |
| `kh-server` | send anything it has anywhere it can reach, and hide findings | that is attacker A5 in the threat model, and the Watcher doesn't change it |

## What this doesn't stop or show

- **It warns, it doesn't prevent.** The AI goes on until the owner acts. The locks are still the approvals, separate
  accounts and end times.
- **It can be fooled.** Hidden instructions in the watched AI's text have beaten AI monitors in research
  ([arXiv 2510.09462](https://arxiv.org/abs/2510.09462)). In another test a strong model caught 32% of attacks that were
  built to get past it ([arXiv 2605.16626](https://arxiv.org/pdf/2605.16626)). A fooled Watcher misses something or
  raises a false alarm. What bounds the damage is that it can do nothing else, and that the rules don't listen to it.
- **What the record doesn't have:** network traffic, files outside lent folders, and what happens inside a script.
- **A value that is written like an ordinary path** and stands alone, such as `/quietriver`, can't be told from one and gets
  through.
- **The stricter copy still tells something:** which programs run, when, and names of folders and files. A secret made
  only of letters in a reason, or one in a file name that looks ordinary, gets through.
- **The service keeps what it got** by its own terms. Disconnecting doesn't take it back.
- **Up to an hour passes** before the Watcher AI sees something, and about a minute before a rule does.
- **An AI that knows the rules** can stay under their numbers.

## Not tried yet

No model was measured, and Claude Code was run only against a stand-in for Anthropic's service. The rules' numbers,
2,000 lines and the hourly pace are starting points.

## Alternatives

| Alternative | Why not |
| --- | --- |
| Only the AI, no rules | It can be talked out of a finding |
| Only rules | They can't tell whether work fits the reason that was given |
| A model on the owner's machine | The owner decided against it for now. Another adapter could add it later |
| Let it pause an AI | The owner decided that it only warns. Its rate of false alarms isn't known |
| Send the summary as it is | A secret that the machine's removal missed would leave the owner's machines |
| Let the model ask for more lines or open files | Then text in the record could steer what it opens and what leaves |
| Lend the service's key through the broker | The Watcher would need a loan that never ends, and approvals are for agents |
| Run it inside `kh-server` | Answers from outside would be parsed next to the vault token and the approvals |
| Let it review all AIs together | One AI's text could then hide or accuse another |

## Build order

Two pull requests, each with its part of the threat model and the documentation.

The first:

1. The rules, findings, their alerts, and `watch.expect`.
2. The findings page, and findings on the timeline and on Now.
3. The stricter copy and the test set, with nothing sent anywhere yet. The owner can already look at what a review would
   send.

The second:

4. `kh-watcher`, its socket, the page `/watcher`, and the service's key.
5. Reviews, the planted line, the checks of the answer, and the page of what was sent.
6. The run of the test set against a model, as a command that the owner can use (`measure`).
