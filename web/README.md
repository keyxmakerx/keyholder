# web/

The browser side of Keyholder: one stylesheet, a few small scripts and the bundled fonts. `kh-server` serves
`web/static/` at `/static/`, and its askama templates use the same class names as the mock-ups here.

| Path | What it is |
| --- | --- |
| `static/css/keyholder.css` | the product stylesheet: design tokens, base styles and every component |
| `static/js/theme.js` | light, dark or system theme override (pages follow the system without it) |
| `static/fonts/` | Inter and JetBrains Mono, subset to Latin as WOFF2, with their OFL licences |
| `mockups/` | static HTML pages for each screen, built with the real stylesheet; open `mockups/index.html` |

## Rules

- **Strict CSP.** No inline `<script>`, no `<style>` blocks, no `style` attributes, no event-handler attributes.
  Dynamic values (a countdown, a meter) go in HTML or SVG attributes such as `value` or `stroke-dasharray`, never in
  `style`. `tests/web/check-static.sh` checks this in CI, for `web/` and every `crates/*/templates/` directory.
- **Nothing from another origin.** Keyholder never reaches the public internet, so fonts, scripts and images are
  bundled. No CDN, no web fonts service.
- **Orange needs you.** Orange (`--kh-accent`) means "needs you": a waiting request, a flag an approver should read, a
  failed check. Primary actions, including Approve, are the solid neutral (`--kh-solid`), so approving never looks
  like the thing the page is nudging you towards.
- **Green is running.** Green (`--kh-ok`) means lent out now, or working as it should. The words say it too.
- **Two typefaces.** JetBrains Mono for titles and machine facts (key paths, times, commands). Inter for sentences,
  labels and buttons, and for the agent's reason.
- **No shadows, gradients or emoji.** Separation comes from lines and fills.
- **Readable in both themes.** Text has at least 7:1 contrast on every surface it sits on, and the edge of anything you
  can press or type in at least 3:1. `tests/web/check-static.sh` checks the colour tokens.
  No text is under 15px, and text that can wrap has a line height of at least 1.4.
- **The corners are the signature.** On a question page, `.kh-signed` draws corner marks around what the passkey signs,
  with nothing folded away. The agent's reason stands outside, and where it is signed its label says so. `tests/e2e/signed.mjs` reads every field of the
  signed document there, in both themes, on a computer and on a phone, and fails on a field that it doesn't know.
- **Server facts before the agent's words.** On the request card, Keyholder's own facts (key, tier, what it can do,
  history, unusual hours or terms) come first, then the terms beside the ceiling, then the agent's reason, labelled
  as its claim (`.kh-claim`). The Approve button comes last and does not stick to the screen, so it is reached by
  scrolling past all of that.
- **Exposure tiers never rely on colour or the icon alone.** Every badge carries the word. `.kh-tier--brokered` is
  a plain outline with a hollow ring, `--minted` a dashed outline with a half-filled ring, `--exposed` a solid ink
  badge with a filled disc.

## Screens in mockups/

`request.html` (phone one column, desktop two columns with the decision column in view), `setup.html`,
`identity.html`, `keys.html`, `new-key.html` (a request for a key that doesn't exist yet, with a service guide) and
`loan.html` (a loan the agent reported as not working, and the invitation to try again).

Service guides are static data shipped with Keyholder; nothing is fetched. A guide gives the narrowest scopes for
the access asked for, shows the agent's "access wanted" beside them as its claim, flags anything asked beyond the
narrowest fit, and offers an issuer ahead of pasting a static value.

## Fonts

Inter (weight 400 to 700, and its optical size axis) and JetBrains Mono (weight 400 to 700) come from the
[google/fonts](https://github.com/google/fonts) repository under the SIL Open Font License 1.1. They were subset to
Basic Latin, Latin-1 and common punctuation with `fonttools`. Keep the `opsz` axis: without it every size gets one cut,
and a cut made for headlines sets small text too tight. Both leave out `calt` and `liga`, which would draw `->` or `!=`
as another sign than the one an approver has to read.

```sh
U='U+0000-00FF,U+0131,U+0152-0153,U+02BB-02BC,U+02C6,U+02DA,U+02DC,U+2000-206F,U+2074,U+20AC,U+2122,U+2190-2199,U+2212,U+2215,U+25A0-25FF,U+2713,U+2715'
fonttools varLib.instancer 'Inter[opsz,wght].ttf' wght=400:700 -o inter.ttf
pyftsubset inter.ttf --unicodes="$U" --layout-features='kern,ccmp,mark,mkmk,tnum,lnum' \
  --flavor=woff2 --output-file=Inter.woff2
fonttools varLib.instancer 'JetBrainsMono[wght].ttf' wght=400:700 -o jetbrains.ttf
pyftsubset jetbrains.ttf --unicodes="$U" --layout-features='kern,ccmp,mark,mkmk' \
  --flavor=woff2 --output-file=JetBrainsMono.woff2
```

## Mock-up content

Names, keys, times and commands in `mockups/` are sample content. The token-auth accessor in the setup page is
made up.
