"""Static checks for Keyholder's browser side.

Run by tests/web/check-static.sh. Scans web/ and every crates/*/templates/
directory (askama templates) for anything the strict CSP or the design rules
forbid. Uses a real HTML parser, so quoting and spacing tricks don't slip past.
"""
import html.parser
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
DIRS = [ROOT / "web", *sorted((ROOT / "crates").glob("*/templates"))]
URL_ATTRS = {"src", "href", "action", "formaction", "poster", "data", "srcset",
             "background", "cite", "longdesc", "manifest", "ping", "xlink:href"}
OTHER_ORIGIN = re.compile(r"^\s*(?:[a-z][a-z0-9+.-]*:)?//", re.I)
EMOJI = re.compile("[\U0001F000-\U0001FAFF\u2600-\u26FF\u2700-\u27BF\uFE0F]")
# Plain dingbats the stylesheet uses on purpose (check mark, cross).
EMOJI_OK = {"\u2713", "\u2715"}
problems = []


def report(path, line, what):
    problems.append(f"{path.relative_to(ROOT)}:{line}: {what}")


class Page(html.parser.HTMLParser):
    def __init__(self, path):
        super().__init__(convert_charrefs=True)
        self.path = path
        self.in_script = False
        self.script_has_src = False

    def handle_starttag(self, tag, attrs):
        line = self.getpos()[0]
        names = {k.lower() for k, _ in attrs}
        if tag == "style":
            report(self.path, line, "inline <style> block")
        if tag == "script":
            self.in_script = True
            self.script_has_src = "src" in names
            if not self.script_has_src:
                report(self.path, line, "inline <script> (every script needs src)")
        if tag == "base":
            report(self.path, line, "<base> changes where relative URLs point")
        for k, v in attrs:
            k = k.lower()
            if k == "style":
                report(self.path, line, "style attribute")
            if k.startswith("on"):
                report(self.path, line, f"event handler attribute {k}")
            if v and k in URL_ATTRS:
                for part in v.split(","):
                    if OTHER_ORIGIN.match(part) or part.strip().lower().startswith("javascript:"):
                        report(self.path, line, f"{k} points to another origin or javascript:")

    handle_startendtag = handle_starttag

    def handle_endtag(self, tag):
        if tag == "script":
            self.in_script = False

    def handle_data(self, data):
        if self.in_script and self.script_has_src and data.strip():
            report(self.path, self.getpos()[0], "script with src also has inline code")


def text_checks(path, text, css=False, js=False):
    for n, line in enumerate(text.splitlines(), 1):
        if any(c not in EMOJI_OK for c in EMOJI.findall(line)):
            report(path, n, "emoji (the design has none)")
        if css:
            if re.search(r"url\(\s*['\"]?\s*(?:[a-z][a-z0-9+.-]*:)?//", line, re.I):
                report(path, n, "url() points to another origin")
            if "@import" in line:
                report(path, n, "@import")
            if re.search(r"(?:box|text)-shadow|gradient\(", line):
                report(path, n, "shadow or gradient (the design has none)")
        if js:
            code = line.split("//", 1)[0] if not re.search(r"['\"`][^'\"`]*//", line) else line
            if re.search(r"(?:https?:)?//[a-z0-9.-]+\.[a-z]{2,}", code, re.I):
                report(path, n, "reference to another origin")
            if re.search(r"\beval\(|new Function\(|\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML|document\.write", line):
                report(path, n, "eval, new Function or HTML string injection")


counts = {"html": 0, "css": 0, "js": 0}
for d in DIRS:
    if not d.is_dir():
        continue
    for path in sorted(d.rglob("*")):
        if not path.is_file():
            continue
        ext = path.suffix.lower()
        if ext in {".html", ".htm", ".jinja", ".askama"}:
            counts["html"] += 1
            text = path.read_text(encoding="utf-8")
            Page(path).feed(text)
            text_checks(path, text)
        elif ext == ".css":
            counts["css"] += 1
            text_checks(path, path.read_text(encoding="utf-8"), css=True)
        elif ext == ".js":
            counts["js"] += 1
            text_checks(path, path.read_text(encoding="utf-8"), js=True)

if problems:
    print("\n".join(problems))
    print("web: static checks failed")
    sys.exit(1)
print(f"web: {counts['html']} pages, {counts['css']} stylesheets and {counts['js']} scripts "
      "pass the CSP, no-CDN and design checks")
