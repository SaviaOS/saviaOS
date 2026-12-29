#!/usr/bin/env python3
"""External data must never be interpolated into inline JS handlers (HTML escaping does not protect them)."""
import json
import re
import shutil
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path

PAGES = Path(__file__).resolve().parent.parent / "os/installer"
HANDLER = re.compile(r"""\bon[a-z]+=(["'])((?:\$\{[^}]*\}|(?!\1).)*)\1""")
HOSTILE = "x'),globalThis.pwned=1,('\"<&"


def scan():
    bad = []
    for page in sorted(PAGES.glob("*.html")):
        for n, line in enumerate(page.read_text(encoding="utf-8").splitlines(), 1):
            for m in HANDLER.finditer(line):
                code = m.group(2)
                exprs = re.findall(r"""['"]\$\{(.*?)\}['"]""", code) + re.findall(r"\$\{(JSON\.stringify.*?)\}", code)
                for e in exprs:
                    # ids hardcoded in the page itself
                    constant = e in ("k", "p.id", "sh.id") or (e == "m.id" and "mcpSetDraftPerm" in code)
                    if not constant:
                        bad.append(f"{page.name}:{n}: {e}")
    return bad


class Buttons(HTMLParser):
    found = []

    def handle_starttag(self, tag, attrs):
        if tag == "button":
            self.found.append(dict(attrs))


def node(js):
    return subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True).stdout


def render_real_tool_list():
    src = (PAGES / "savia-settings.html").read_text(encoding="utf-8")
    funcs = "".join(
        re.search(rf"\n    function {name}\(.*?\n    }}\n", src, re.S).group(0)
        for name in ("esc", "renderMcpToolsList")
    )
    html = node(
        f"const h={json.dumps(HOSTILE)};"
        "const mcpDraft={id:'s'},mcpToolSearch='',mcpData={servers:[{id:'s',tools:[{name:h,description:''}]}]};"
        f"{funcs}process.stdout.write(renderMcpToolsList())"
    )
    Buttons().feed(html)
    attrs = Buttons.found[0]
    dataset = {k[5:]: v for k, v in attrs.items() if k.startswith("data-")}
    out = node(
        "let got;function mcpRunToolQuick(...a){got=a}"
        f"(function(){{{attrs['onclick']}}}).call({{dataset:{json.dumps(dataset)}}});"
        "process.stdout.write(JSON.stringify([got,!!globalThis.pwned]))"
    )
    assert json.loads(out) == [["s", HOSTILE], False], out


if __name__ == "__main__":
    bad = scan()
    if bad:
        sys.exit("FAIL: data interpolated into inline handlers:\n" + "\n".join(bad))
    if not shutil.which("node"):
        sys.exit("FAIL: node is required to exercise the render function")
    render_real_tool_list()
    print("OK")
