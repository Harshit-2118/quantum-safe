"""Static markup and CSP checks against the actual generated file; not browser evidence."""
import base64
import hashlib
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

class Viewer(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.tags, self.current, self.blocks = [], None, []
    def handle_starttag(self, tag, attrs):
        assert len(attrs) == len(dict(attrs)), "duplicate markup attribute"
        attrs = dict(attrs)
        assert not any(a.startswith("on") for a in attrs), "inline event handler"
        assert not any(a in attrs for a in ("src", "srcset", "href", "action", "formaction")), "external or navigational markup"
        self.tags.append((tag, attrs))
        if tag in ("script", "style"):
            self.current = (tag, attrs, [])
    def handle_data(self, data):
        if self.current:
            self.current[2].append(data)
    def handle_endtag(self, tag):
        if self.current and tag == self.current[0]:
            self.blocks.append(self.current)
            self.current = None

def main():
    file = Path(sys.argv[1])
    html = file.read_text(encoding="utf-8")
    p = Viewer()
    p.feed(html)
    attributes = dict((a["id"], (t,a)) for t,a in p.tags if "id" in a)
    assert len(attributes) == sum("id" in a for _,a in p.tags)
    csp = [a["content"] for t,a in p.tags if t == "meta" and a.get("http-equiv") == "Content-Security-Policy"]
    assert len(csp) == 1
    directives = dict((parts[0], parts[1:]) for directive in csp[0].split(";") if (parts:=directive.strip().split()))
    for name in ("default-src","connect-src","img-src","font-src","object-src","base-uri","form-action","worker-src"):
        assert directives.get(name) == ["'none'"], name
    def digest(code):
        return "'sha256-"+base64.b64encode(hashlib.sha256(code.encode()).digest()).decode()+"'"
    js = ["".join(data) for t,a,data in p.blocks if t=="script" and a.get("type")!="application/json"]
    css = ["".join(data) for t,a,data in p.blocks if t=="style"]
    assert len(js)==1 and len(css)==1
    assert directives["script-src"]==[digest(js[0])]
    assert directives["style-src"]==[digest(css[0])]
    assert not re.search(r"\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\s*\(",js[0]), "network operation in bundled script"
    for pattern in (r"\b(?:localStorage|sessionStorage|indexedDB|serviceWorker)\b",r"\.(?:innerHTML|outerHTML)\s*=",r"\b(?:eval|Function)\s*\("):
        assert not re.search(pattern,js[0]), pattern
    for control in ("choose-file","clear-report","load-example","export-summary","reset-filters"):
        assert attributes[control][0] == "button"
    for select in ("family-filter","status-filter","example-select"):
        assert attributes[select][0] == "select"
        assert any(t=="label" and a.get("for")==select for t,a in p.tags)
    assert attributes["status"][1].get("role") == "status"
    assert "hidden" in attributes["report"][1]
    assert attributes["report-file"][1].get("type") == "file"
    assert sum(t=="h1" for t,_ in p.tags)==1
    assert any(t=="details" for t,_ in p.tags)
    print(json.dumps({"status":"pass","scope":"static generated HTML/CSP only; no browser or screen reader claim","sha256":hashlib.sha256(file.read_bytes()).hexdigest(),"bytes":file.stat().st_size,"controls":8,"cspDirectives":len(directives)}))
if __name__=="__main__":
    main()
