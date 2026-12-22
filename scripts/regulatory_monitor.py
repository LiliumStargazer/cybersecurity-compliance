"""Weekly regulatory watch. No legal conclusions are inferred from changes."""
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen

STATE = Path("monitor-state/state.json")
CELLAR = "https://publications.europa.eu/webapi/rdf/sparql"
NORMATTIVA = "https://api.normattiva.it/t/normattiva.api/bff-opendata/v1/api/v1/ricerca/aggiornati"
NORM_LINK = "https://www.normattiva.it/eli/id/2024/10/01/24G00155/CONSOLIDATED"
EU_SOURCES = {
    "nis2-eu": ("NIS2 — direttiva UE", "32022L2555", "https://eur-lex.europa.eu/eli/dir/2022/2555/oj/ita"),
    "nis2-proposal": ("NIS2 — proposta di modifica COM(2026) 13", "52026PC0013", "https://eur-lex.europa.eu/procedure/EN/2026_12"),
    "cra": ("CRA — regolamento UE", "32024R2847", "https://eur-lex.europa.eu/eli/reg/2024/2847/oj/ita"),
    "machinery": ("Regolamento macchine", "32023R1230", "https://eur-lex.europa.eu/eli/reg/2023/1230/oj/ita"),
}
ACN_SOURCES = {
    "nis2-acn-base": ("NIS2 — specifiche di base ACN", "https://www.acn.gov.it/portale/nis/modalita-specifiche-base"),
    "nis2-acn-faq": ("NIS2 — FAQ ACN", "https://www.acn.gov.it/portale/faq/nis/misure-di-sicurezza-e-notifica-di-incidenti"),
}

def fetch(url, accept, payload=None):
    headers = {"Accept": accept, "User-Agent": "cybersecurity-compliance-monitor/1.0"}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    for attempt in range(3):
        try:
            with urlopen(Request(url, data=payload, headers=headers), timeout=30) as response:
                data = response.read(8_000_001)
                if len(data) > 8_000_000:
                    raise ValueError("response too large")
                return data
        except (OSError, TimeoutError):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)

def cellar_query(celex):
    if not re.fullmatch(r"[035][A-Z0-9]+", celex):
        raise ValueError("invalid CELEX")
    return """
PREFIX cdm: <http://publications.europa.eu/ontology/cdm#>
PREFIX xsd: <http://www.w3.org/2001/XMLSchema#>
SELECT DISTINCT ?relation ?id WHERE {
  ?act cdm:resource_legal_id_celex "%s"^^xsd:string .
  {
    BIND("document" AS ?relation)
    BIND("%s" AS ?id)
  } UNION {
    ?act cdm:resource_legal_in-force ?status .
    BIND("in-force" AS ?relation)
    BIND(STR(?status) AS ?id)
  } UNION {
    ?related ?predicate ?act ;
             cdm:resource_legal_id_celex ?id .
    FILTER(REGEX(STR(?predicate), "amend|correct|consolidat|based_on|implement|repeal|preparatory|proposal", "i"))
    BIND(CONCAT("incoming:", STRAFTER(STR(?predicate), "#")) AS ?relation)
  } UNION {
    ?act ?predicate ?related .
    ?related cdm:resource_legal_id_celex ?id .
    FILTER(REGEX(STR(?predicate), "amend|correct|consolidat|based_on|implement|repeal|preparatory|proposal", "i"))
    BIND(CONCAT("outgoing:", STRAFTER(STR(?predicate), "#")) AS ?relation)
  } %s
}
""" % (celex, celex, (
        '''UNION {
    ?version cdm:resource_legal_id_celex ?id .
    FILTER(STRSTARTS(STR(?id), "%s-"))
    BIND("consolidated" AS ?relation)
  }''' % ("0" + celex[1:]) if celex.startswith("3") else ""
    ))

def parse_cellar(raw, celex):
    rows = json.loads(raw)["results"]["bindings"]
    values = sorted({row["relation"]["value"] + " | " + row["id"]["value"] for row in rows})
    if "document | " + celex not in values:
        raise ValueError("CELLAR did not return the reference act")
    return values

def cellar(celex):
    query = urlencode({"query": cellar_query(celex), "format": "application/sparql-results+json"})
    return parse_cellar(fetch(CELLAR + "?" + query, "application/sparql-results+json"), celex)

class PageText(HTMLParser):
    """Use main/article when available; ignore scripts and layout chrome."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []
        self.body = []
        self.main = []
        self.links = []
    def handle_starttag(self, tag, attrs):
        if tag in {"br", "img", "meta", "link", "input", "hr", "source", "wbr", "area", "embed", "param", "col", "base", "track"}:
            return
        self.stack.append(tag)
        if tag == "a" and not self.ignored():
            href = dict(attrs).get("href", "")
            if href and re.search(r"\.pdf(?:$|\?)|/nis/|/faq/nis/", href, re.I):
                self.links.append(href.split("?")[0])
    def handle_endtag(self, tag):
        if tag in self.stack:
            index = len(self.stack) - 1 - self.stack[::-1].index(tag)
            del self.stack[index:]
    def ignored(self):
        return any(tag in self.stack for tag in ("script", "style", "noscript", "head", "nav", "footer", "header", "aside"))
    def handle_data(self, data):
        if self.ignored():
            return
        data = " ".join(data.split())
        if data:
            self.body.append(data)
            if "main" in self.stack or "article" in self.stack:
                self.main.append(data)

def parse_acn(raw):
    parser = PageText()
    parser.feed(raw.decode("utf-8", errors="replace"))
    text = " ".join(parser.main or parser.body)
    if len(text) < 400 or not re.search(r"\bnis\b|nis2", text, re.I) or not re.search(r"misure|specifiche|incidenti", text, re.I):
        raise ValueError("ACN page lacks expected regulatory content (blocked or client-rendered)")
    if re.search(r"access denied|verify you are human|captcha|errore nel caricamento", text, re.I):
        raise ValueError("ACN page returned a challenge or error")
    # Ignore query parameters on document links; keep text and document paths.
    return ["sha256:" + digest([text, *sorted(set(parser.links))])]

def acn(url):
    # Use the same rendered representation on every run, to avoid raw/rendered
    # switching generating false alerts. The hosted runner includes Chrome.
    with tempfile.TemporaryDirectory() as profile:
        env = {key: value for key, value in os.environ.items()
               if key not in {"GH_TOKEN", "GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN"}}
        rendered = subprocess.check_output(
            ["google-chrome", "--headless", "--disable-gpu",
             "--dump-dom", "--virtual-time-budget=15000",
             "--user-data-dir=" + profile, url],
            env=env, stderr=subprocess.DEVNULL, timeout=60,
        )
    return parse_acn(rendered)

def normattiva(start, end):
    payload = json.dumps({
        "dataInizioAggiornamento": start.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "dataFineAggiornamento": end.isoformat(timespec="seconds").replace("+00:00", "Z"),
    }).encode()
    result = json.loads(fetch(NORMATTIVA, "application/json", payload))
    records = result["listaAtti"]
    if int(result.get("numeroPagine", 1)) > 1:
        raise ValueError("Normattiva returned paginated results; interval incomplete")
    if not isinstance(records, list):
        raise ValueError("invalid Normattiva response")
    return sorted({
        str(row.get("dataUltimaModifica") or "") + " | " + str(row.get("ultimiAttiModificanti") or "")
        for row in records if row.get("codiceRedazionale") == "24G00155"
    })

def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

def gh(*args, input=None):
    return subprocess.check_output(["gh", *args], input=input, text=True)

def existing_markers():
    # List all issues (even closed), not search: search indexing can lag.
    endpoint = "repos/" + os.environ["GITHUB_REPOSITORY"] + "/issues?state=all&per_page=100"
    pages = json.loads(gh("api", "--paginate", "--slurp", endpoint))
    return {
        marker
        for page in pages for issue in page
        if not issue.get("pull_request") and issue.get("user", {}).get("login") == "github-actions[bot]"
        for marker in re.findall(r"<!-- regulatory-monitor:([0-9a-f]{64}) -->", issue.get("body") or "")
    }

def notify(key, title, url, previous, current, markers):
    marker = digest([key, previous, current])
    if marker in markers:
        print(f"{key}: issue already exists")
        return
    added = sorted(set(current) - set(previous))
    removed = sorted(set(previous) - set(current))
    def listing(items):
        # Escape Markdown/HTML and cap issue size; do not execute external content.
        return "\n".join("- " + re.sub(r"[^a-zA-Z0-9_ .:|/()\[\]-]", "?", item)[:300] for item in items[:50]) or "- Nessuno"
    body = (
        f"Fonte ufficiale: {url}\n\n"
        "Il monitor ha rilevato una variazione rispetto alla precedente verifica. "
        "Non implica necessariamente una modifica normativa in vigore.\n\n"
        f"### Elementi nuovi\n{listing(added)}\n\n"
        f"### Elementi non più presenti\n{listing(removed)}\n\n"
        "- [ ] Verificare il documento e la sua vigenza.\n"
        "- [ ] Valutare impatto, responsabilità e scadenze.\n"
        "- [ ] Aggiornare le fonti archiviate, se necessario.\n\n"
        f"<!-- regulatory-monitor:{marker} -->"
    )
    endpoint = "repos/" + os.environ["GITHUB_REPOSITORY"] + "/issues"
    gh("api", "--method", "POST", endpoint, "--input", "-", input=json.dumps({
        "title": "[Monitor normativo] " + title, "body": body
    }))
    markers.add(marker)
    print(f"{key}: issue created")

def reconcile(key, title, url, current, state, markers):
    previous = state.get(key)
    if previous is None:
        print(f"{key}: baseline initialized ({len(current)} elements)")
    elif previous != current:
        notify(key, title, url, previous, current, markers)
    else:
        print(f"{key}: unchanged")
    state[key] = current

def save_state(state):
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(state, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

def main():
    state = json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {}
    if not isinstance(state, dict):
        raise ValueError("invalid persisted state")
    markers = existing_markers()
    errors = []
    now = dt.datetime.now(dt.timezone.utc)
    for key, (title, celex, url) in EU_SOURCES.items():
        try:
            reconcile(key, title, url, cellar(celex), state, markers)
        except Exception as exc:
            errors.append((key, type(exc).__name__))
            print(f"{key}: ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
    for key, (title, url) in ACN_SOURCES.items():
        try:
            reconcile(key, title, url, acn(url), state, markers)
        except Exception as exc:
            errors.append((key, type(exc).__name__))
            print(f"{key}: ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
    try:
        # Keep a rolling history of observed updates; overlap the last successful check.
        previous = state.get("nis2-it", [])
        start = dt.datetime.fromisoformat(state["normattiva_checked_at"]) - dt.timedelta(days=1) if "normattiva_checked_at" in state else now - dt.timedelta(days=14)
        found = set(previous)
        while start < now:
            end = min(start + dt.timedelta(days=7), now)
            found.update(normattiva(start, end))
            start = end
        reconcile("nis2-it", "NIS2 — D.Lgs. 138/2024", NORM_LINK, sorted(found), state, markers)
        state["normattiva_checked_at"] = now.isoformat()
    except Exception as exc:
        errors.append(("nis2-it", type(exc).__name__))
        print(f"nis2-it: ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
    save_state(state)
    if errors:
        print("Incomplete monitoring: " + ", ".join(key for key, _ in errors), file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
