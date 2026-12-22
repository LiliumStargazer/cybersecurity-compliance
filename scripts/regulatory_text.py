"""Deterministic parsing and comparison of official legislative texts."""
import datetime as dt
import difflib
import io
import json
import re
import time
import unicodedata
import xml.etree.ElementTree as ET
import zipfile
from html.parser import HTMLParser
from urllib.error import HTTPError
from urllib.request import Request, urlopen

EU_MINIMUM = {"32022L2555": 46, "32024R2847": 71, "32023R1230": 54}
NORM_API = "https://api.normattiva.it/t/normattiva.api/bff-opendata/v1/api/v1"

def normalize(value):
    return " ".join(unicodedata.normalize("NFC", value).replace("\u00ad", "").split())

class EurLexParser(HTMLParser):
    """Use stable ELI article/annex ids, not prose mentions of articles."""
    void = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []
        self.sections = {}
    def handle_starttag(self, tag, attrs):
        if tag in self.void:
            return
        attrs = dict(attrs)
        ident = attrs.get("id", "")
        classes = set(attrs.get("class", "").split())
        key = None
        if tag == "div":
            match = re.fullmatch(r"art_(\d+(?:[-_ ]?[a-z]+)?)", ident, re.I)
            annex = re.fullmatch(r"anx_([IVXLCDM]+(?:[-_ ]?[a-z]+)?)", ident, re.I)
            if match and "eli-subdivision" in classes:
                key = "Articolo " + match.group(1).replace("_", " ")
            elif annex:
                key = "Allegato " + annex.group(1)
        if key:
            if key in self.sections:
                raise ValueError(f"duplicate legislative section {key}")
            self.sections[key] = []
        ignore = tag in {"script", "style", "noscript"} or bool(classes & {"modref", "arrow"})
        self.stack.append((tag, key, ignore))
    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                return
    def handle_data(self, data):
        if any(frame[2] for frame in self.stack):
            return
        active = next((frame[1] for frame in reversed(self.stack) if frame[1]), None)
        if active and normalize(data):
            self.sections[active].append(data)

def validate_sections(sections, minimum):
    articles = [key for key in sections if key.startswith("Articolo ")]
    # Guard against login pages, incomplete downloads and parser/layout changes.
    if len(articles) < minimum or any(not value or len(value) < 12 for value in sections.values()):
        raise ValueError(f"legislative text incomplete: {len(articles)} articles (minimum {minimum})")
    return sections

def parse_eurlex(raw, celex, minimum=None):
    text = raw.decode("utf-8-sig")
    # Identity check prevents a different act from replacing a baseline.
    base = celex.split("-")[0]
    if base not in text and "3" + base[1:] not in text:
        raise ValueError("EUR-Lex did not return the expected CELEX")
    parser = EurLexParser()
    parser.feed(text)
    result = {key: normalize(" ".join(parts)) for key, parts in parser.sections.items()}
    original = "3" + base[1:]
    return validate_sections(result, minimum if minimum is not None else int(EU_MINIMUM[original] * 0.9))

def eu_text(celex, metadata, fetch):
    prefix = "0" + celex[1:] + "-"
    versions = sorted(row.split(" | ", 1)[1] for row in metadata
                      if row.startswith("consolidated | " + prefix)
                      and re.fullmatch(re.escape(prefix) + r"\d{8}", row.split(" | ", 1)[1]))
    # An existing consolidation is preferred; never silently fall back to an older original.
    if not versions:
        raise ValueError("CELLAR did not return a consolidated version")
    version = versions[-1]
    url = "https://eur-lex.europa.eu/legal-content/IT/TXT/HTML/?uri=CELEX:" + version
    return {"version": version, "url": url, "sections": parse_eurlex(fetch(url, "text/html"), version)}

def localname(tag):
    return tag.rsplit("}", 1)[-1]

def parse_akn(raw, minimum=39):
    if b"<!DOCTYPE" in raw.upper():
        raise ValueError("Unexpected XML doctype")
    root = ET.fromstring(raw)
    if localname(root.tag) != "akomaNtoso":
        raise ValueError("not an Akoma Ntoso document")
    acts = [child for child in root if localname(child.tag) == "act"]
    if len(acts) != 1:
        raise ValueError("expected exactly one act")
    act = acts[0]
    meta = next((child for child in act if localname(child.tag) == "meta"), None)
    if meta is None:
        raise ValueError("missing act identification")
    identity = ET.tostring(meta, encoding="unicode")
    if "24G00155" not in identity and not re.search(r"2024-09-04[/;].*?138(?:[/;\"@\s<]|$)", identity):
        raise ValueError("Akoma Ntoso does not identify D.Lgs. 138/2024")
    body = next((child for child in act if localname(child.tag) == "body"), None)
    if body is None:
        raise ValueError("missing legislative body")
    sections = {}
    def visit(element):
        name = localname(element.tag)
        if name in {"quotedStructure", "quotedText", "embeddedStructure"}:
            return
        if name == "article":
            num = next((c for c in element if localname(c.tag) == "num"), None)
            label = normalize("".join(num.itertext())) if num is not None else ""
            match = re.fullmatch(r"(?:Art(?:icolo)?\.?\s*)?(\d+(?:\s*[- ]?\s*[a-z]+)?)\.?", label, re.I)
            if not match:
                raise ValueError(f"unexpected article number: {label}")
            key = "Articolo " + normalize(match.group(1)).replace(" ", "-")
            if key in sections:
                raise ValueError(f"duplicate {key}")
            # Preserve text, headings and numbers; ignore editorial notes.
            def parts(node):
                if localname(node.tag) in {"authorialNote", "note", "remark"}:
                    return []
                result = [node.text or ""]
                for child in node:
                    result.extend(parts(child))
                    result.append(child.tail or "")
                return result
            sections[key] = normalize(" ".join(parts(element)))
            return
        for child in element:
            visit(child)
    visit(body)
    return validate_sections(sections, minimum)

def norm_request(path, method="GET", payload=None):
    headers = {"Accept": "application/json, application/zip", "User-Agent": "cybersecurity-compliance-monitor/1.0"}
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode()
    try:
        with urlopen(Request(NORM_API + path, data=data, headers=headers, method=method), timeout=30) as response:
            content = response.read(8_000_001)
            if len(content) > 8_000_000:
                raise ValueError("Normattiva export too large")
            return content
    except HTTPError as exc:
        # Some deployments signal completion with 303 and only x-ipzs-location.
        if exc.code == 303 and path.startswith("/ricerca-asincrona/check-status/"):
            return b'{"stato":3}'
        raise

def parse_norm_zip(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        candidates = [entry for entry in archive.infolist()
                      if entry.filename.lower().endswith((".xml", ".akn")) and not entry.is_dir()]
        if not candidates or sum(entry.file_size for entry in candidates) > 8_000_000:
            raise ValueError("unexpected Normattiva archive")
        valid = []
        for candidate in candidates:
            try:
                valid.append(parse_akn(archive.read(candidate)))
            except (ET.ParseError, ValueError):
                continue
        if len(valid) != 1:
            raise ValueError("could not uniquely identify the complete decree in Normattiva export")
        return valid[0]

def norm_text(today=None):
    today = today or dt.datetime.now(dt.timezone.utc).date().isoformat()
    payload = {
        "formato": "AKN", "richiestaExport": "V", "tipoRicerca": "A", "modalita": "C",
        "parametriRicerca": {
            "dataInizioPubblicazione": "2024-10-01T00:00:00.000Z",
            "dataFinePubblicazione": "2024-10-01T23:59:59.999Z",
            "dataInizioPubProvvedimento": "2024-10-01",
            "dataFinePubProvvedimento": "2024-10-01",
            "annoProvvedimento": 2024, "numeroProvvedimento": 138, "vigenza": today,
        },
    }
    token = norm_request("/ricerca-asincrona/nuova-ricerca", "POST", payload).decode().strip().strip('"')
    if not re.fullmatch(r"[a-zA-Z0-9-]{10,100}", token):
        raise ValueError("invalid Normattiva export token")
    norm_request("/ricerca-asincrona/conferma-ricerca", "PUT", {"token": token})
    for _ in range(45):
        raw = norm_request("/ricerca-asincrona/check-status/" + token)
        if raw.startswith(b"PK"):
            break
        status = json.loads(raw)["stato"]
        if status == 3:
            raw = norm_request("/collections/download/collection-asincrona/" + token)
            break
        if status not in {0, 1, 2}:
            raise ValueError(f"Normattiva export failed, status {status}")
        time.sleep(2)
    else:
        raise TimeoutError("Normattiva export not ready")
    return {"version": "vigente al " + today,
            "url": "https://www.normattiva.it/eli/id/2024/10/01/24G00155/CONSOLIDATED",
            "sections": parse_norm_zip(raw)}

def section_changes(before, after):
    return [(key, "aggiunto" if key not in before else "rimosso" if key not in after else "modificato")
            for key in sorted(before.keys() | after.keys(), key=section_sort_key)
            if before.get(key) != after.get(key)]

def section_sort_key(key):
    match = re.match(r"Articolo (\d+)(.*)", key)
    return (0, int(match.group(1)), match.group(2)) if match else (1, 0, key)

def excerpts(before, after):
    a, b = before.split(), after.split()
    matcher = difflib.SequenceMatcher(None, a, b, autojunk=True)
    for group in matcher.get_grouped_opcodes(8):
        start, end = group[0], group[-1]
        def limit(value):
            return value if len(value) <= 1400 else value[:1400] + " […]"
        yield limit(" ".join(a[start[1]:end[2]])), limit(" ".join(b[start[3]:end[4]]))

def render_changes(previous, current):
    before, after = previous["sections"], current["sections"]
    changes = section_changes(before, after)
    header = f"### Confronto testuale deterministico\nVersione precedente: {previous['version']}\n\nVersione verificata: {current['version']}\n\n"
    header += f"[Fonte verificata]({current['url']})\n\n"
    if previous["url"] != current["url"]:
        header += f"[Versione precedente]({previous['url']})\n\n"
    else:
        header += "La fonte mantiene lo stesso URL: il testo precedente proviene dallo snapshot archiviato.\n\n"
    if not changes:
        return header + "Nessuna variazione rilevata nei testi delle sezioni monitorate. I metadati possono essere cambiati senza modificare gli articoli.\n\n"
    header += f"**Sezioni variate: {len(changes)}**\n\n" + "\n".join(f"- {key}: {kind}" for key, kind in changes) + "\n\n"
    blocks = []
    remaining = 27000 - len(header)
    for key, kind in changes:
        block = f"#### {key} — {kind}\n"
        old, new = before.get(key, ""), after.get(key, "")
        for i, (left, right) in enumerate(excerpts(old, new)):
            if i == 6:
                block += "\nUlteriori variazioni nella sezione omesse per lunghezza.\n"
                break
            def safe(value):
                return value.replace("\n", " ").replace("\r", " ") or "(assente)"
            block += f"\nPrima:\n\n    {safe(left)}\n\nDopo:\n\n    {safe(right)}\n"
        if len(block) > remaining:
            blocks.append("\nEstratti ulteriori omessi per lunghezza; l'elenco completo delle sezioni variate è sopra.\n")
            break
        blocks.append(block)
        remaining -= len(block)
    return header + "\n".join(blocks) + "\n\n"
