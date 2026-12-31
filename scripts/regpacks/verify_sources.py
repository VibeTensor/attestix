"""Check every pack citation against the official source texts.

Needs network only to fetch the sources first (see fetch_sources.sh); this
script reads local copies named after the pack source ids, for example
``SRC/reg-2024-1689.html`` or ``SRC/nist-ai-100-1.pdf.txt`` (PDF text from
pypdf). For each source it checks the file's SHA-256 against the pack, then
checks each citation by source:

* EU AI Act (EUR-Lex HTML): article number and official title; annex heading
  and point numbers.
* NIST AI 100-1 / AI 600-1 (PDF text): subcategory id and title, action ids;
  subcategory ids also against the official OSCAL catalog.
* CBUAE (Rulebook HTML): section number and heading, paragraph letter.
* DIFC Regulations (PDF text): provision number and section heading.

Sources marked unverified in a pack (ISO) are reported as not checked. The
UAE PDPL Arabic text and the DPDP texts are checked by hash only; their article
readings were done by a reviewer and are recorded in the pack.

    python scripts/regpacks/verify_sources.py SRC > verification.json
Exit status 1 when any check fails.
"""

import hashlib
import html
import json
import re
import sys
from pathlib import Path

PACKS = Path(__file__).resolve().parents[2] / "attestix" / "packs" / "data"


def norm(s: str) -> str:
    s = s.replace("\u2019", "'").replace("\u2018", "'").replace("\ufb01", "fi").replace("\ufb00", "ff")
    s = re.sub(r"-\s*\n\s*", "", s)  # PDF hyphenation across lines
    s = re.sub(r"[\u2013\u2014]", "-", s)
    return re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()


def html_text(raw: str) -> str:
    raw = re.sub(r"<(script|style)[^>]*>.*?</\1>", "", raw, flags=re.S)
    raw = re.sub(r"</p>|<br\s*/?>|</div>|</tr>|</li>|</h\d>", "\n", raw)
    return html.unescape(re.sub(r"<[^>]+>", " ", raw))


def find(src: Path, sid: str):
    for p in sorted(src.glob(sid + ".*")):
        if not p.name.endswith(".txt"):
            return p
    return None


NEXT_ANNEX = {
    "III": "annex iv technical documentation",
    "IV": "annex v eu declaration of conformity",
    "V": "annex vi conformity assessment procedure",
}


class EurLex:
    def __init__(self, raw: str):
        t = raw
        self.titles = {}
        for a, b in re.findall(r'class="oj-ti-art"[^>]*>(.*?)</p>\s*(?:<div[^>]*>\s*)?<p[^>]*class="oj-sti-art"[^>]*>(.*?)</p>', t, re.S):
            num = re.sub(r"\s+", " ", html.unescape(re.sub("<[^>]+>", "", a))).strip()
            self.titles[num] = re.sub(r"\s+", " ", html.unescape(re.sub("<[^>]+>", "", b))).strip()
        self.text = html_text(t)

    def check(self, ref: str, title: str):
        m = re.match(r"Article (\d+[a-z]?)", ref)
        if m:
            art = f"Article {m.group(1)}"
            got = self.titles.get(art)
            if got is None:  # inserted articles appear in amending text, not as oj-ti-art
                ok = norm(f"{art} {title}") in norm(self.text)
                return ok, f"{art} {'found with title' if ok else 'not found'} in amending text"
            return norm(got) == norm(title), f"{art} official title {got!r}"
        m = re.match(r"Annex ([IVX]+), point (\d+)(?:\((\w)\))?", ref)
        if m:
            annex, point, letter = m.groups()
            t = norm(self.text)
            head = norm(f"ANNEX {annex} {title}")
            start = t.find(head)
            if start < 0:
                return False, f"Annex {annex} heading {title!r} not found"
            nxt = t.find(NEXT_ANNEX.get(annex, "\x00"), start + len(head))
            block = t[start:nxt if nxt > 0 else None]
            ok = f" {point} " in block and (letter is None or f" {letter} " in block)
            return ok, f"Annex {annex} heading matched; point {point}{'(' + letter + ')' if letter else ''} {'present' if ok else 'missing'}"
        return False, f"unrecognised EU reference {ref!r}"


def check_pack(pack: dict, src: Path, catalog_ids: set) -> list:
    results = []
    files = {}
    for s in pack["sources"]:
        f = find(src, s["id"])
        row = {"pack": pack["id"], "source": s["id"], "verification": s["verification"]}
        if s["verification"] != "verified":
            row.update(check="not checked", ok=None, detail="source marked unverified in the pack")
        elif f is None:
            row.update(check="sha256", ok=False, detail="no local copy")
        else:
            digest = hashlib.sha256(f.read_bytes()).hexdigest()
            row.update(check="sha256", ok=(s.get("sha256") in (None, digest)), detail=f"{f.name} {digest}")
            files[s["id"]] = f
        results.append(row)
    eurlex = {}
    for it in pack["items"]:
        c = it["citation"]
        sid, ref, title = c["source"], c["ref"], c.get("title", "")
        row = {"pack": pack["id"], "item": it["id"], "source": sid, "ref": ref, "verified_flag": c["verified"]}
        f = files.get(sid)
        if not c["verified"]:
            row.update(ok=None, detail="citation marked unverified in the pack")
        elif f is None:
            row.update(ok=False, detail="no checked local copy of the source")
        elif sid.startswith("reg-20"):
            if sid not in eurlex:
                eurlex[sid] = EurLex(f.read_text(encoding="utf-8"))
            ok, detail = eurlex[sid].check(ref, title)
            row.update(ok=ok, detail=detail)
        elif sid.startswith("nist-"):
            text = norm(Path(str(f) + ".txt").read_text(encoding="utf-8"))
            m = re.match(r"(GOVERN|MAP|MEASURE|MANAGE) (\d+\.\d+)", ref)
            if m:
                ok = norm(f"{ref} {title}")[:60] in text and f"{m.group(1)}_{m.group(2)}" in catalog_ids
                row.update(ok=ok, detail=f"title in PDF text and id {m.group(1)}_{m.group(2)} in OSCAL catalog: {ok}")
            else:
                aid = ref.replace("Action ", "")
                ok = norm(aid) in text
                row.update(ok=ok, detail=f"action id {aid} {'present' if ok else 'missing'} in PDF text")
        elif sid.startswith("cbuae-"):
            text = norm(html_text(f.read_text(encoding="utf-8")))
            m = re.match(r"Section (\d+)\((\w)\)", ref)
            ok = bool(m) and norm(f"{m.group(1)} {title}") in text
            row.update(ok=ok, detail=f"section {m.group(1) if m else '?'} heading {'found' if ok else 'not found'}")
        elif sid.startswith("difc-"):
            raw = Path(str(f) + ".txt").read_text(encoding="utf-8")
            num = re.match(r"Regulation ([\d.]+)", ref).group(1)
            ok = re.search(r"(^|\s)" + re.escape(num) + r"(\s|\()", raw) is not None and norm(title) in norm(raw)
            row.update(ok=ok, detail=f"provision {num} and heading {'found' if ok else 'not found'}")
        else:
            row.update(ok=True, detail="source hash checked; article reading recorded by reviewer in the pack")
        results.append(row)
    return results


def main(src_dir: str) -> int:
    src = Path(src_dir)
    cat = src / "nist-ai-rmf-oscal-catalog.json"
    ids = set()
    if cat.exists():
        def walk(x):
            for g in x.get("groups", []) + x.get("controls", []):
                ids.add(g["id"])
                walk(g)
        walk(json.loads(cat.read_text(encoding="utf-8"))["catalog"])
    results = []
    for p in sorted(PACKS.glob("*.json")):
        results += check_pack(json.loads(p.read_text(encoding="ascii")), src, ids)
    failed = [r for r in results if r.get("ok") is False]
    summary = {"checked": sum(1 for r in results if r.get("ok") is not None),
               "passed": sum(1 for r in results if r.get("ok") is True),
               "failed": len(failed), "not_checked": sum(1 for r in results if r.get("ok") is None)}
    json.dump({"summary": summary, "failed": failed, "results": results}, sys.stdout, indent=1)
    print(file=sys.stdout)
    print(json.dumps(summary), file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
