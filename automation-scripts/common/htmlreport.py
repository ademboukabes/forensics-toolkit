"""Static HTML reports, readable offline from the Finder (file://, no script, no download).

report.html in each report folder: flags, possible flags, notes, images,
every output file. index.html in the reports root: every report of the folder.
"""

import html
import json
import os
from datetime import datetime
from urllib.parse import quote

IMAGE_EXT = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp"}
MAX_FILES = 800
MAX_IMAGES = 60
# images worth showing first, in this order (path fragments)
IMAGE_PRIORITY = ("fixed.png", "sstv/", "spectrogram", "objects/", "streams_raw/files/", "foremost/",
                  "binwalk", "bitplanes/")

CSS = """
:root{--bg:#f2f4f6;--panel:#fff;--ink:#18212b;--muted:#5b6672;--line:#d5dbe1;--link:#1f4e99;
--tag:#f4c430;--tag-ink:#1d1600;--maybe:#8a6d00;--ok:#2f7a3e;--bad:#a33a2a}
@media (prefers-color-scheme:dark){:root{--bg:#161b21;--panel:#1d242c;--ink:#e3e8ee;--muted:#9aa6b2;
--line:#2f3a45;--link:#8db4f0;--tag:#f4c430;--tag-ink:#1d1600;--maybe:#e0c050;--ok:#7cc48a;--bad:#f08b7a}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 -apple-system,BlinkMacSystemFont,
"Segoe UI",Roboto,"Helvetica Neue",sans-serif}
main{max-width:980px;margin:0 auto;padding:32px 24px 64px}
a{color:var(--link)}a:focus-visible,summary:focus-visible{outline:2px solid var(--link);outline-offset:2px}
code,.mono{font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;font-size:.92em}
h1{font-size:1.6rem;line-height:1.25;margin:0 0 4px;word-break:break-all}
h2{font-size:1.05rem;margin:36px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}
.meta{color:var(--muted);margin:0}
.flags{display:flex;flex-direction:column;gap:10px;margin:22px 0 4px}
.tag{display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 14px;background:var(--tag);color:var(--tag-ink);
padding:14px 18px;border-radius:4px 14px 14px 4px;border-left:10px solid rgba(0,0,0,.25)}
.tag code{font-size:1.25rem;font-weight:700;word-break:break-all}
.tag small{opacity:.8}.tag a{color:inherit}
.maybe{display:flex;flex-wrap:wrap;gap:4px 14px;padding:10px 16px;border:2px dashed var(--maybe);
border-radius:4px 14px 14px 4px;color:var(--ink)}
.maybe code{font-weight:700;word-break:break-all}.maybe small{color:var(--muted)}
.none{padding:14px 18px;border:1px solid var(--line);border-radius:6px;background:var(--panel)}
ul.notes{margin:0;padding-left:20px}ul.notes li{margin:4px 0;overflow-wrap:anywhere}
.gallery{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:12px}
.gallery figure{margin:0;background:var(--panel);border:1px solid var(--line);border-radius:6px;overflow:hidden}
.gallery img{display:block;width:100%;height:150px;object-fit:contain;background:
repeating-conic-gradient(#0000000d 0 25%,#0000 0 50%) 0 0/16px 16px;image-rendering:pixelated}
.gallery figcaption{padding:6px 8px;font-size:.8rem;color:var(--muted);overflow-wrap:anywhere}
details{background:var(--panel);border:1px solid var(--line);border-radius:6px;margin:8px 0}
summary{cursor:pointer;padding:9px 12px;font-weight:600}
details>div,details>table,details>ul{padding:0 12px 12px}
ul.files{list-style:none;margin:0;padding:0 12px 12px}ul.files li{padding:2px 0;overflow-wrap:anywhere}
ul.files .size{color:var(--muted);margin-left:8px}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:.85rem;color:var(--muted);font-weight:600}
td.st-ok{color:var(--ok)}td.st-bad{color:var(--bad)}
.reports td:first-child{overflow-wrap:anywhere}
.pill{display:inline-block;background:var(--tag);color:var(--tag-ink);border-radius:3px 9px 9px 3px;
padding:1px 8px;margin:2px 4px 2px 0;font-weight:700}
.pill.maybe-pill{background:none;border:1.5px dashed var(--maybe);color:var(--ink);font-weight:600}
@media (max-width:600px){main{padding:20px 14px 48px}.tag code{font-size:1.05rem}}
"""


def _e(s):
    return html.escape(str(s), quote=True)


def _rel(path, base):
    """Link to `path` from `base`; container paths (/work/...) are resolved against the report."""
    if not path:
        return None
    if os.path.isabs(path) and not os.path.exists(path):
        return None
    try:
        r = os.path.relpath(path, base)
    except ValueError:
        return None
    return r.replace(os.sep, "/")


def _href(rel):
    return html.escape("/".join(quote(part) for part in rel.split("/")), quote=True)


def _size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def _page(title, body):
    return ("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>{_e(title)}</title><style>{CSS}</style></head><body><main>{body}</main></body></html>\n")


def _flag_blocks(flags, maybe, inherited=False):
    out = []
    seen = []
    for f in flags:
        if f["flag"] in seen:
            continue
        seen.append(f["flag"])
        srcs = sorted({x["source"] for x in flags if x["flag"] == f["flag"]})
        out.append(f'<div class="tag"><code>{_e(f["flag"])}</code>'
                   f'<small>{_e(f["encoding"])} in {_e(", ".join(srcs[:3]))}'
                   f'{" and %d more" % (len(srcs) - 3) if len(srcs) > 3 else ""}</small></div>')
    for m in maybe:
        if m["flag"] in seen:
            continue
        seen.append(m["flag"])
        out.append(f'<div class="maybe"><code>{_e(m["flag"])}</code>'
                   f'<small>{"cut flag, no closing brace: look for the rest" if m.get("partial") else "possible flag, prefix not given: rerun with -p"}.'
                   f' Found in {_e(m["source"])}</small></div>')
    if not out:
        if inherited:
            return ""
        return ('<div class="none">No flag found automatically. Start with the notes below, '
                'then open the files they point to.</div>')
    return '<div class="flags">' + "".join(out) + "</div>"


def _walk(outdir):
    files = []
    for root, dirs, names in os.walk(outdir):
        dirs.sort()
        for n in sorted(names):
            if n in ("report.html",):
                continue
            p = os.path.join(root, n)
            try:
                files.append((os.path.relpath(p, outdir).replace(os.sep, "/"), os.path.getsize(p)))
            except OSError:
                pass
            if len(files) >= MAX_FILES:
                return files, True
    return files, False


def _images(files):
    imgs = [f for f in files if os.path.splitext(f[0])[1].lower() in IMAGE_EXT and f[1] > 0]

    def rank(f):
        for i, key in enumerate(IMAGE_PRIORITY):
            if key in f[0]:
                return i
        return len(IMAGE_PRIORITY)
    imgs.sort(key=lambda f: (rank(f), f[0]))
    return imgs[:MAX_IMAGES]


def _title(data, d=""):
    if data.get("module") == "secrets":
        return "Secrets of the run"
    return os.path.basename(data.get("target", "")) or d or "report"


def load_reports(root):
    """{folder: summary data} of every report in root, plus the parent / children links.

    A report's target lives inside the folder of the report that extracted it,
    so the folder name in the target path gives the parent."""
    reports = {}
    for d in os.listdir(root) if os.path.isdir(root) else []:
        js = os.path.join(root, d, "summary.json")
        if not os.path.isfile(js):
            continue
        try:
            with open(js, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            continue
        data["_mtime"] = os.path.getmtime(js)
        reports[d] = data
    for d, data in reports.items():
        target = data.get("target", "").replace(os.sep, "/")
        data["_parent"] = next((p for p in reports if p != d and f"/{p}/" in target), None)
    for d, data in reports.items():
        data["_children"] = sorted((c for c, cd in reports.items() if cd.get("_parent") == d),
                                   key=lambda c: reports[c]["_mtime"])
    return reports


def _descendant_flags(d, reports, seen=None):
    seen = seen if seen is not None else set()
    out = []
    for c in reports.get(d, {}).get("_children", []):
        if c in seen:
            continue
        seen.add(c)
        for f in reports[c].get("flags", []):
            out.append((f["flag"], c))
        out += _descendant_flags(c, reports, seen)
    return out


def write_report(data, outdir, reports=None):
    """report.html for one report folder (data = summary.json content)."""
    files, cut = _walk(outdir)
    target = data.get("target", "")
    name = _title(data)
    me = os.path.basename(outdir)
    reports = reports if reports is not None else {}
    parent = data.get("_parent")
    up = ""
    if parent and parent in reports:
        up = f' Extracted by <a href="../{_href(parent)}/report.html">{_e(_title(reports[parent], parent))}</a>.'
    parts = [f"<h1>{_e(name)}</h1>",
             f'<p class="meta">{_e(data.get("module", ""))} module, {_e(data.get("elapsed_seconds", "?"))} s'
             f'{", " + _e(data["finished"]) if data.get("finished") else ""}.{up} '
             f'<a href="../index.html">All reports</a></p>']
    own = {f["flag"] for f in data.get("flags", [])}
    inherited = [(f, c) for f, c in _descendant_flags(me, reports) if f not in own]
    blocks = _flag_blocks(data.get("flags", []), data.get("possible_flags", []), bool(inherited))
    parts.append(blocks)
    if inherited:
        uniq = list(dict.fromkeys(inherited))
        parts.append('<div class="flags">' + "".join(
            f'<div class="tag"><code>{_e(f)}</code><small>in <a href="../{_href(c)}/report.html">'
            f'{_e(_title(reports[c], c))}</a>, extracted from this file</small></div>' for f, c in uniq) + "</div>")

    notes = data.get("notes", [])
    parts.append("<h2>What the analysis found</h2>")
    parts.append('<ul class="notes">' + "".join(f"<li>{_e(n)}</li>" for n in notes) + "</ul>"
                 if notes else '<p class="meta">Nothing notable.</p>')

    arts = data.get("artifacts", [])
    if arts:
        parts.append("<h2>Extracted files</h2><ul class=\"notes\">")
        for a in arts:
            rel = _rel(_local(a["path"], target, outdir), outdir)
            label = os.path.basename(a["path"].rstrip("/")) or a["path"]
            link = f'<a href="{_href(rel)}">{_e(label)}</a>' if rel else f"<code>{_e(a['path'])}</code>"
            parts.append(f"<li>{link} {_e(a.get('desc', ''))}</li>")
        parts.append("</ul>")

    kids = data.get("_children", [])
    if kids:
        parts.append("<h2>Files sent to their own analysis</h2><ul class=\"notes\">")
        for c in kids:
            cd = reports[c]
            n = len({f["flag"] for f in cd.get("flags", [])})
            parts.append(f'<li><a href="../{_href(c)}/report.html">{_e(_title(cd, c))}</a> '
                         f'({_e(cd.get("module", ""))}{", %d flag(s)" % n if n else ""})</li>')
        parts.append("</ul>")

    imgs = _images(files)
    if imgs:
        main = [f for f in imgs if "bitplanes/" not in f[0]]
        planes = [f for f in imgs if "bitplanes/" in f[0]]
        if main:
            parts.append("<h2>Images</h2>" + _gallery(main))
        if planes:
            parts.append(f"<details><summary>Bit planes ({len(planes)} images, look at *_bit0 first)</summary>"
                         f"<div>{_gallery(planes)}</div></details>")

    parts.append("<h2>Every output file</h2>")
    groups = {}
    for rel, size in files:
        top = rel.split("/", 1)[0] if "/" in rel else ""
        groups.setdefault(top, []).append((rel, size))
    for top in sorted(groups, key=lambda k: (k != "", k)):
        items = groups[top]
        lis = "".join(f'<li><a href="{_href(r)}">{_e(r)}</a><span class="size">{_size(s)}</span></li>'
                      for r, s in items)
        if top == "":
            parts.append(f'<details open><summary>Report files ({len(items)})</summary>'
                         f'<ul class="files">{lis}</ul></details>')
        else:
            parts.append(f'<details><summary>{_e(top)}/ ({len(items)} files)</summary>'
                         f'<ul class="files">{lis}</ul></details>')
    if cut:
        parts.append(f'<p class="meta">Only the first {MAX_FILES} files are listed.</p>')

    tools = data.get("tools", {})
    if tools:
        rows = "".join(
            f'<tr><td>{_e(k)}</td><td class="{"st-ok" if v == "ok" else "st-bad"}">{_e(v)}</td></tr>'
            for k, v in sorted(tools.items()))
        bad = sum(1 for v in tools.values() if v != "ok")
        parts.append(f"<details><summary>Tools run ({len(tools)}, {bad} not ok)</summary>"
                     f"<table><tr><th>tool</th><th>status</th></tr>{rows}</table></details>")
    path = os.path.join(outdir, "report.html")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(_page(f"{name}: forensics report", "".join(parts)))
    return path


def _local(path, target, outdir):
    """Artifacts are recorded with absolute paths; they live in the report folder."""
    if os.path.exists(path):
        return path
    # report moved (container /work -> host folder): keep the part after the report folder name
    base = os.path.basename(outdir)
    if base in path:
        return os.path.join(outdir, path.split(base, 1)[1].lstrip("/"))
    return None


def _gallery(imgs):
    return '<div class="gallery">' + "".join(
        f'<figure><a href="{_href(r)}"><img loading="lazy" src="{_href(r)}" alt="{_e(r)}"></a>'
        f"<figcaption>{_e(r)}</figcaption></figure>" for r, _s in imgs) + "</div>"


def write_index(root, rerender=False):
    """index.html in the reports root (every report, extracted files under their source).
    rerender: write every report.html again, now that parents and children are known
    (once, at the end of a run)."""
    reports = load_reports(root)
    if rerender:
        for d, data in reports.items():
            try:
                write_report(data, os.path.join(root, d), reports)
            except OSError:
                pass
    tops = sorted((d for d, x in reports.items() if not x.get("_parent") or x["_parent"] not in reports),
                  key=lambda d: (reports[d].get("module") == "secrets", reports[d]["_mtime"]))
    all_flags = []
    body_rows = []

    def row(d, depth, seen):
        if d in seen:
            return
        seen.add(d)
        data = reports[d]
        flags = list(dict.fromkeys(f["flag"] for f in data.get("flags", [])))
        maybe = [m["flag"] for m in data.get("possible_flags", []) if m["flag"] not in flags]
        for f in flags:
            if f not in all_flags:
                all_flags.append(f)
        cell = "".join(f'<span class="pill"><code>{_e(f)}</code></span>' for f in flags)
        cell += "".join(f'<span class="pill maybe-pill"><code>{_e(f)}</code></span>' for f in maybe[:3])
        link = f"{_href(d)}/report.html" if os.path.isfile(os.path.join(root, d, "report.html")) \
            else f"{_href(d)}/summary.md"
        pad = f' style="padding-left:{10 + 22 * min(depth, 6)}px"' if depth else ""
        lead = "extracted: " if depth else ""
        body_rows.append(f'<tr><td{pad}><span class="meta">{lead}</span><a href="{link}">{_e(_title(data, d))}</a>'
                         f'<br><span class="meta">{_e(data.get("module", ""))}, '
                         f'{datetime.fromtimestamp(data["_mtime"]).strftime("%d/%m %H:%M")}</span></td>'
                         f'<td>{cell or "<span class=meta>none</span>"}</td></tr>')
        for c in data.get("_children", []):
            row(c, depth + 1, seen)

    seen = set()
    for d in tops:
        row(d, 0, seen)
    top = ('<div class="flags">' + "".join(f'<div class="tag"><code>{_e(f)}</code></div>' for f in all_flags)
           + "</div>") if all_flags else '<div class="none">No flag found automatically yet.</div>'
    body = (f"<h1>{_e(os.path.basename(os.path.dirname(os.path.abspath(root))) or 'Reports')}</h1>"
            f'<p class="meta">{len(reports)} report(s) in this folder. Flags in yellow; dashed ones have a '
            f"prefix you did not give. Files extracted by an analysis are listed under it.</p>{top}"
            f'<h2>Reports</h2><table class="reports"><tr><th>file</th><th>flags</th></tr>{"".join(body_rows)}</table>')
    path = os.path.join(root, "index.html")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(_page("Forensics reports", body))
    return path
