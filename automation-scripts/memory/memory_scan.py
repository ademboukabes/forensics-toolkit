#!/usr/bin/env python3
"""Memory dump triage with Volatility 3.

- Detects the OS (Windows / Linux / macOS) from the dump.
- Runs a broad plugin set in parallel, every output saved and flag-hunted.
- Highlights suspicious processes, decodes `powershell -enc` payloads.
- Dumps interesting user files found by filescan (Desktop, Documents, ...).
- Streams the raw dump for flags in ASCII and UTF-16LE.
- Searches AES key schedules (and RC4 states on dumps up to 1 GB): the keys
  are listed and reused on the encrypted files of the run.
"""

import argparse
import importlib.util
import os
import re
import shutil
import sys
import time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import keyfind, psdecode  # noqa: E402
from common.secrets import STORE  # noqa: E402
from common.utils import (add_common_args, context_from_args, hunt_dir,  # noqa: E402
                          warn, which)

KEY_SEARCH_BUDGET = 150         # seconds
RC4_SEARCH_MAX = 1024 ** 3      # RC4 state search only on dumps up to this size
MAX_KEYS_LISTED = 60

# Each entry: list of candidate plugin names (first one available is used),
# to support renames between Volatility 3 releases.
WINDOWS_PLUGINS = [
    ["windows.pslist"], ["windows.pstree"], ["windows.psscan"], ["windows.cmdline"],
    ["windows.netscan"], ["windows.netstat"], ["windows.filescan"], ["windows.malfind"],
    ["windows.registry.hashdump", "windows.hashdump"],
    ["windows.registry.lsadump", "windows.lsadump"],
    ["windows.registry.cachedump", "windows.cachedump"],
    ["windows.envars"], ["windows.svcscan"], ["windows.getsids"],
    ["windows.registry.hivelist"], ["windows.registry.userassist"],
    ["windows.consoles"], ["windows.cmdscan"], ["windows.sessions"],
]
LINUX_PLUGINS = [
    ["linux.pslist"], ["linux.pstree"], ["linux.psaux"], ["linux.bash"],
    ["linux.lsof"], ["linux.sockstat"], ["linux.malfind"], ["linux.envars"],
    ["linux.check_syscall"], ["linux.lsmod"],
]
MAC_PLUGINS = [
    ["mac.pslist"], ["mac.pstree"], ["mac.bash"], ["mac.lsof"], ["mac.netstat"],
    ["mac.malfind"],
]

SUSPICIOUS_PROCS = re.compile(
    r"\b(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|"
    r"nc|ncat|netcat|python\d?|perl|ruby|notepad|notepad\+\+|mspaint|winrar|7z\w*|"
    r"truecrypt|veracrypt|keepass\w*|mimikatz|procdump|psexe\w*|teamviewer|anydesk|"
    r"chrome|firefox|msedge|thunderbird|outlook|winword|excel|DumpIt|FTK\w*)(\.exe)?\b",
    re.IGNORECASE)

USER_ROOT = r"\\(?:Users|Documents and Settings)\\[^\\]+\\"
INTERESTING_FILE = re.compile(
    # user documents (Vista+ and XP layouts)
    USER_ROOT + r"(?:Desktop|Documents|My Documents|Downloads|Pictures|My Pictures|Music|Videos)\\.+"
    r"\.(?:txt|png|jpe?g|gif|bmp|zip|7z|rar|pdf|docx?|xlsx?|pptx?|kdbx|ps1|bat|vbs|py|wav|mp3|pcapng?|md|csv|key|pem)$"
    # executables / scripts dropped in AppData or Temp (malware staging)
    r"|" + USER_ROOT + r"(?:AppData\\(?:Roaming|Local)|Application Data|Local Settings\\(?:Application Data|Temp))"
    r"\\.+\.(?:exe|dll|scr|ps1|bat|vbs|js|hta)$"
    r"|\\Windows\\Temp\\.+\.(?:exe|dll|ps1|bat|vbs)$"
    r"|ConsoleHost_history\.txt$|\\[^\\]*flag[^\\]*$",
    re.IGNORECASE)



def vol_command(explicit=None):
    if explicit:
        return explicit.split()
    for exe in ("vol", "vol3", "volatility3", "vol.py"):
        if shutil.which(exe):
            return [exe]
    if importlib.util.find_spec("volatility3"):
        return [sys.executable, "-c", "from volatility3.cli import main; main()"]
    return ["vol"]  # will be reported as missing


def available_plugins(ctx, vol):
    """Plugins Volatility actually loaded (failed ones are only listed as
    module paths in a warning, e.g. hashdump without pycryptodome)."""
    _, out = ctx.run("vol -h", vol + ["-h"], None, hunt=False, timeout=120)
    if "could not be loaded" in out:
        warn("Some Volatility plugins could not be loaded (optional deps such as "
             "pycryptodome for hashdump, yara-python for yarascan): see `vol -vv -h`")
    return set(re.findall(r"(?<![\w.])((?:windows|linux|mac|banners|timeliner)\.[\w.]+\.[A-Z]\w*)", out))


def pick(cands, avail):
    if not avail:
        return cands[0]
    for c in cands:
        if c in avail or any(a.startswith(c + ".") for a in avail):
            return c
    return None


def detect_os(ctx, vol):
    rc, out = ctx.run("windows.info", vol + ["-q", "-f", ctx.target, "windows.info"],
                      "windows.info.txt", hunt=False)
    if rc == 0 and re.search(r"NtBuildLab|Kernel Base|NtMajorVersion", out):
        return "windows"
    _, out = ctx.run("banners", vol + ["-q", "-f", ctx.target, "banners.Banners"],
                     "banners.txt", hunt=False)
    if "Linux version" in out:
        return "linux"
    if "Darwin" in out:
        return "mac"
    return None


def read_table(ctx, name):
    """Parse a Volatility text table into a list of dicts."""
    p = os.path.join(ctx.outdir, name)
    if not os.path.isfile(p):
        return []
    with open(p, encoding="utf-8", errors="replace") as fh:
        lines = fh.read().split("\n--- stderr ---")[0].splitlines()
    header, rows = None, []
    for line in lines:
        cols = line.split("\t")
        if header is None:
            if len(cols) > 2 and cols[0] in ("PID", "Offset", "Offset(V)", "Offset(P)"):
                header = cols
            continue
        if len(cols) >= 2 and cols[0].strip().lstrip("*").strip().isdigit():
            rows.append(dict(zip(header, (c.strip() for c in cols))))
    return rows


def note_suspicious(ctx, os_name):
    rows = read_table(ctx, f"{os_name}.pslist.txt") or read_table(ctx, f"{os_name}.psscan.txt")
    names = {r.get("ImageFileName") or r.get("COMM") or r.get("Name") or "" for r in rows}
    hits = sorted(n for n in names if n and SUSPICIOUS_PROCS.fullmatch(n))
    if hits:
        ctx.note("Processes worth a look: " + ", ".join(hits))
    inj = sorted({f"{r.get('Process', '?')} ({r.get('PID', '?').lstrip('* ')})"
                  for r in read_table(ctx, f"{os_name}.malfind.txt")})
    if inj:
        ctx.note("malfind (possible injected code): " + ", ".join(inj))


def decode_powershell(ctx):
    sources = [f for f in ("windows.cmdline.txt", "windows.consoles.txt", "windows.cmdscan.txt")
               if os.path.isfile(os.path.join(ctx.outdir, f))]
    decoded = []
    for f in sources:
        with open(os.path.join(ctx.outdir, f), encoding="utf-8", errors="replace") as fh:
            for kind, txt in psdecode.decode(fh.read()):
                decoded.append(f"# {kind} from {f}\n{txt}\n")
    if decoded:
        out = ctx.path("powershell_decoded.txt")
        with open(out, "w", encoding="utf-8") as fh:
            fh.write("\n".join(decoded))
        ctx.note(f"{len(decoded)} encoded PowerShell command(s) decoded -> powershell_decoded.txt")
        ctx.hunt("\n".join(decoded), "powershell_decoded.txt")


def dump_interesting_files(ctx, vol, max_files=40):
    p = os.path.join(ctx.outdir, "windows.filescan.txt")
    if not os.path.isfile(p):
        return
    targets = []
    with open(p, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = re.match(r"\s*(0x[0-9a-fA-F]+)\s+(\\.+?)\s*(?:\d+)?\s*$", line)
            if m and INTERESTING_FILE.search(m.group(2)):
                targets.append((m.group(1), m.group(2)))
    if not targets:
        return
    with open(ctx.path("interesting_files.txt"), "w") as fh:
        fh.write("\n".join(f"{a}  {n}" for a, n in targets) + "\n")
    ctx.note(f"{len(targets)} interesting file(s) in filescan, see interesting_files.txt")
    if not ctx.extract:
        return
    dump_dir = ctx.subdir("dumpfiles")
    # filescan offsets are physical in recent Volatility 3 releases and virtual
    # in older ones: try --physaddr first, fall back to --virtaddr.
    for addr, _name in targets[:max_files]:
        for mode in ("--physaddr", "--virtaddr"):
            before = len(os.listdir(dump_dir))
            ctx.run(f"dumpfiles {addr}", vol + ["-q", "-f", ctx.target, "-o", dump_dir,
                                                 "windows.dumpfiles", mode, addr],
                    f"dumpfiles_logs/{addr}{mode.replace('--', '_')}.txt", hunt=False, timeout=120)
            if len(os.listdir(dump_dir)) > before:
                break
    if len(targets) > max_files:
        warn(f"Only the first {max_files} interesting files were dumped")
    hunt_dir(ctx, dump_dir, "dumpfiles")


def crypto_keys(ctx):
    """AES key schedules / RC4 states anywhere in the dump."""
    size = os.path.getsize(ctx.target)
    deadline = time.time() + KEY_SEARCH_BUDGET
    aes, rc4 = {}, []
    for off, chunk in keyfind.iter_chunks(ctx.target):
        for o, key, layout in keyfind.find_aes_keys(chunk, base=off, deadline=deadline):
            aes.setdefault(key, []).append(f"0x{o:x} ({layout})")
        if size <= RC4_SEARCH_MAX:
            rc4 += keyfind.find_rc4_states(chunk, base=off, deadline=deadline)
        if time.time() > deadline:
            warn(f"key search stopped after {KEY_SEARCH_BUDGET}s at offset 0x{off:x}")
            break
    if not aes and not rc4:
        return
    lines = []
    for key, places in aes.items():
        lines.append(f"AES-{len(key) * 8} {key.hex()}  at " + ", ".join(sorted(set(places))[:5]))
        STORE.add("key", key, f"{os.path.basename(ctx.target)} AES schedule @{places[0]}", 2)
    for o, st, stride, ijs in rc4:
        lines.append(f"RC4 state ({'uint8' if stride == 1 else 'uint32'}) at 0x{o:x}, S starts {bytes(st[:8]).hex()}")
    with open(ctx.path("crypto_keys.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    ctx.note(f"{len(aes)} AES key(s), {len(rc4)} RC4 state(s) in memory -> crypto_keys.txt "
             "(tried on the encrypted files of the run)")


def scan(ctx, vol_cmd=None):
    vol = vol_command(vol_cmd)
    if not which(vol[0]) and not os.path.isfile(vol[0]):
        warn("Volatility 3 not found (pip install volatility3, or --vol): only the raw flag hunt will run")
        ctx.tools["volatility"] = f"missing ({vol[0]})"
        ctx.hunt_path(ctx.target, "raw dump")
        crypto_keys(ctx)
        return ctx.write_summary()
    os_name = detect_os(ctx, vol)
    if not os_name:
        warn("Could not identify the OS (missing symbols? not a memory dump?). Trying Windows plugins anyway.")
        os_name = "windows"
    ctx.note(f"Detected OS: {os_name}")

    avail = available_plugins(ctx, vol)
    plist = {"windows": WINDOWS_PLUGINS, "linux": LINUX_PLUGINS, "mac": MAC_PLUGINS}[os_name]
    plugins = [p for p in (pick(c, avail) for c in plist) if p]

    def job(plugin):
        ctx.run(plugin, vol + ["-q", "-f", ctx.target, plugin], f"{plugin}.txt")

    with ThreadPoolExecutor(max_workers=ctx.jobs) as ex:
        list(ex.map(job, plugins))

    note_suspicious(ctx, os_name)
    if os_name == "windows":
        decode_powershell(ctx)
        dump_interesting_files(ctx, vol)

    ctx.note("Raw dump flag hunt (ASCII + UTF-16LE)...")
    ctx.hunt_path(ctx.target, "raw dump")
    crypto_keys(ctx)
    return ctx.write_summary()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Memory dump triage (Volatility 3)")
    ap.add_argument("target")
    ap.add_argument("--vol", help="volatility command, e.g. 'python3 /opt/volatility3/vol.py'")
    add_common_args(ap)
    args = ap.parse_args(argv)
    if not os.path.isfile(args.target):
        ap.error(f"not a file: {args.target}")
    scan(context_from_args(args, args.target, "memory"), args.vol)


if __name__ == "__main__":
    main()
