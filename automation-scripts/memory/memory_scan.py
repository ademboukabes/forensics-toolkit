#!/usr/bin/env python3
"""Memory dump triage with Volatility 3.

- Detects the OS (Windows / Linux / macOS) from the dump.
- Runs a broad plugin set in parallel, every output saved and flag-hunted.
- Highlights suspicious processes, decodes `powershell -enc` payloads.
- Dumps interesting user files found by filescan (Desktop, Documents, ...).
- Streams the raw dump for flags in ASCII and UTF-16LE.
"""

import argparse
import base64
import binascii
import importlib.util
import os
import re
import shutil
import sys
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.utils import (add_common_args, context_from_args, hunt_dir,  # noqa: E402
                          warn, which)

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

INTERESTING_FILE = re.compile(
    r"\\Users\\[^\\]+\\(Desktop|Documents|Downloads|Pictures|Music|Videos|AppData\\Roaming\\Microsoft\\Windows\\Recent)"
    r"\\.+\.(txt|png|jpe?g|gif|bmp|zip|7z|rar|pdf|docx?|xlsx?|pptx?|kdbx|ps1|bat|vbs|py|lnk|wav|mp3|pcapng?)$"
    r"|ConsoleHost_history\.txt$|\\flag",
    re.IGNORECASE)

PS_ENC = re.compile(r"-e(?:c|nc|ncodedcommand)?\s+([A-Za-z0-9+/=]{20,})", re.IGNORECASE)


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
    _, out = ctx.run("vol -h", vol + ["-h"], None, hunt=False, timeout=120)
    return set(re.findall(r"\b((?:windows|linux|mac|banners|timeliner)\.[\w.]+)", out))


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


def note_suspicious(ctx, os_name):
    name = "windows.pstree.txt" if os_name == "windows" else f"{os_name}.pstree.txt"
    p = os.path.join(ctx.outdir, name)
    if not os.path.isfile(p):
        p = os.path.join(ctx.outdir, f"{os_name}.pslist.txt")
    if not os.path.isfile(p):
        return
    with open(p, encoding="utf-8", errors="replace") as fh:
        hits = sorted({m.group(1).lower() for m in SUSPICIOUS_PROCS.finditer(fh.read())})
    if hits:
        ctx.note("Processes worth a look: " + ", ".join(hits))


def decode_powershell(ctx):
    sources = [f for f in ("windows.cmdline.txt", "windows.consoles.txt", "windows.cmdscan.txt")
               if os.path.isfile(os.path.join(ctx.outdir, f))]
    decoded = []
    for f in sources:
        with open(os.path.join(ctx.outdir, f), encoding="utf-8", errors="replace") as fh:
            for m in PS_ENC.finditer(fh.read()):
                try:
                    raw = base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4))
                    txt = raw.decode("utf-16le", errors="replace")
                except (binascii.Error, ValueError):
                    continue
                decoded.append(f"# from {f}\n{txt}\n")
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
    for addr, _name in targets[:max_files]:
        ctx.run(f"dumpfiles {addr}", vol + ["-q", "-f", ctx.target, "-o", dump_dir,
                                             "windows.dumpfiles", "--virtaddr", addr],
                None, hunt=False, timeout=120)
    if len(targets) > max_files:
        warn(f"Only the first {max_files} interesting files were dumped")
    hunt_dir(ctx, dump_dir, "dumpfiles")


def scan(ctx, vol_cmd=None):
    vol = vol_command(vol_cmd)
    if not which(vol[0]) and not os.path.isfile(vol[0]):
        warn("Volatility 3 not found (pip install volatility3, or --vol): only the raw flag hunt will run")
        ctx.tools["volatility"] = f"missing ({vol[0]})"
        ctx.hunt_path(ctx.target, "raw dump")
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
