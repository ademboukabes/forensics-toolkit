#!/usr/bin/env python3
"""Windows artefacts triage: event logs, registry hives, Prefetch, LNK.

All the artefacts of one case are analysed together (a directory, a disk
image's recovered files, a KAPE collection...):

- EVTX: every event flattened to events.tsv (flag hunt + secrets on all
  fields), highlights of what matters in an investigation (logons, process
  creation, services, scheduled tasks, accounts, log clearing, Sysmon,
  Defender, RDP, BITS...), PowerShell 4104 script blocks rebuilt from their
  parts, encoded PowerShell decoded, Hayabusa (Sigma) alerts, logon summary.
- Registry: every value dumped (binary values as hex + text), RegRipper
  plugins, highlights (Run keys, Winlogon, services, IFEO, UserAssist,
  TypedPaths, RunMRU, RDP / PuTTY servers, USB), SAM + SYSTEM [+ SECURITY]
  through pypykatz (NT hashes, LSA secrets such as DefaultPassword).
- Prefetch (also Win10 compressed): executable, run count, run times, files used.
- LNK: target, arguments, working directory, timestamps.
- timeline.tsv: everything above with a timestamp, sorted.
"""

import argparse
import codecs
import csv
import os
import re
import struct
import sys
import time
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common import psdecode  # noqa: E402
from common.utils import add_common_args, context_from_args, safe_name, warn, which  # noqa: E402

LNK_MAGIC = b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
EVTX_BUDGET = 300          # seconds of event parsing in total
MAX_EVENTS_PER_FILE = 200_000
MAX_REG_VALUES = 3_000_000
HAYABUSA_DIR = "/opt/hayabusa"
EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)

# (channel substring, event ids, title, fields shown)
HIGHLIGHTS = [
    ("security", {4624}, "Logon", ["TargetUserName", "TargetDomainName", "LogonType", "IpAddress", "WorkstationName"]),
    ("security", {4625}, "Failed logon", ["TargetUserName", "LogonType", "IpAddress", "WorkstationName", "Status"]),
    ("security", {4648}, "Logon with explicit credentials", ["SubjectUserName", "TargetUserName",
                                                              "TargetServerName", "ProcessName"]),
    ("security", {4688}, "Process created", ["SubjectUserName", "NewProcessName", "CommandLine", "ParentProcessName"]),
    ("security", {4697}, "Service installed", ["ServiceName", "ServiceFileName", "SubjectUserName"]),
    ("security", {4698, 4702}, "Scheduled task created/updated", ["TaskName", "TaskContent", "SubjectUserName"]),
    ("security", {4720, 4722, 4724, 4726, 4738}, "User account change", ["TargetUserName", "SubjectUserName"]),
    ("security", {4728, 4732, 4756}, "Member added to a group", ["MemberName", "MemberSid", "TargetUserName",
                                                                "SubjectUserName"]),
    ("security", {1102}, "Security log cleared", ["SubjectUserName"]),
    ("security", {5140, 5145}, "Network share access", ["ShareName", "RelativeTargetName", "IpAddress",
                                                        "SubjectUserName"]),
    ("system", {104}, "Event log cleared", []),
    ("system", {7045}, "Service installed", ["ServiceName", "ImagePath", "StartType", "AccountName"]),
    ("system", {7036, 7040}, "Service state change", ["param1", "param2"]),
    ("powershell", {4103}, "PowerShell pipeline", ["Payload", "ContextInfo"]),
    ("windows powershell", {400, 403, 600, 800}, "PowerShell engine", []),
    ("sysmon", {1}, "Process created", ["Image", "CommandLine", "ParentImage", "User", "Hashes"]),
    ("sysmon", {3}, "Network connection", ["Image", "DestinationIp", "DestinationPort", "DestinationHostname"]),
    ("sysmon", {7}, "Image loaded", ["Image", "ImageLoaded", "Signed"]),
    ("sysmon", {8, 10}, "Process access / remote thread", ["SourceImage", "TargetImage", "GrantedAccess"]),
    ("sysmon", {11}, "File created", ["Image", "TargetFilename"]),
    ("sysmon", {12, 13, 14}, "Registry change", ["Image", "TargetObject", "Details"]),
    ("sysmon", {15}, "Alternate data stream", ["Image", "TargetFilename", "Contents"]),
    ("sysmon", {22}, "DNS query", ["Image", "QueryName", "QueryResults"]),
    ("sysmon", {23, 26}, "File deleted", ["Image", "TargetFilename"]),
    ("defender", {1116, 1117}, "Defender detection", ["Threat Name", "Path", "Process Name", "Detection User"]),
    ("terminalservices", {21, 22, 24, 25, 1149}, "RDP session", ["User", "Address", "Param1", "Param2", "Param3"]),
    ("bits-client", {59, 60}, "BITS transfer", ["url", "name"]),
    ("taskscheduler", {106, 140, 141, 200, 201}, "Scheduled task", ["TaskName", "ActionName", "Path"]),
    ("wmi-activity", {5857, 5860, 5861}, "WMI activity", []),
    ("applocker", {8002, 8003, 8004}, "AppLocker", ["FilePath", "FullFilePath"]),
]
SKIP_FIELDS = {"Provider_Name", "EventID", "TimeCreated_SystemTime", "EventRecordID", "Channel", "Computer",
               "Provider_Guid", "Execution_ProcessID", "Execution_ThreadID", "Correlation_ActivityID",
               "Security_UserID", "Version", "Level", "Task", "Opcode", "Keywords", "EventID_Qualifiers"}


def kind(head, name=""):
    """evtx / hive / prefetch / lnk, or None."""
    if head[:8] == b"ElfFile\x00":
        return "evtx"
    if head[:4] == b"regf":
        return "hive"
    if head[4:8] == b"SCCA" or head[:4] == b"MAM\x04":
        return "prefetch"
    if head[:20] == LNK_MAGIC:
        return "lnk"
    return None


def filetime(v):
    if not v or v > 0x7FFFFFFFFFFFFFFF:
        return None
    try:
        return EPOCH + timedelta(microseconds=v // 10)
    except OverflowError:
        return None


def iso(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S") if dt else ""


def one_line(v, limit=2000):
    s = str(v).replace("\r", " ").replace("\n", "\\n").replace("\t", " ")
    return s if len(s) <= limit else s[:limit] + "..."


# ---------------------------------------------------------------------------
# Event logs
# ---------------------------------------------------------------------------


def iter_events(path, limit):
    """Flattened event dicts, with dissect.eventlog (python-evtx as fallback)."""
    try:
        from dissect.eventlog.evtx import Evtx
        with open(path, "rb") as fh:
            for n, rec in enumerate(Evtx(fh)):
                if n >= limit:
                    return
                yield {k: v for k, v in rec.items()}
        return
    except ImportError:
        pass
    import xml.etree.ElementTree as ET
    import Evtx.Evtx as PyEvtx
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    with PyEvtx.Evtx(path) as ev:
        for n, rec in enumerate(ev.records()):
            if n >= limit:
                return
            try:
                root = ET.fromstring(rec.xml())
            except ET.ParseError:
                continue
            d = {}
            for el in root.iter():
                tag = el.tag.replace(ns, "")
                if tag == "Data":
                    d[el.get("Name") or f"Data{len(d)}"] = el.text or ""
                elif tag in ("EventID", "EventRecordID", "Channel", "Computer"):
                    d[tag] = el.text
                elif tag == "Provider":
                    d["Provider_Name"] = el.get("Name")
                elif tag == "TimeCreated":
                    d["TimeCreated_SystemTime"] = el.get("SystemTime")
            yield d


def evtx_all(ctx, files, timeline):
    deadline = time.time() + EVTX_BUDGET
    rows, blocks, counts = [], {}, {}
    out = open(ctx.path("events.tsv"), "w", encoding="utf-8")
    out.write("time\tchannel\tevent_id\tprovider\tcomputer\tdata\tfile\n")
    total = 0
    for path in files:
        n = 0
        try:
            for ev in iter_events(path, MAX_EVENTS_PER_FILE):
                n += 1
                t = ev.get("TimeCreated_SystemTime")
                ts = t.strftime("%Y-%m-%d %H:%M:%S") if hasattr(t, "strftime") else str(t or "")[:19]
                ch = str(ev.get("Channel") or "")
                try:
                    eid = int(str(ev.get("EventID") or "0"))
                except ValueError:
                    eid = 0
                fields = {k: v for k, v in ev.items() if k not in SKIP_FIELDS and v not in (None, "", "-")}
                data = " | ".join(f"{k}={one_line(v)}" for k, v in fields.items())
                out.write(f"{ts}\t{ch}\t{eid}\t{ev.get('Provider_Name', '')}\t{ev.get('Computer', '')}\t{data}"
                          f"\t{os.path.basename(path)}\n")
                low = ch.lower()
                counts[(ch, eid)] = counts.get((ch, eid), 0) + 1
                if eid == 4104 and "powershell" in low and fields.get("ScriptBlockText"):
                    sid = str(fields.get("ScriptBlockId") or f"{os.path.basename(path)}#{ev.get('EventRecordID')}")
                    try:
                        num = int(str(fields.get("MessageNumber") or 1))
                    except ValueError:
                        num = 1
                    blocks.setdefault(sid, {"time": ts, "parts": {}, "path": fields.get("Path", "")})
                    blocks[sid]["parts"][num] = str(fields["ScriptBlockText"])
                for chan, eids, title, show in HIGHLIGHTS:
                    if eid in eids and chan in low:
                        shown = [f"{k}={one_line(fields[k], 600)}" for k in show if k in fields] if show else \
                            [f"{k}={one_line(v, 300)}" for k, v in fields.items()]
                        line = f"{ts}  {ch} {eid}  {title}: " + " | ".join(shown)
                        rows.append(line)
                        timeline.append((ts, "event", f"{ch} {eid} {title}: " + " | ".join(shown)[:400]))
                        break
                if time.time() > deadline:
                    break
        except Exception as e:  # damaged logs are common in CTFs: keep what was read
            warn(f"{os.path.basename(path)}: parsing stopped after {n} events ({e})")
        total += n
        if time.time() > deadline:
            warn(f"event log parsing stopped after {EVTX_BUDGET}s")
            break
    out.close()
    ctx.note(f"{total} event(s) from {len(files)} log(s) -> events.tsv")
    ctx.hunt_path(ctx.path("events.tsv"), "events.tsv", decode_max=32 * 1024 * 1024)

    top = sorted(counts.items(), key=lambda kv: -kv[1])[:25]
    with open(ctx.path("event_counts.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(f"{n:8d}  {ch} {eid}" for (ch, eid), n in top) + "\n")
    if rows:
        rows.sort()
        with open(ctx.path("highlights.txt"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(rows) + "\n")
        summary = {}
        for r in rows:
            title = r.split("  ", 2)[2].split(":", 1)[0]
            summary[title] = summary.get(title, 0) + 1
        ctx.note("Highlights: " + ", ".join(f"{t} x{n}" for t, n in sorted(summary.items(), key=lambda x: -x[1]))
                 + " -> highlights.txt")
    scriptblocks(ctx, blocks)
    decode_ps(ctx, ctx.path("events.tsv"), "events.tsv")


def scriptblocks(ctx, blocks):
    """Rebuild PowerShell script blocks logged in several 4104 parts."""
    if not blocks:
        return
    d = ctx.subdir("scriptblocks")
    multi = 0
    for n, (sid, b) in enumerate(sorted(blocks.items(), key=lambda kv: kv[1]["time"])):
        parts = b["parts"]
        text = "".join(parts[k] for k in sorted(parts))
        if len(parts) > 1:
            multi += 1
        name = f"{n:03d}_{safe_name(sid.strip('{}'))[:40]}.ps1"
        with open(os.path.join(d, name), "w", encoding="utf-8") as fh:
            fh.write(f"# ScriptBlockId {sid}, {len(parts)} part(s), first seen {b['time']} {b['path']}\n{text}\n")
        ctx.hunt(text, f"scriptblocks/{name}")
        for kind_, dec in psdecode.decode(text):
            ctx.hunt(dec, f"scriptblocks/{name} ({kind_})")
    ctx.note(f"{len(blocks)} PowerShell script block(s) rebuilt ({multi} from several 4104 parts) -> scriptblocks/")


def decode_ps(ctx, path, label):
    """Decode every encoded PowerShell command found in a text file."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read(256 * 1024 * 1024)
    except OSError:
        return
    found = psdecode.decode(text)
    if not found:
        return
    out = ctx.path("powershell_decoded.txt")
    with open(out, "a", encoding="utf-8") as fh:
        for k, dec in found:
            fh.write(f"# {k} in {label}\n{dec}\n\n")
            ctx.hunt(dec, f"powershell_decoded.txt ({label})")
    ctx.note(f"{len(found)} encoded PowerShell command(s) in {label} decoded -> powershell_decoded.txt")


def hayabusa(ctx, files):
    """Sigma / Hayabusa rules over the logs, plus the logon summary."""
    if not which("hayabusa"):
        ctx.tools["hayabusa"] = "missing (hayabusa)"
        return
    dirs = {os.path.dirname(os.path.abspath(f)) for f in files}
    if len(dirs) == 1:
        src = dirs.pop()
    else:  # logs spread over several folders: gather them (symlinks)
        src = ctx.subdir("evtx_links")
        for k, f in enumerate(files):
            link = os.path.join(src, f"{k:04d}_{os.path.basename(f)}")
            if not os.path.exists(link):
                os.symlink(os.path.abspath(f), link)
    cwd = HAYABUSA_DIR if os.path.isdir(HAYABUSA_DIR) else None
    csv_out = ctx.path("hayabusa.csv")
    ctx.run("hayabusa dfir-timeline", ["hayabusa", "dfir-timeline", "-d", src, "-o", csv_out, "-w", "-C", "-q",
                                       "-K", "-N", "-U", "-Q"], "hayabusa.txt", cwd=cwd, hunt=False)
    ctx.run("hayabusa logon-summary", ["hayabusa", "logon-summary", "-d", src, "-o", ctx.path("logon_summary"),
                                       "-C", "-q", "-K", "-Q"], "hayabusa_logons.txt", cwd=cwd, hunt=False)
    if not os.path.isfile(csv_out):
        return
    levels, alerts = {}, []
    with open(csv_out, encoding="utf-8", errors="replace", newline="") as fh:
        for row in csv.DictReader(fh):
            lv = row.get("Level", "")
            levels[lv] = levels.get(lv, 0) + 1
            if lv in ("crit", "critical", "high", "med", "medium", "low"):
                alerts.append(f"{row.get('Timestamp', '')}  [{lv}] {row.get('RuleTitle', '')}  "
                              f"{row.get('Channel', '')} {row.get('EventID', '')}  {row.get('Details', '')}")
    ctx.hunt_path(csv_out, "hayabusa.csv", decode_max=32 * 1024 * 1024)
    if alerts:
        with open(ctx.path("hayabusa_alerts.txt"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(alerts) + "\n")
        order = {"crit": 0, "critical": 0, "high": 1, "med": 2, "medium": 2, "low": 3}
        titles = {}
        for a in alerts:
            m = re.match(r".*?\[(\w+)\] (.*?)  ", a)
            if m:
                titles.setdefault((order.get(m.group(1), 9), m.group(1), m.group(2)), 0)
                titles[(order.get(m.group(1), 9), m.group(1), m.group(2))] += 1
        top = sorted(titles.items())[:10]
        ctx.note("Hayabusa alerts: " + "; ".join(f"[{lv}] {t} x{n}" for (_, lv, t), n in top)
                 + " -> hayabusa_alerts.txt")
    ctx.note("Hayabusa levels: " + ", ".join(f"{k} {v}" for k, v in sorted(levels.items())))


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

HIVE_SIGNS = [
    ("SAM", {"sam"}),
    ("SECURITY", {"policy", "rxact"}),
    ("SYSTEM", {"select", "controlset001"}),
    ("SOFTWARE", {"microsoft", "classes", "policies", "registeredapplications"}),
    ("AMCACHE", {"root"}),
    ("BCD", {"objects", "description"}),
    ("USRCLASS", {"local settings"}),
    ("NTUSER", {"software", "environment", "console", "control panel"}),
]
REG_TYPES = {0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY", 4: "REG_DWORD",
             5: "REG_DWORD_BE", 6: "REG_LINK", 7: "REG_MULTI_SZ", 11: "REG_QWORD"}
REG_HIGHLIGHTS = [
    (re.compile(r"\\(Run|RunOnce|RunOnceEx|RunServices|RunServicesOnce)$", re.I), None, "Autorun"),
    (re.compile(r"\\Winlogon$", re.I), {"shell", "userinit", "defaultusername", "defaultpassword",
                                        "autoadminlogon", "defaultdomainname"}, "Winlogon"),
    (re.compile(r"\\Image File Execution Options\\[^\\]+$", re.I), {"debugger", "globalflag"}, "IFEO"),
    (re.compile(r"\\Services\\[^\\]+$", re.I), {"imagepath"}, "Service"),
    (re.compile(r"\\Explorer\\TypedPaths$", re.I), None, "Typed path"),
    (re.compile(r"\\Explorer\\RunMRU$", re.I), None, "Run dialog"),
    (re.compile(r"\\Terminal Server Client\\Servers\\[^\\]+$", re.I), None, "RDP server"),
    (re.compile(r"\\SimonTatham\\PuTTY\\Sessions\\[^\\]+$", re.I), {"hostname", "username"}, "PuTTY session"),
    (re.compile(r"\\ComputerName\\ComputerName$", re.I), {"computername"}, "Computer name"),
    (re.compile(r"\\Enum\\USBSTOR\\[^\\]+\\[^\\]+$", re.I), {"friendlyname"}, "USB device"),
    (re.compile(r"\\Tcpip\\Parameters\\Interfaces\\[^\\]+$", re.I), {"ipaddress", "dhcpipaddress"}, "IP address"),
    (re.compile(r"\\ProfileList\\[^\\]+$", re.I), {"profileimagepath"}, "User profile"),
    (re.compile(r"\\Windows NT\\CurrentVersion$", re.I), {"productname", "registeredowner", "currentbuild"},
     "OS"),
    (re.compile(r"\\Environment$", re.I), None, "Environment"),
    (re.compile(r"\\Microsoft\\Windows\\CurrentVersion\\Policies\\System$", re.I),
     {"legalnoticetext", "legalnoticecaption"}, "Logon banner"),
]
SAFE_SERVICE = re.compile(r"(?i)^(\\?\??\\?)?(\"?(%systemroot%|%windir%|c:\\windows|\\systemroot)?\\?"
                          r"system32\\(drivers\\)?|system32\\|\\systemroot\\system32\\)")


def hive_type(hive_path, root_names, base_name):
    low = {n.lower() for n in root_names}
    bn = base_name.lower()
    for name, signs in HIVE_SIGNS:
        if name.lower() in bn.replace("\\", "/").split("/")[-1].split(".")[0]:
            return name
    for name, signs in HIVE_SIGNS:
        if low & signs and (name != "SOFTWARE" or len(low & signs) >= 2):
            return name
    return "UNKNOWN"


def reg_value_text(v):
    """(type name, printable value) of a dissect.regf value."""
    try:
        t = v.type
        val = v.value
    except Exception as e:  # corrupted cell
        return "?", f"<unreadable: {e}>"
    tname = REG_TYPES.get(t, str(t))
    if isinstance(val, bytes):
        txt = val.hex()
        if len(val) >= 4 and val[1::2].count(0) >= len(val) // 2 * 0.9:
            txt += "  utf16: " + one_line(val.decode("utf-16le", errors="replace").rstrip("\x00"))
        else:
            printable = bytes(b if 32 <= b < 127 else 46 for b in val)
            txt += "  ascii: " + printable.decode()
        return tname, txt
    if isinstance(val, list):
        return tname, " | ".join(one_line(x) for x in val)
    return tname, one_line(val, 20000)


def dump_hive(ctx, path, timeline):
    """Dump every value; returns (hive type, highlight lines)."""
    try:
        from dissect.regf import RegistryHive
    except ImportError:
        warn("dissect.regf missing: registry values not dumped")
        return "UNKNOWN", []
    with open(path, "rb") as fh:
        base = fh.read(112)
    base_name = base[48:112].decode("utf-16le", errors="ignore").split("\x00")[0]
    try:
        hive = RegistryHive(open(path, "rb"))
        root = hive.root()
        root_names = [s.name for s in root.subkeys()]
    except Exception as e:
        warn(f"{os.path.basename(path)}: not readable as a hive ({e})")
        return "UNKNOWN", []
    htype = hive_type(path, root_names, base_name or os.path.basename(path))
    name = f"registry_{htype.lower()}_{safe_name(os.path.basename(path))}.txt"
    lines, count = [], 0
    out = open(ctx.path(name), "w", encoding="utf-8")
    stack = [(root, "")]
    while stack and count < MAX_REG_VALUES:
        key, kpath = stack.pop()
        try:
            values = list(key.values())
            subkeys = list(key.subkeys())
            ts = key.timestamp
        except Exception:
            continue
        hl = next(((rx, names, title) for rx, names, title in REG_HIGHLIGHTS if rx.search(kpath)), None)
        for v in values:
            tname, txt = reg_value_text(v)
            out.write(f"{kpath}\t{v.name or '(default)'}\t{tname}\t{txt}\n")
            count += 1
            if hl and (hl[1] is None or (v.name or "").lower() in hl[1]):
                if hl[2] == "Service" and SAFE_SERVICE.match(txt.strip()):
                    continue
                if hl[2] == "Environment" and not re.search(r"(?i)key|pass|secret|token|flag", v.name or ""):
                    continue
                lines.append(f"[{hl[2]}] {kpath}  {v.name} = {txt[:500]}")
                timeline.append((iso(ts) if hasattr(ts, "strftime") else "", "registry",
                                 f"{hl[2]}: {kpath} {v.name} = {txt[:200]}"))
        if kpath.lower().endswith("\\count") and "userassist" in kpath.lower():
            for v in values:
                prog = codecs.decode(v.name or "", "rot13")
                lines.append(f"[UserAssist] {prog}")
        for sk in subkeys:
            stack.append((sk, f"{kpath}\\{sk.name}"))
    out.close()
    ctx.note(f"{os.path.basename(path)}: {htype} hive, {count} value(s) -> {name}")
    ctx.hunt_path(ctx.path(name), name, decode_max=32 * 1024 * 1024)
    decode_ps(ctx, ctx.path(name), name)
    return htype, lines


def registry(ctx, files, timeline):
    types = {}
    highlights = []
    for f in files:
        htype, lines = dump_hive(ctx, f, timeline)
        types.setdefault(htype, f)
        highlights += [f"{os.path.basename(f)}: {ln}" for ln in lines]
        ctx.run(f"regripper {os.path.basename(f)}", ["rip", "-r", f, "-a"],
                f"regripper_{safe_name(os.path.basename(f))}.txt")
    if highlights:
        with open(ctx.path("registry_highlights.txt"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(highlights) + "\n")
        kinds = {}
        for h in highlights:
            m = re.search(r"\[([^\]]+)\]", h)
            if m:
                kinds[m.group(1)] = kinds.get(m.group(1), 0) + 1
        ctx.note("Registry: " + ", ".join(f"{k} x{n}" for k, n in sorted(kinds.items())) + " -> registry_highlights.txt")
        for h in highlights:
            if any(t in h for t in ("[Autorun]", "[Winlogon]", "[IFEO]", "[Service]")):
                ctx.note(h[:300])
    if "SYSTEM" in types and ("SAM" in types or "SECURITY" in types) and which("pypykatz"):
        args = ["pypykatz", "registry"]
        if "SAM" in types:
            args += ["--sam", types["SAM"]]
        if "SECURITY" in types:
            args += ["--security", types["SECURITY"]]
        if "SOFTWARE" in types:
            args += ["--software", types["SOFTWARE"]]
        _, out = ctx.run("pypykatz registry (hashes, LSA secrets)", args + [types["SYSTEM"]], "pypykatz_registry.txt")
        if out.strip():
            ctx.note("SAM/LSA secrets extracted with the SYSTEM boot key -> pypykatz_registry.txt "
                     "(NT hashes: hashcat -m 1000)")


# ---------------------------------------------------------------------------
# Prefetch / LNK
# ---------------------------------------------------------------------------


def parse_prefetch(data):
    """{'exe', 'runs', 'last_runs', 'files'} of a prefetch file (Win XP..11)."""
    if data[:4] == b"MAM\x04":
        from dissect.util.compression import lzxpress_huffman
        data = lzxpress_huffman.decompress(data[8:])
    if data[4:8] != b"SCCA":
        return None
    version = struct.unpack_from("<I", data, 0)[0]
    exe = data[16:76].decode("utf-16le", errors="replace").split("\x00")[0]
    fn_off, fn_size = struct.unpack_from("<II", data, 0x64)
    if version == 17:
        last = [struct.unpack_from("<Q", data, 0x78)[0]]
        runs = struct.unpack_from("<I", data, 0x90)[0]
    elif version == 23:
        last = [struct.unpack_from("<Q", data, 0x80)[0]]
        runs = struct.unpack_from("<I", data, 0x98)[0]
    else:  # 26, 30, 31: 8 last run times
        last = list(struct.unpack_from("<8Q", data, 0x80))
        runs = struct.unpack_from("<I", data, 0xD0)[0] or struct.unpack_from("<I", data, 0xC8)[0]
    files = data[fn_off:fn_off + fn_size].decode("utf-16le", errors="replace").split("\x00")
    return {"exe": exe, "version": version, "runs": runs,
            "last_runs": [d for d in (filetime(x) for x in last) if d],
            "files": [f for f in files if f]}


def prefetch(ctx, files, timeline):
    lines = []
    for f in files:
        try:
            with open(f, "rb") as fh:
                pf = parse_prefetch(fh.read())
        except Exception as e:
            warn(f"{os.path.basename(f)}: prefetch not parsed ({e})")
            continue
        if not pf:
            continue
        runs = ", ".join(iso(d) for d in pf["last_runs"])
        lines.append(f"{pf['exe']}  runs={pf['runs']}  last: {runs}")
        lines += [f"    {x}" for x in pf["files"]]
        for d in pf["last_runs"]:
            timeline.append((iso(d), "prefetch", f"{pf['exe']} executed"))
    if lines:
        with open(ctx.path("prefetch.txt"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        ctx.hunt("\n".join(lines), "prefetch.txt")
        ctx.note(f"{len(files)} prefetch file(s): executed programs -> prefetch.txt")


def parse_lnk(data):
    """Target, arguments, working dir and timestamps of a shell link."""
    flags = struct.unpack_from("<I", data, 0x14)[0]
    ctime, atime, wtime = struct.unpack_from("<QQQ", data, 0x1C)
    p = 0x4C
    if flags & 0x01:  # LinkTargetIDList
        p += 2 + struct.unpack_from("<H", data, p)[0]
    info = {"created": filetime(ctime), "accessed": filetime(atime), "modified": filetime(wtime)}
    if flags & 0x02:  # LinkInfo
        li_size = struct.unpack_from("<I", data, p)[0]
        li = data[p:p + li_size]
        if len(li) >= 28:
            lbp = struct.unpack_from("<I", li, 16)[0]
            cps = struct.unpack_from("<I", li, 24)[0]
            base = li[lbp:].split(b"\x00")[0].decode("latin-1") if lbp else ""
            suffix = li[cps:].split(b"\x00")[0].decode("latin-1") if cps else ""
            info["target"] = base + suffix
        p += li_size
    unicode = bool(flags & 0x80)
    for bit, name in ((0x04, "name"), (0x08, "relative_path"), (0x10, "working_dir"),
                      (0x20, "arguments"), (0x40, "icon")):
        if flags & bit and p + 2 <= len(data):
            n = struct.unpack_from("<H", data, p)[0]
            p += 2
            size = n * 2 if unicode else n
            raw = data[p:p + size]
            info[name] = raw.decode("utf-16le" if unicode else "latin-1", errors="replace")
            p += size
    return info


def lnk(ctx, files, timeline):
    lines = []
    for f in files:
        try:
            with open(f, "rb") as fh:
                i = parse_lnk(fh.read())
        except Exception as e:
            warn(f"{os.path.basename(f)}: link not parsed ({e})")
            continue
        target = i.get("target") or i.get("relative_path", "")
        line = f"{os.path.basename(f)} -> {target}"
        if i.get("arguments"):
            line += f"  args: {i['arguments']}"
        if i.get("working_dir"):
            line += f"  cwd: {i['working_dir']}"
        line += f"  (target times: created {iso(i['created'])}, modified {iso(i['modified'])})"
        lines.append(line)
        if i.get("modified"):
            timeline.append((iso(i["modified"]), "lnk", f"{target} {i.get('arguments', '')}"))
    if lines:
        with open(ctx.path("lnk.txt"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        text = "\n".join(lines)
        ctx.hunt(text, "lnk.txt")
        for k, dec in psdecode.decode(text):
            ctx.hunt(dec, f"lnk.txt ({k})")
        ctx.note(f"{len(lines)} shortcut(s) (LNK): targets and arguments -> lnk.txt")


# ---------------------------------------------------------------------------


def scan(ctx, files=None):
    files = files or [ctx.target]
    groups = {}
    for f in files:
        try:
            with open(f, "rb") as fh:
                k = kind(fh.read(32), f)
        except OSError:
            continue
        if k:
            groups.setdefault(k, []).append(f)
    ctx.note("Windows artefacts: " + ", ".join(f"{len(v)} {k}" for k, v in sorted(groups.items())))
    timeline = []
    if groups.get("evtx"):
        evtx_all(ctx, groups["evtx"], timeline)
        hayabusa(ctx, groups["evtx"])
    if groups.get("hive"):
        registry(ctx, groups["hive"], timeline)
    if groups.get("prefetch"):
        prefetch(ctx, groups["prefetch"], timeline)
    if groups.get("lnk"):
        lnk(ctx, groups["lnk"], timeline)
    if timeline:
        timeline.sort()
        with open(ctx.path("timeline.tsv"), "w", encoding="utf-8") as fh:
            fh.write("time\tsource\tdescription\n")
            fh.write("\n".join(f"{t}\t{s}\t{d}" for t, s, d in timeline) + "\n")
        ctx.note(f"{len(timeline)} timestamped item(s) -> timeline.tsv")
    return ctx.write_summary()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Windows artefacts triage (EVTX, registry, Prefetch, LNK)")
    ap.add_argument("targets", nargs="+")
    add_common_args(ap)
    args = ap.parse_args(argv)
    files = []
    for t in args.targets:
        if os.path.isdir(t):
            files += [os.path.join(r, f) for r, _d, fs in os.walk(t) for f in fs]
        else:
            files.append(t)
    target = args.targets[0] if len(args.targets) == 1 else os.path.commonpath(
        [os.path.abspath(t) for t in args.targets])
    scan(context_from_args(args, target, "windows"), files)


if __name__ == "__main__":
    main()
