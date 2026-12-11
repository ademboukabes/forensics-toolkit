# Memory Forensics Module

## script: memory_scan.py

Volatility 3 automation.

### Features
- OS detection (`windows.info`, then `banners` for Linux / macOS)
- ~20 Windows plugins (pslist, pstree, psscan, cmdline, netscan, filescan, malfind,
  hashdump, lsadump, cachedump, envars, svcscan, hivelist, userassist, consoles...)
  or the Linux / macOS equivalents, run in parallel (`-j`)
- Plugin names resolved against the installed Volatility version
- Suspicious process summary, `powershell -enc` payloads decoded
- User files seen by `filescan` (Desktop, Documents, Downloads...) dumped with `dumpfiles`
- Raw dump streamed for flags in ASCII and UTF-16LE

### Usage
```bash
python automation-scripts/memory/memory_scan.py <dump> [-j 6] [--vol "python3 vol.py"]
```

### Dependencies
Volatility 3 (`vol` in PATH, or the `volatility3` Python package)
