# Disk Forensics Module

## script: disk_scan.py

Generic file triage, plus full analysis when the file is a disk image.

### Features
- File type, MD5 / SHA1 / SHA256, EXIF metadata
- Full ASCII and UTF-16LE strings (portable, no GNU `strings` needed)
- `binwalk` scan + extraction, `foremost` carving
- Disk images: partition table (`mmls`), file systems (`fsstat`), full and deleted
  listings (`fls`), interesting paths (shell histories, registry hives, EVTX,
  Desktop/Downloads, `.kdbx`, archives...), file recovery (`tsk_recover`)
- Flag hunting in every output and every extracted file

### Usage
```bash
python automation-scripts/disk/disk_scan.py <image_or_file> [-p prefix] [--no-extract]
```

### Dependencies
`file`, `exiftool`, `binwalk`, `foremost`, Sleuth Kit (`mmls`, `fsstat`, `fls`, `tsk_recover`)
