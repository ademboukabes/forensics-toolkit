# Network Forensics Module

## script: pcap_scan.py

tshark automation for PCAP / PCAPNG.

### Features
- capinfos, protocol hierarchy, TCP/UDP conversations, IP endpoints
- HTTP requests (auth headers, cookies, POST bodies) and responses
- DNS queries/answers, DNS exfiltration rebuild, TLS SNI
- Credentials: tshark credentials tap, FTP/POP/IMAP/SMTP/HTTP/Telnet, NTLM, Kerberos
- Exported objects: HTTP, SMB, FTP-DATA, TFTP, IMF, DICOM
- TCP streams followed in batches (`--streams`)
- ICMP echo payloads concatenated (exfiltration)
- USB HID keyboard captures decoded to text

### Usage
```bash
python automation-scripts/network/pcap_scan.py <pcap> [--streams 500]
```

### Dependencies
Wireshark CLI tools (`tshark`, `capinfos`)
