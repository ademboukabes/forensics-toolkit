#!/bin/bash
# Multi-evidence challenges: the secret that opens one file is in another.
# Usage: gen_secrets.sh <out dir>
set -euo pipefail
O="$1"; HERE="$(cd "$(dirname "$0")" && pwd)"; T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
cd "$T"

# ---------- password in a script, used on a zip analysed before it ----------
mkdir -p "$O/secret_chain"
echo "flag{password_from_another_file}" > loot.txt
zip -q -P 'Tr1cky_P4ss!2026' "$O/secret_chain/archive.zip" loot.txt
cat > "$O/secret_chain/setup.sh" <<'EOF'
#!/bin/sh
# nightly backup
cd /srv/data
zip -r -P 'Tr1cky_P4ss!2026' /tmp/archive.zip loot.txt
scp /tmp/archive.zip backup@10.0.0.5:/backups/
EOF

# ---------- openssl enc file + the shell history that made it ----------
mkdir -p "$O/encrypted_note"
echo "meeting moved, the code is flag{openssl_password_reused}" > report.txt
openssl enc -aes-256-cbc -pbkdf2 -salt -k 'Wint3r_is_c0ming' -in report.txt -out "$O/encrypted_note/report.enc"
cat > "$O/encrypted_note/bash_history.txt" <<'EOF'
ls -la
vim report.txt
openssl enc -aes-256-cbc -pbkdf2 -salt -k Wint3r_is_c0ming -in report.txt -out report.enc
shred -u report.txt
exit
EOF

# ---------- core dump of a program that encrypted things ----------
mkdir -p "$O/crash"
gcc -O1 -Wno-deprecated-declarations -o victim "$HERE/victim.c" -lcrypto -lz
printf 'Quarterly report\nflag{aes_key_schedule_in_core}\nend of report, padding padding padding\n' > s1
printf 'C2 beacon config: host=10.1.2.3 flag{rc4_state_rewound} sleep=60\n' > s2
printf 'exfiltrated: flag{key_from_core_opens_file}\n' > s3
./victim "$O/crash/victim.core" s1 s2 s3 "$O/crash/stolen.enc" >/dev/null

# ---------- TLS capture + key log written by the browser ----------
mkdir -p "$O/tls_case"
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 -subj "/CN=localhost" 2>/dev/null
cat > srv.py <<'EOF'
import http.server, ssl
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = b"secret page: flag{tls_decrypted_with_keylog}\n"
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers()
        self.wfile.write(b)
    def log_message(self, *a): pass
s = http.server.HTTPServer(("127.0.0.1", 8443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain("c.pem", "k.pem")
s.socket = c.wrap_socket(s.socket, server_side=True)
s.timeout = 10
s.handle_request()
EOF
python3 -I srv.py & SRV=$!
sleep 1
dumpcap -q -i lo -f "tcp port 8443" -w "$O/tls_case/capture.pcapng" -a duration:4 2>/dev/null & CAP=$!
sleep 1.5
# the browser writes its TLS secrets (what SSLKEYLOGFILE does; -I ignores that variable)
python3 -I -c "
import ssl, sys, urllib.request
c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
c.keylog_filename = sys.argv[1]
urllib.request.urlopen('https://127.0.0.1:8443/', context=c).read()" "$O/tls_case/sslkeys.log"
wait $CAP $SRV || true

# ---------- Windows artefacts, loose and inside a FAT disk image ----------
python3 -I "$HERE/gen_windows.py" "$O" >/dev/null
dd if=/dev/zero of="$O/win_disk.img" bs=1M count=16 status=none
mformat -i "$O/win_disk.img" ::
mmd -i "$O/win_disk.img" ::/Windows ::/Windows/System32 ::/Windows/System32/winevt ::/Windows/System32/winevt/Logs \
  ::/Users ::/Users/bob
mcopy -i "$O/win_disk.img" "$O/win_case/Security.evtx" "$O/win_case/Microsoft-Windows-PowerShell%4Operational.evtx" \
  ::/Windows/System32/winevt/Logs/
mcopy -i "$O/win_disk.img" "$O/win_case/NTUSER.DAT" ::/Users/bob/
ls -la "$O"
