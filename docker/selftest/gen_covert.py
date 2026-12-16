"""Generate captures with covert channels and ICS traffic (known flags).

ipv6_options.pcap : xor(base64(flag)) split in IPv6 hop-by-hop PadN options,
                    ICMPv6 echo requests sent out of order, among normal pings
ttl_bits.pcap     : flag bits in the TTL (64 / 128) of UDP datagrams, plus noise
ip_id.pcap        : 2 flag bytes per IP ID of TCP SYNs (covert_tcp style)
modbus_port.pcap  : Modbus/TCP on port 5020: one char per register write,
                    between read polls
custom_proto.pcap : custom UDP protocol, 3 flag bytes in a rare message type
                    hidden among hundreds of normal messages, ids shuffled
icmp_timing.pcap  : flag bits in the delay between ICMP echo requests
"""
import base64
import random
import struct
import sys

from scapy.all import (ICMP, IP, TCP, UDP, Ether, ICMPv6EchoRequest, IPv6,
                       IPv6ExtHdrHopByHop, PadN, Raw, wrpcap)

OUT = sys.argv[1]
rnd = random.Random(1337)
E = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")


def timed(pkts, start=1700000000.0, step=0.01):
    t = start
    for p in pkts:
        t += step
        p.time = t
    return pkts


def bits(data):
    return [(b >> (7 - i)) & 1 for b in data for i in range(8)]


# --- IPv6 hop-by-hop options --------------------------------------------------
layer = bytes(b ^ 0x21 for b in base64.b64encode(b"flag{ipv6_ext_header_smuggling}"))
chunks = [layer[i:i + 4] for i in range(0, len(layer), 4)]
carriers = []
for seq, c in enumerate(chunks):
    carriers.append(E / IPv6(src="2001:db8::66", dst="2001:db8::1")
                    / IPv6ExtHdrHopByHop(options=[PadN(optdata=c)])
                    / ICMPv6EchoRequest(id=7, seq=seq, data=b"ping"))
rnd.shuffle(carriers)
noise = [E / IPv6(src="2001:db8::20", dst="2001:db8::1") / ICMPv6EchoRequest(id=9, seq=i, data=b"abcdefgh")
         for i in range(60)]
mixed = noise[:]
for c in carriers:
    mixed.insert(rnd.randrange(len(mixed)), c)
wrpcap(OUT + "/ipv6_options.pcap", timed(mixed))

# --- TTL bits -------------------------------------------------------------------
pk = []
for b in bits(b"flag{ttl_b1ts}"):
    pk.append(E / IP(src="10.1.1.5", dst="10.1.1.9", ttl=128 if b else 64)
              / UDP(sport=33000, dport=9999) / Raw(b"status ok"))
for i in range(40):  # unrelated traffic
    pk.insert(rnd.randrange(len(pk)), E / IP(src="10.1.1.7", dst="10.1.1.9", ttl=64)
              / UDP(sport=33001, dport=53) / Raw(bytes(rnd.randrange(256) for _ in range(20))))
wrpcap(OUT + "/ttl_bits.pcap", timed(pk))

# --- IP ID ----------------------------------------------------------------------
msg = b"flag{ip_id_covert}"
msg += b"\0" * (len(msg) % 2)
pk = [E / IP(src="192.168.5.10", dst="192.168.5.20", id=struct.unpack(">H", msg[i:i + 2])[0])
      / TCP(sport=rnd.randrange(1024, 65535), dport=80, flags="S", seq=rnd.randrange(2 ** 32))
      for i in range(0, len(msg), 2)]
wrpcap(OUT + "/ip_id.pcap", timed(pk))

# --- Modbus/TCP on a non-standard port ------------------------------------------
CLI, SRV, PORT, UNIT = "172.16.0.10", "172.16.0.50", 5020, 3
pk = []
cseq, sseq, tid = 1000, 9000, 0


def mb(src, dst, sport, dport, seq, ack, pdu):
    global tid
    mbap = struct.pack(">HHHB", tid, 0, len(pdu) + 1, UNIT)
    return E / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="PA", seq=seq, ack=ack) / Raw(mbap + pdu)


def exchange(req, resp):
    global cseq, sseq, tid
    tid += 1
    a = mb(CLI, SRV, 41000, PORT, cseq, sseq, req)
    cseq += len(a[Raw].load)
    b = mb(SRV, CLI, PORT, 41000, sseq, cseq, resp)
    sseq += len(b[Raw].load)
    pk.extend([a, b])


for ch in b"flag{modbus_on_port_5020}":
    for _ in range(3):  # polling: read 4 holding registers at 100
        regs = [rnd.randrange(200, 300) for _ in range(4)]
        exchange(struct.pack(">BHH", 3, 100, 4), struct.pack(">BB4H", 3, 8, *regs))
    # write multiple registers: 1 register at 300 holding one character
    exchange(struct.pack(">BHHBH", 16, 300, 1, 2, ch), struct.pack(">BHH", 16, 300, 1))
wrpcap(OUT + "/modbus_port.pcap", timed(pk))

# --- custom UDP protocol, rare message type ---------------------------------------
flag = b"flag{needle_in_custom_proto}"
flag += b"\0" * (-len(flag) % 3)
pk = []
for i in range(500):  # normal telemetry, type 0x01
    pk.append(E / IP(src="10.9.0.2", dst="10.9.0.1") / UDP(sport=40404, dport=31337)
              / Raw(b"CP" + bytes([1, i & 0xFF, 0, 8]) + bytes(rnd.randrange(256) for _ in range(8))))
carriers = []
for mid, i in enumerate(range(0, len(flag), 3)):  # rare type 0x2a, id in byte 3
    carriers.append(E / IP(src="10.9.0.2", dst="10.9.0.1") / UDP(sport=40404, dport=31337)
                    / Raw(b"CP" + bytes([0x2A, mid, 0, 8]) + flag[i:i + 3] + bytes(rnd.randrange(256) for _ in range(5))))
rnd.shuffle(carriers)
for c in carriers:
    pk.insert(rnd.randrange(len(pk)), c)
wrpcap(OUT + "/custom_proto.pcap", timed(pk))

# --- ICMP timing ------------------------------------------------------------------
pk, t = [], 1700000000.0
for i, b in enumerate([0] + bits(b"flag{t1m1ng}")):
    t += 0.9 if b else 0.2
    p = E / IP(src="10.3.3.3", dst="10.3.3.4") / ICMP(type=8, id=4, seq=i) / Raw(b"abcdefghijklmnop")
    p.time = t
    pk.append(p)
wrpcap(OUT + "/icmp_timing.pcap", pk)
print("covert pcaps written")
