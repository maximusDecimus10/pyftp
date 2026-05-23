from scapy.all import *
import sys
import socket


def find_if_ftp_is_open(ip):
    pkt = IP(dst=ip) / TCP(dport=21, flags="S")
    reply = sr1(pkt, timeout=2, verbose=0)
    if reply:
        if reply.haslayer(TCP):
            # OPEN
            if reply[TCP].flags == 0x12:
                print("[+] FTP is OPEN")
                print(reply)
                send(
                    IP(dst=ip) / TCP(dport=21, flags="R"),
                    verbose=0
                )
            # CLOSED
            elif reply[TCP].flags == 0x14:
                print("[-] FTP is CLOSED")
    else:
        print("[!] Host did not respond")

def service_version_detection(ip):
    reply = sr1(IP(dst=ip)/TCP(dport=21, flags="S"), timeout = 2, verbose = 0)
    print("Sent syn")
    if reply and reply.haslayer(TCP):
        if reply[TCP].flags == 0x12:
            print(f"Syn-Ack recieved from ${ip}")
            send(
                    IP(dst=ip)
                    /TCP(
                        dport=21,
                        sport=reply[TCP].dport,
                        flags="R",
                        seq = reply[TCP].ack,
                        ack = reply[TCP].seq+1
                        ),
                    verbose = 0
                    )
            s = socket.socket()
            s.settimeout(2)
            s.connect((ip, 21))
            banner = s.recv(1024)
            print(f"[+] FTP Baner : {banner.decode()}")
            s.close()
    else:
        print("not open man")

def give_me_ip_to_check():
    if len(sys.argv) > 1:
        ip = sys.argv[1]
        service_version_detection(ip)
    else:
        print(f"Usage:: sudo python3 {sys.argv[0]} <ip>")
give_me_ip_to_check()
