from scapy.all import Ether, Raw, sendp, sniff
import threading

class NetworkManager:
    def __init__(self, iface, callback):
        self.iface = iface
        self.callback = callback
        self.proto = 0x0900
        self.running = True

    def send_packet(self, type_byte, payload):
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff", type=self.proto) / Raw(load=b'\x09\x00' + type_byte + payload)
        sendp(pkt, iface=self.iface, verbose=False)

    def start_sniffing(self):
        def _run():
            sniff(iface=self.iface, filter=f"ether proto {self.proto}", 
                  prn=self._process, store=0, stop_filter=lambda x: not self.running)
        threading.Thread(target=_run, daemon=True).start()

    def _process(self, pkt):
        if pkt.haslayer(Raw):
            d = pkt[Raw].load
            if d.startswith(b'\x09\x00') and len(d) > 3:
                self.callback(d[2:3], d[3:])
