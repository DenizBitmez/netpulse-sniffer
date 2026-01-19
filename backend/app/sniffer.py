from scapy.all import sniff, IP, TCP, UDP, Raw
from scapy.layers.http import HTTPRequest
from scapy.layers.dns import DNS
import asyncio
import threading
import logging
from datetime import datetime
import re

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sniffer")

class PacketSniffer:
    def __init__(self, interface=None):
        self.interface = interface
        self.packet_queue = asyncio.Queue()
        self.alert_queue = asyncio.Queue()
        self.stop_sniffer = threading.Event()
        self.loop = None

    def start(self, loop):
        """Starts the sniffer in a separate thread."""
        self.loop = loop
        t = threading.Thread(target=self._run_sniff, daemon=True)
        t.start()
        logger.info(f"Sniffer started on interface: {self.interface if self.interface else 'ALL'}")

    def _run_sniff(self):
        """Scapy sniff loop running in a thread."""
        # promiscuous mode is implicit in specific interfaces or OS dependent
        sniff(
            iface=self.interface,
            prn=self.process_packet,
            store=False,
            stop_filter=lambda x: self.stop_sniffer.is_set()
        )

    def stop(self):
        self.stop_sniffer.set()

    def process_packet(self, packet):
        """Callback for each captured packet."""
        try:
            if not packet.haslayer(IP):
                return

            ip_layer = packet[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            protocol = "OTHER"
            src_port = 0
            dst_port = 0
            payload_size = len(packet)
            summary = packet.summary()

            if packet.haslayer(TCP):
                protocol = "TCP"
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
            elif packet.haslayer(UDP):
                protocol = "UDP"
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport

            # Application Layer Checks
            if packet.haslayer(DNS):
                protocol = "DNS"
            
            # Simple heuristic for HTTP
            if src_port == 80 or dst_port == 80:
                protocol = "HTTP"

            packet_data = {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": protocol,
                "payload_size": payload_size,
                "summary": summary,
                "timestamp": datetime.utcnow().isoformat()
            }

            # Security Analysis
            if packet.haslayer(Raw):
                payload = bytes(packet[Raw]).decode('utf-8', errors='ignore')
                self.detect_cleartext_creds(payload, src_ip, dst_ip, protocol)

            # Put into queue (thread-safe for asyncio loop)
            if self.loop:
                 self.loop.call_soon_threadsafe(self.packet_queue.put_nowait, packet_data)

        except Exception as e:
            # logger.error(f"Error processing packet: {e}")
            pass

    def detect_cleartext_creds(self, payload: str, src: str, dst: str, proto: str):
        """Analyzes payload for cleartext passwords."""
        
        # HTTP Basic Auth
        if "Authorization: Basic" in payload:
            self._trigger_alert("HIGH", f"Cleartext Basic Auth found accessing {dst} via {proto}", src)

        # FTP User/Pass
        if proto == "TCP" and (payload.startswith("USER ") or payload.startswith("PASS ")):
             self._trigger_alert("CRITICAL", f"FTP Credential sent in cleartext to {dst}", src)

        # Telnet (heuristic, looking for login prompts or inputs)
        # Note: Telnet is hard to regex exactly without state, but we can look for "Login:" or "Password:"
        if proto == "TCP" and ("Login:" in payload or "Password:" in payload):
             self._trigger_alert("MEDIUM", f"Potential Telnet/Cleartext Login prompt saw from {dst}", src)

    def _trigger_alert(self, severity, message, source):
        alert = {
            "severity": severity,
            "message": message,
            "source": source,
            "timestamp": datetime.utcnow().isoformat()
        }
        if self.loop:
            self.loop.call_soon_threadsafe(self.alert_queue.put_nowait, alert)
        logger.warning(f"ALERT: {message}")

sniffer_service = PacketSniffer() # Singleton instance
