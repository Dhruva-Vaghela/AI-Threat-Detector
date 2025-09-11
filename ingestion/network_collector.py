"""
Network packet capture and analysis module.
Optional component for deep network traffic inspection.
"""

import socket
import struct
import time
from datetime import datetime
from typing import Dict, List, Generator, Optional
import threading
import queue


def parse_ethernet_header(packet: bytes) -> Dict:
    """
    Parse Ethernet header from raw packet data.
    
    Args:
        packet: Raw packet bytes
        
    Returns:
        Dictionary containing Ethernet header information
    """
    try:
        eth_header = struct.unpack('!6s6sH', packet[:14])
        return {
            'dest_mac': ':'.join(f'{b:02x}' for b in eth_header[0]),
            'src_mac': ':'.join(f'{b:02x}' for b in eth_header[1]),
            'eth_type': hex(eth_header[2])
        }
    except struct.error:
        return {}


def parse_ip_header(packet: bytes) -> Dict:
    """
    Parse IP header from packet data.
    
    Args:
        packet: Raw packet bytes (starting from IP header)
        
    Returns:
        Dictionary containing IP header information
    """
    try:
        ip_header = struct.unpack('!BBHHHBBH4s4s', packet[:20])
        
        version_ihl = ip_header[0]
        version = version_ihl >> 4
        ihl = version_ihl & 0xF
        
        return {
            'version': version,
            'header_length': ihl * 4,
            'type_of_service': ip_header[1],
            'total_length': ip_header[2],
            'identification': ip_header[3],
            'flags': ip_header[4] >> 13,
            'fragment_offset': ip_header[4] & 0x1FFF,
            'ttl': ip_header[5],
            'protocol': ip_header[6],
            'checksum': ip_header[7],
            'src_ip': socket.inet_ntoa(ip_header[8]),
            'dest_ip': socket.inet_ntoa(ip_header[9])
        }
    except (struct.error, socket.error):
        return {}


def parse_tcp_header(packet: bytes) -> Dict:
    """
    Parse TCP header from packet data.
    
    Args:
        packet: Raw packet bytes (starting from TCP header)
        
    Returns:
        Dictionary containing TCP header information
    """
    try:
        tcp_header = struct.unpack('!HHLLBBHHH', packet[:20])
        
        return {
            'src_port': tcp_header[0],
            'dest_port': tcp_header[1],
            'sequence': tcp_header[2],
            'acknowledgment': tcp_header[3],
            'offset_reserved': tcp_header[4],
            'flags': tcp_header[5],
            'window': tcp_header[6],
            'checksum': tcp_header[7],
            'urgent_pointer': tcp_header[8]
        }
    except struct.error:
        return {}


def detect_suspicious_patterns(packet_info: Dict) -> List[str]:
    """
    Detect suspicious patterns in network packets.
    
    Args:
        packet_info: Parsed packet information
        
    Returns:
        List of detected suspicious patterns
    """
    alerts = []
    
    # Check for common attack patterns
    if 'tcp' in packet_info:
        tcp = packet_info['tcp']
        
        # Port scanning detection (common ports)
        suspicious_ports = [22, 23, 80, 443, 3389, 1433, 3306]
        if tcp.get('dest_port') in suspicious_ports:
            alerts.append(f"Connection attempt to sensitive port {tcp['dest_port']}")
        
        # SYN flood detection (simplified)
        if tcp.get('flags', 0) & 0x02:  # SYN flag
            alerts.append("SYN packet detected")
    
    # Check for suspicious IP addresses (private ranges accessing external)
    if 'ip' in packet_info:
        ip = packet_info['ip']
        src_ip = ip.get('src_ip', '')
        dest_ip = ip.get('dest_ip', '')
        
        # Check for data exfiltration patterns
        if src_ip.startswith(('192.168.', '10.', '172.')):
            if not dest_ip.startswith(('192.168.', '10.', '172.', '127.')):
                alerts.append(f"Internal to external communication: {src_ip} -> {dest_ip}")
    
    return alerts


class NetworkCapture:
    """
    Network packet capture class for real-time monitoring.
    Note: Requires elevated privileges on most systems.
    """
    
    def __init__(self, interface: Optional[str] = None):
        self.interface = interface
        self.running = False
        self.packet_queue = queue.Queue(maxsize=1000)
        self.capture_thread = None
    
    def start_capture(self):
        """Start packet capture in a separate thread."""
        if self.running:
            return
        
        self.running = True
        self.capture_thread = threading.Thread(target=self._capture_packets)
        self.capture_thread.daemon = True
        self.capture_thread.start()
    
    def stop_capture(self):
        """Stop packet capture."""
        self.running = False
        if self.capture_thread:
            self.capture_thread.join(timeout=5)
    
    def _capture_packets(self):
        """Internal method to capture packets."""
        try:
            # Create raw socket (requires root/admin privileges)
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
            
            while self.running:
                try:
                    packet, addr = sock.recvfrom(65536)
                    timestamp = datetime.now()
                    
                    # Parse packet
                    packet_info = self._parse_packet(packet, timestamp)
                    
                    # Add to queue if not full
                    if not self.packet_queue.full():
                        self.packet_queue.put(packet_info)
                    
                except socket.error as e:
                    if self.running:  # Only log if we're supposed to be running
                        print(f"Socket error during capture: {e}")
                        break
                
        except PermissionError:
            print("Network capture requires elevated privileges (run as root/administrator)")
        except Exception as e:
            print(f"Error in packet capture: {e}")
    
    def _parse_packet(self, packet: bytes, timestamp: datetime) -> Dict:
        """Parse a raw packet into structured information."""
        packet_info = {
            'timestamp': timestamp,
            'size': len(packet),
            'raw_data': packet[:100].hex()  # First 100 bytes as hex
        }
        
        # Parse Ethernet header
        if len(packet) >= 14:
            eth_info = parse_ethernet_header(packet)
            packet_info['ethernet'] = eth_info
            
            # Check if it's an IP packet
            if eth_info.get('eth_type') == '0x800':  # IPv4
                ip_packet = packet[14:]
                if len(ip_packet) >= 20:
                    ip_info = parse_ip_header(ip_packet)
                    packet_info['ip'] = ip_info
                    
                    # Parse TCP if protocol is 6
                    if ip_info.get('protocol') == 6:
                        tcp_offset = ip_info.get('header_length', 20)
                        tcp_packet = ip_packet[tcp_offset:]
                        if len(tcp_packet) >= 20:
                            tcp_info = parse_tcp_header(tcp_packet)
                            packet_info['tcp'] = tcp_info
        
        # Detect suspicious patterns
        packet_info['alerts'] = detect_suspicious_patterns(packet_info)
        
        return packet_info
    
    def get_packets(self, max_packets: int = 100) -> List[Dict]:
        """Get captured packets from the queue."""
        packets = []
        count = 0
        
        while count < max_packets and not self.packet_queue.empty():
            try:
                packet = self.packet_queue.get_nowait()
                packets.append(packet)
                count += 1
            except queue.Empty:
                break
        
        return packets


def generate_sample_network_data() -> List[Dict]:
    """
    Generate sample network traffic data for testing.
    
    Returns:
        List of sample network events
    """
    sample_data = [
        {
            'timestamp': datetime.now(),
            'src_ip': '192.168.1.100',
            'dest_ip': '8.8.8.8',
            'src_port': 54321,
            'dest_port': 53,
            'protocol': 'UDP',
            'size': 64,
            'alerts': ['DNS query to external server'],
            'source': 'sample'
        },
        {
            'timestamp': datetime.now(),
            'src_ip': '10.0.0.50',
            'dest_ip': '192.168.1.1',
            'src_port': 12345,
            'dest_port': 22,
            'protocol': 'TCP',
            'size': 128,
            'alerts': ['SSH connection attempt'],
            'source': 'sample'
        },
        {
            'timestamp': datetime.now(),
            'src_ip': '172.16.0.10',
            'dest_ip': '203.0.113.5',
            'src_port': 443,
            'dest_port': 80,
            'protocol': 'TCP',
            'size': 1500,
            'alerts': ['Internal to external communication: 172.16.0.10 -> 203.0.113.5'],
            'source': 'sample'
        },
        {
            'timestamp': datetime.now(),
            'src_ip': '192.168.1.200',
            'dest_ip': '192.168.1.1',
            'src_port': 60000,
            'dest_port': 3389,
            'protocol': 'TCP',
            'size': 256,
            'alerts': ['Connection attempt to sensitive port 3389'],
            'source': 'sample'
        }
    ]
    
    return sample_data


def real_time_network_stream() -> Generator[List[Dict], None, None]:
    """
    Generator that yields network data in real-time.
    Combines actual capture with sample data for demonstration.
    
    Yields:
        List of network events
    """
    capture = NetworkCapture()
    
    # Try to start capture (may fail without privileges)
    try:
        capture.start_capture()
        print("Network capture started (requires elevated privileges)")
    except Exception as e:
        print(f"Could not start network capture: {e}")
        print("Using sample data only")
    
    try:
        while True:
            # Get real captured packets
            real_packets = capture.get_packets(max_packets=10)
            
            # Add sample data for demonstration
            sample_packets = generate_sample_network_data()[:2]
            
            # Combine real and sample data
            all_packets = real_packets + sample_packets
            
            if all_packets:
                yield all_packets
            
            time.sleep(5)
            
    finally:
        capture.stop_capture()


# Example usage
if __name__ == "__main__":
    print("Testing network collection...")
    
    # Test sample data generation
    sample_data = generate_sample_network_data()
    print(f"Generated {len(sample_data)} sample network events")
    
    for i, event in enumerate(sample_data[:2]):
        print(f"\nEvent {i+1}:")
        for key, value in event.items():
            if key != 'raw_data':  # Skip raw data for readability
                print(f"  {key}: {value}")
    
    # Test packet parsing
    print("\n=== Testing Packet Parsing ===")
    
    # Create a simple test packet (Ethernet + IP header simulation)
    test_packet = b'\x00' * 14  # Ethernet header placeholder
    test_packet += b'\x45\x00\x00\x28'  # IP version, IHL, ToS, Total Length
    test_packet += b'\x00\x00\x40\x00'  # ID, Flags, Fragment Offset
    test_packet += b'\x40\x06\x00\x00'  # TTL, Protocol (TCP), Checksum
    test_packet += socket.inet_aton('192.168.1.1')  # Source IP
    test_packet += socket.inet_aton('8.8.8.8')      # Dest IP
    
    eth_info = parse_ethernet_header(test_packet)
    ip_info = parse_ip_header(test_packet[14:])
    
    print("Parsed Ethernet header:", eth_info)
    print("Parsed IP header:", ip_info)
