import sys
import time
from datetime import datetime
try:
    from scapy.all import *
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.l2 import Ether
except ImportError:
    print("[!] Scapy not installed. Installing required packages...")
    import subprocess
    subprocess.check_call([sys.executable, "-m", "pip", "install", "scapy"])
    from scapy.all import *
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.l2 import Ether

# Color codes for terminal output
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'

# Packet counter
packet_count = 0

def packet_callback(packet):
    """
    Callback function to process each captured packet
    """
    global packet_count
    packet_count += 1
    
    # Get current timestamp
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    print(f"\n{Colors.BOLD}{Colors.HEADER}{'='*60}{Colors.ENDC}")
    print(f"{Colors.BOLD}[{timestamp}] Packet #{packet_count}{Colors.ENDC}")
    
    # Check if packet has Ethernet layer
    if packet.haslayer(Ether):
        print(f"MAC Source: {packet[Ether].src} -> MAC Destination: {packet[Ether].dst}")
    
    # Check if packet has IP layer
    if packet.haslayer(IP):
        ip_src = packet[IP].src
        ip_dst = packet[IP].dst
        protocol = packet[IP].proto
        ttl = packet[IP].ttl
        
        print(f"{Colors.GREEN}IP Packet: {ip_src} -> {ip_dst}{Colors.ENDC}")
        print(f"Protocol: {protocol}, TTL: {ttl}")
        
        # Check protocol type
        if protocol == 6:  # TCP
            if packet.haslayer(TCP):
                sport = packet[TCP].sport
                dport = packet[TCP].dport
                flags = packet[TCP].flags
                print(f"{Colors.YELLOW}TCP Segment: Port {sport} -> {dport}, Flags: {flags}{Colors.ENDC}")
                
        elif protocol == 17:  # UDP
            if packet.haslayer(UDP):
                sport = packet[UDP].sport
                dport = packet[UDP].dport
                print(f"{Colors.BLUE}UDP Datagram: Port {sport} -> {dport}{Colors.ENDC}")
                
        elif protocol == 1:  # ICMP
            if packet.haslayer(ICMP):
                icmp_type = packet[ICMP].type
                icmp_code = packet[ICMP].code
                print(f"{Colors.RED}ICMP Packet: Type {icmp_type}, Code {icmp_code}{Colors.ENDC}")
    
    # Show payload data (first 50 bytes)
    if packet.haslayer(Raw):
        payload = packet[Raw].load
        print(f"{Colors.BOLD}Payload (first 50 bytes):{Colors.ENDC}")
        # Try to decode as ASCII, show hex if not printable
        try:
            # Show first 50 bytes of payload
            payload_preview = payload[:50]
            # Check if payload is printable
            if all(32 <= b <= 126 for b in payload_preview):
                print(f"  ASCII: {payload_preview.decode('ascii', errors='ignore')}")
            else:
                print(f"  HEX: {payload_preview.hex()}")
        except:
            print(f"  HEX: {payload[:50].hex()}")

def start_sniffer(interface=None, count=0, filter_str=None, timeout=None):
    """
    Start the packet sniffer
    """
    print(f"{Colors.BOLD}{Colors.HEADER}Basic Network Sniffer Started{Colors.ENDC}")
    print(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Interface: {interface if interface else 'Default'}")
    print(f"Filter: {filter_str if filter_str else 'None'}")
    print(f"{Colors.BOLD}{Colors.HEADER}Press Ctrl+C to stop capturing{Colors.ENDC}")
    print("="*60)
    
    try:
        # Start sniffing
        sniff(
            iface=interface,
            prn=packet_callback,
            count=count,
            filter=filter_str,
            timeout=timeout,
            store=False
        )
    except KeyboardInterrupt:
        print(f"\n{Colors.BOLD}{Colors.RED}Sniffer stopped by user{Colors.ENDC}")
    except Exception as e:
        print(f"{Colors.RED}Error: {e}{Colors.ENDC}")
    finally:
        print(f"\n{Colors.BOLD}Total packets captured: {packet_count}{Colors.ENDC}")

def save_packets_to_file(packets, filename):
    """
    Save captured packets to a pcap file
    """
    try:
        wrpcap(filename, packets)
        print(f"{Colors.GREEN}Packets saved to {filename}{Colors.ENDC}")
    except Exception as e:
        print(f"{Colors.RED}Error saving packets: {e}{Colors.ENDC}")

def main():
    """
    Main function with user interface
    """
    print(f"{Colors.BOLD}{Colors.HEADER}")
    print("╔════════════════════════════════════════╗")
    print("║     Basic Network Packet Sniffer       ║")
    print("║         Cyber Security Project         ║")
    print("╚════════════════════════════════════════╝")
    print(f"{Colors.ENDC}")
    
    print("1. Start sniffing (default settings)")
    print("2. Start sniffing with custom settings")
    print("3. Show available network interfaces")
    print("4. Exit")
    
    choice = input(f"\n{Colors.BOLD}Enter your choice (1-4): {Colors.ENDC}").strip()
    
    if choice == '1':
        start_sniffer()
        
    elif choice == '2':
        print("\n--- Custom Configuration ---")
        
        # Get interface
        interface = input("Network interface (press Enter for default): ").strip()
        if interface == "":
            interface = None
            
        # Get filter
        print("\nCommon filters:")
        print("  'tcp' - Capture only TCP packets")
        print("  'udp' - Capture only UDP packets")
        print("  'icmp' - Capture only ICMP packets")
        print("  'port 80' - Capture HTTP traffic")
        print("  'host 192.168.1.1' - Capture traffic from specific host")
        filter_str = input("BPF filter (press Enter for none): ").strip()
        if filter_str == "":
            filter_str = None
            
        # Get packet count
        try:
            count_input = input("Number of packets to capture (0 for unlimited): ").strip()
            count = int(count_input) if count_input else 0
        except:
            count = 0
            print("Invalid input, capturing unlimited packets")
            
        start_sniffer(interface=interface, count=count, filter_str=filter_str)
        
    elif choice == '3':
        print(f"\n{Colors.BOLD}Available Network Interfaces:{Colors.ENDC}")
        try:
            interfaces = get_if_list()
            for i, iface in enumerate(interfaces, 1):
                print(f"{i}. {iface}")
        except:
            print("Could not retrieve interfaces")
            
    elif choice == '4':
        print("Exiting...")
        sys.exit(0)
    else:
        print(f"{Colors.RED}Invalid choice!{Colors.ENDC}")

if __name__ == "__main__":
    # Check if running with admin privileges
    if os.name == 'nt':  # Windows
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin():
            print(f"{Colors.RED}Please run this script as Administrator on Windows{Colors.ENDC}")
            print("Packet capture requires elevated privileges.")
            response = input("Continue anyway? (y/n): ").lower()
            if response != 'y':
                sys.exit(1)
    else:  # Linux/Mac
        if os.geteuid() != 0:
            print(f"{Colors.RED}Please run this script with sudo on Linux/Mac{Colors.ENDC}")
            print("Packet capture requires root privileges.")
            response = input("Continue anyway? (y/n): ").lower()
            if response != 'y':
                sys.exit(1)
    
    # Run main function
    while True:
        main()
        print("\n" + "="*60)
        input(f"{Colors.BOLD}Press Enter to continue...{Colors.ENDC}")