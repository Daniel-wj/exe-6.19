"""
Exercise 6.19
Author: Daniel Waiss Jopse
Description: the program gets a computer's ip and
             prints a list of open ports from 20 to 1024
Date: 20.3.26
"""

import logging
from scapy.layers.inet import IP, TCP
from scapy.sendrecv import sr1

logging.basicConfig(filename="logs/program.log", filemode='w', level=logging.INFO,
format = "%(asctime)s - %(name)s - %(levelname)s - %(message)s")

TIMEOUT = 0.5
PORT_BEG = 20
PORT_END = 1024


def create_packet(target_ip, port):
    """func that creates a SYN packet."""
    packet = IP(dst=target_ip) / TCP(dport=port, flags='S')
    logging.info(f"Sending packet: {packet.summary()}")
    return packet


def scan_ports(target_ip):
    """func that scans the port range on the target IP."""
    open_ports = []
    logging.info(f" Starting scan on: {target_ip}")
    logging.info(f" Scanning ports in range {PORT_BEG}-{PORT_END}...\n")

    for port in range(PORT_BEG, PORT_END + 1):
        try:
            packet = create_packet(target_ip, port)
            response = sr1(packet, timeout=TIMEOUT, verbose=0)

            if response is None:
                logging.info(f"for port {port}: No response")

            elif response.haslayer(TCP):
                tcp_flags = response.getlayer(TCP).flags

                if tcp_flags == 0x12:
                    logging.info(f"Port {port} is open")
                    open_ports.append(port)

                elif tcp_flags == 0x14:
                    logging.info(f"Port {port} is closed")

        except Exception as e:
            logging.error(f"Error on port {port}: {e}")

    logging.info("\n Scan finished.")
    if open_ports:
        print(f" Open ports found: {open_ports}")
    else:
        print("No open ports found.")


if __name__ == "__main__":
    target = input("Enter the target IP address ")
    logging.info("Starting new scan")
    logging.info(f"Target IP = {target}")
    logging.info(f"Port range = {PORT_BEG} to {PORT_END}")
    scan_ports(target)