from scapy.all import *

def hex_to_ip(hex_ip):
    hex_ip = hex_ip[2:]  # Remove the '0x' prefix
    ip_address = '.'.join(str(int(hex_ip[i:i+2], 16)) for i in range(0, len(hex_ip), 2))
    return ip_address

def int_to_ip(ip_int):
    # Convert integer IP to dotted-decimal format
    return ".".join(map(str, [(ip_int >> 24) & 0xff, (ip_int >> 16) & 0xff, (ip_int >> 8) & 0xff, ip_int & 0xff]))

def ip_split(dst_ip):
    ip_address, subnet = dst_ip.split('/')

    ip_address_int = int(ip_address.split('.')[0]) << 24 | int(ip_address.split('.')[1]) << 16 | int(ip_address.split('.')[2]) << 8 | int(ip_address.split('.')[3])

    subnet_mask = (0xffffffff << (32 - int(subnet))) & 0xffffffff

    network_address = ip_address_int & subnet_mask

    last_address = network_address | (0xffffffff >> int(subnet))

    return ip_address_int, subnet_mask, network_address, last_address

def extract_port_range(port_range):

    ports = port_range.split('-')

    if len(ports) != 2:
        print("Invalid input format. Please enter a range in the format 'xx-xx'.")
        return None, None

    start_port = ports[0]
    end_port = ports[1]

    try:
        start_port = int(start_port)
        end_port = int(end_port)
    except ValueError:
        print("Invalid port numbers. Please enter integers.")
        return None, None

    if start_port > end_port:
        print("Start port cannot be greater than end port.")
        return None, None
    
    if ((start_port > 65535) or (end_port > 65535)):
        print("Start port or end port cannot be greater than 65535.")
        return None, None
    
    if ((start_port < 1) or (end_port < 1)):
        print("Start port or end port cannot be less than 1.")
        return None, None

    return start_port, end_port


def udp_host_discovery():
    dst_ip = input("Enter destination IP address range (format: xx.xx.xx.xx/xx): ")
    ip_address, subnet_mask, network_address, last_address = ip_split(dst_ip)

    t_ip = network_address

    open_list = []
    closed_list = []
    filtered_list = []

    while t_ip <= last_address:

        ip_dst = int_to_ip(t_ip)

        print(f"Performing UDP host discovery for IP: {ip_dst}")
        # Craft UDP packet
        udp_packet = IP(dst=ip_dst)/UDP(sport=40123, dport=1235)/"haloichbin9999"

        # Send the packet and wait for response
        response = sr1(udp_packet, timeout=2, verbose=False)

        if response:
            print("Response received:")
            response.show()

            if response.haslayer(ICMP) and response[ICMP].type == 3 and response[ICMP].code == 3:
                print("ICMP Port Unreachable message from", ip_dst)
                closed_list.append(ip_dst)

            elif response.haslayer(ICMP) and response[ICMP].type == 3:
                print("Filtered host: ", ip_dst)
                filtered_list.append(ip_dst)

            else:
                print("Open host: ", ip_dst)
                open_list.append(ip_dst)
        else:
            print("No response received. ")

        t_ip += 1
        ip_dst = int_to_ip(t_ip)

    for i in range(len(open_list)):
        print(f"\nOpen host at: {open_list[i]}")
    for i in range(len(closed_list)):
        print(f"\nClosed host at: {closed_list[i]}")
    for i in range(len(filtered_list)):
        print(f"\nFiltered host at: {filtered_list[i]}")
    print(f"\nOthers are filtered or open..\nScanned host range is {int_to_ip(network_address)} - {int_to_ip(last_address)}")

def udp_port_scan():
    dst_ip = input("Enter destination IP address (format: xx.xx.xx.xx/xx): ")
    dst_port = input("Enter destination port range (xx-xx): ")

    ip_address, subnet_mask, network_address, last_address = ip_split(dst_ip)

    # Extract port range
    start_port, end_port = extract_port_range(dst_port)

    # Use the extracted port range
    if start_port is not None and end_port is not None:

        t_ip = network_address
        t_port = start_port
        ip_dict = {}

        while t_ip <= last_address:
            
            port_dict = {}

            while t_port <= end_port:

                ip_dst = int_to_ip(t_ip)

                print(f"Performing UDP host discovery for IP: {ip_dst}:{t_port}")

                # Craft UDP packet
                udp_packet = IP(dst=ip_dst)/UDP(sport=40123, dport=t_port)/"haloichbin9999"

                # Send the packet and wait for response
                response = sr1(udp_packet, timeout=2, verbose=False)

                if response:
                    print("Response received:")
                    response.show()

                    if response.haslayer(ICMP) and response[ICMP].type == 3 and response[ICMP].code == 3:
                        print(f"ICMP Port Unreachable message from {ip_dst}:{t_port}")
                        port_dict[f"{t_port}"] = "closed"

                    elif response.haslayer(ICMP) and response[ICMP].type == 3:
                        print(f"Filtered port: {ip_dst}:{t_port}")
                        port_dict[f"{t_port}"] = "filtered"

                    else:
                        # print("Open host: ", ip_dst)
                        print(f"Open port: {ip_dst}:{t_port}")
                        port_dict[f"{t_port}"] = "open"

                else:
                    print("No response received. ")

                t_port += 1
            
            ip_dict[f"{int_to_ip(t_ip)}"] = port_dict
            t_ip += 1
            ip_dst = int_to_ip(t_ip)
            t_port = start_port

        print(ip_dict)

        for ip, ports in ip_dict.items():
            print("###############\n")
            print("IP Address:", ip)
            for port, status in ports.items():
                print(f"Port {port}:\t{status}")

def main():
    print("Welcome to the UDP Tool")
    print("1. UDP Host Discovery")
    print("2. UDP Port Scan")
    
    choice = input("Enter your choice (1 or 2): ")
    
    if choice == '1':
        udp_host_discovery()
    elif choice == '2':
        udp_port_scan()
    else:
        print("Invalid choice. Please enter either 1 or 2.")

if __name__ == "__main__":
    main()
