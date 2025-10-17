import json
import subprocess
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import sys

# A constant for the ACCOUNTDISABLE flag in userAccountControl
ACCOUNTDISABLE_FLAG = 2

def parse_computer_fqdns(json_file_path):
    """
    Parses the ldapdomaindump JSON file to extract FQDNs of enabled computer accounts.
    """
    print("[-] Parsing JSON file to find enabled computer accounts...")
    enabled_fqdns = []
    try:
        with open(json_file_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except FileNotFoundError:
        print(f"[!] Error: The file '{json_file_path}' was not found.")
        sys.exit(1)
    except json.JSONDecodeError:
        print(f"[!] Error: Failed to decode JSON from '{json_file_path}'. Make sure it's a valid JSON file.")
        sys.exit(1)

    for computer in data:
        try:
            # Check if the account is enabled
            uac = int(computer['attributes']['userAccountControl'][0])
            if (uac & ACCOUNTDISABLE_FLAG) == 0:
                # Account is enabled, get the FQDN
                fqdn = computer['attributes']['dNSHostName'][0]
                enabled_fqdns.append(fqdn)
        except (KeyError, IndexError):
            # Skip entries that are missing the required attributes
            continue
            
    print(f"[+] Found {len(enabled_fqdns)} enabled computer accounts.")
    return enabled_fqdns

def check_host_status(hostname):
    """
    Uses 'nmap -sn' to check if a host is up and to resolve its IP address.
    Returns a tuple (hostname, ip_address) if up, otherwise (hostname, None).
    """
    try:
        # Run nmap ping scan. -n avoids DNS resolution on nmap's side if we give it an IP,
        # but here we give it a name so it resolves it. -sn is the ping scan.
        # T4 for faster execution.
        proc = subprocess.run(
            ['nmap', '-sn', '-T4', hostname],
            capture_output=True,
            text=True,
            check=True,
            timeout=30 # 30-second timeout per host
        )
        
        output = proc.stdout
        
        # Parse output to find the IP address and status
        if "Host is up" in output:
            for line in output.split('\n'):
                if "Nmap scan report for" in line:
                    # Find the IP address, which is usually in parentheses
                    if '(' in line and ')' in line:
                        ip_address = line[line.find('(')+1:line.find(')')]
                        return hostname, ip_address
            # Fallback if IP is not in parentheses
            return hostname, "IP_Resolved_But_Not_Parsed"
        
        return hostname, None

    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError):
        # Handle cases where nmap fails, times out, or isn't installed
        return hostname, None

def main():
    parser = argparse.ArgumentParser(
        description="Parse ldapdomaindump JSON to find and verify active domain computers."
    )
    parser.add_argument("json_file", help="Path to the domain_computers.json file from ldapdomaindump.")
    parser.add_argument("-t", "--threads", type=int, default=50, help="Number of concurrent threads for nmap scans.")
    args = parser.parse_args()

    # --- Step 1: Parse the JSON and get a list of all enabled FQDNs ---
    all_enabled_fqdns = parse_computer_fqdns(args.json_file)
    
    # --- Step 2: Save the full list of enabled FQDNs to a file ---
    output_all_hosts_file = 'domain-computers-enabled.txt'
    with open(output_all_hosts_file, 'w') as f:
        for fqdn in all_enabled_fqdns:
            f.write(f"{fqdn}\n")
    print(f"[+] Saved a list of all {len(all_enabled_fqdns)} enabled computer FQDNs to '{output_all_hosts_file}'.")

    # --- Step 3: Concurrently scan hosts to see which are up ---
    live_hosts = {}
    print(f"[-] Starting network scan for {len(all_enabled_fqdns)} hosts with {args.threads} threads. This may take a while...")

    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        # Create a dictionary of future to hostname
        future_to_host = {executor.submit(check_host_status, fqdn): fqdn for fqdn in all_enabled_fqdns}
        
        processed_count = 0
        total_hosts = len(all_enabled_fqdns)
        
        for future in as_completed(future_to_host):
            hostname, ip_address = future.result()
            processed_count += 1
            # Print progress
            sys.stdout.write(f"\r[-] Progress: {processed_count}/{total_hosts} hosts scanned.")
            sys.stdout.flush()

            if ip_address:
                live_hosts[hostname] = ip_address
    
    print("\n[+] Network scan complete.")

    # --- Step 4: Save the list of live hosts and their IPs to a file ---
    output_live_hosts_file = 'domain-computers-live.txt'
    with open(output_live_hosts_file, 'w') as f:
        f.write("# FQDN, IP_Address\n")
        for fqdn, ip in sorted(live_hosts.items()):
            f.write(f"{fqdn},{ip}\n")
            
    print(f"[+] Found {len(live_hosts)} live hosts. Saved the list to '{output_live_hosts_file}'.")
    print("✅ All done!")


if __name__ == "__main__":
    main()
