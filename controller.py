import subprocess
import shlex
import sys
import os
import getpass # To securely get password
import re      # For parsing config output

# --- NEW: Import netmiko ---
try:
    from netmiko import ConnectHandler
    # Optional: Import specific exceptions for better error handling
    from netmiko.exceptions import NetmikoTimeoutException, NetmikoAuthenticationException
    NETMIKO_AVAILABLE = True
except ImportError:
    NETMIKO_AVAILABLE = False

# --- Configuration ---
SCANNER_CLI_PATH = "./scanner_cli"  # Path to your compiled C executable
DEFAULT_THREADS = 50
DEFAULT_DURATION = 15 # Shorter default for interactive use
PASSWORD_FILE = "passwords.txt" # Needed to check if it exists

# --- Helper Functions ---
def check_requirements():
    """Checks if C executable, password file, and netmiko exist."""
    req_ok = True
    if not os.path.exists(SCANNER_CLI_PATH):
        print(f"[X] Error: Compiled C program not found at '{SCANNER_CLI_PATH}'")
        print("    Please compile it first: gcc -o scanner_cli netsec_cli.c -lpthread -lssh")
        req_ok = False
    elif not os.access(SCANNER_CLI_PATH, os.X_OK):
         print(f"[X] Error: C program '{SCANNER_CLI_PATH}' is not executable.")
         print("    Run: chmod +x scanner_cli")
         req_ok = False

    if not os.path.exists(PASSWORD_FILE):
         print(f"[!] Warning: Password file '{PASSWORD_FILE}' not found.")
         print("    Brute-force attacks will fail unless you create it.")
         # Allow continuing

    if not NETMIKO_AVAILABLE:
        print("[X] Error: 'netmiko' library not found.")
        print("    Configuration Audit (Option 7) requires netmiko.")
        print("    Please install it: sudo apt install python3-netmiko")
        # req_ok = False # Keep allowing script to run, just disable audit

    return req_ok

def run_command(command_list):
    """Executes a command using subprocess and prints output live."""
    print(f"\n[+] Executing: {' '.join(command_list)}")
    try:
        # Use Popen with PIPE for stdout/stderr to capture specific errors if needed
        # Set bufsize=1 for line buffering, text=True for strings
        process = subprocess.Popen(command_list, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True, bufsize=1)
        # Read line by line
        for line in process.stdout:
            print(line.strip())

        process.wait() # Wait for the process to complete
        rc = process.returncode

        if rc != 0:
            print(f"[!] Command finished with exit code {rc}")
        print("[+] Command finished.\n")
        return rc == 0
    except FileNotFoundError:
        print(f"[X] Error: Command not found (is '{command_list[0]}' in your PATH or current directory?)")
        return False
    except Exception as e:
        print(f"[X] An error occurred: {e}")
        return False

# --- Modified Configuration Audit Function ---
def check_config_features(target_ip, username, password, device_type, enable_secret=""): # Added enable_secret
    """Connects via chosen protocol and checks router configuration."""
    if not NETMIKO_AVAILABLE:
        print("[X] Cannot run audit: 'netmiko' library is not installed.")
        return

    print("\n--- Starting Configuration Audit ---")
    print(f"Connecting to {target_ip} as {username} using {device_type}...")

    router = {
        'device_type': device_type,
        'host':   target_ip,
        'username': username,
        'password': password,
        'secret': enable_secret, # Pass the enable secret to Netmiko
        'session_log': 'netmiko_session.log' # Log session for debugging
    }
    # For username-less Telnet, Netmiko might handle username='' or None.
    # If the initial prompt is just "Password:", username might not be needed.
    if device_type == 'cisco_ios_telnet' and not username:
        router.pop('username', None) # Remove username if blank for Telnet

    results = {}
    net_connect = None # Initialize net_connect

    try:
        print("[i] Attempting connection...")
        net_connect = ConnectHandler(**router)
        print("[+] Successfully connected.")

        # --- Enable Mode ---
        # Netmiko's enable() uses the 'secret' parameter automatically
        print("[i] Entering enable mode...")
        try:
            # Check if already in enable mode first
            prompt = net_connect.base_prompt
            if '#' not in prompt:
                 net_connect.enable()
                 print("[+] Entered enable mode.")
            else:
                 print("[i] Already in enable mode.")
        except Exception as e:
             # Handle specific errors like wrong enable password
             print(f"[X] CRITICAL: Could not enter enable mode: {e}")
             print("    Check your enable password/secret.")
             results['enable_mode'] = f"[FAIL] Could not enter enable mode: {e}"
             # Disconnect early if enable fails, as subsequent commands will likely fail
             if net_connect: net_connect.disconnect()
             print("[!] Disconnected due to enable mode failure.")
             # Print summary so far before returning
             print("\n--- Configuration Audit Summary (Partial) ---")
             print(results.get('enable_mode', "[FAIL] Enable mode failed"))
             print("--- Audit Aborted ---")
             return # Stop the audit


        # Define the expected prompt regex for subsequent commands
        # This makes it more robust if the hostname changes or prompt includes domain
        prompt_regex = re.escape(net_connect.base_prompt) # Use the detected prompt


        # --- 1. VTY Access Class ---
        print("Checking VTY Access Control...")
        # Use longer read_timeout for potentially long configs
        output_vty = net_connect.send_command('show running-config | section line vty',
                                              expect_string=prompt_regex, read_timeout=20.0)
        if 'access-class' in output_vty:
            results['vty_acl'] = "[PASS] VTY lines have an access-class applied."
        else:
            results['vty_acl'] = "[FAIL] VTY lines are missing an access-class!"

        # --- 2. Minimum Password Length ---
        print("Checking Password Policy...")
        output_pass = net_connect.send_command('show running-config | include security passwords min-length',
                                               expect_string=prompt_regex, read_timeout=20.0)
        match = re.search(r'min-length (\d+)', output_pass)
        min_len_threshold = 8 # Example threshold
        if match and int(match.group(1)) >= min_len_threshold:
             results['min_pass_len'] = f"[PASS] Minimum password length is set ({match.group(1)} >= {min_len_threshold})."
        elif match:
             results['min_pass_len'] = f"[FAIL] Minimum password length ({match.group(1)}) is too short (Required: {min_len_threshold})!"
        else:
             results['min_pass_len'] = "[FAIL] Minimum password length is not configured!"

        # --- 3. Remote Logging Host ---
        print("Checking Logging Configuration...")
        output_log = net_connect.send_command('show running-config | include logging host',
                                              expect_string=prompt_regex, read_timeout=20.0)
        output_log_other = net_connect.send_command('show running-config | include logging monitor|logging buffered',
                                                    expect_string=prompt_regex, read_timeout=20.0)
        if 'logging host' in output_log or 'logging monitor' in output_log_other or 'logging buffered' in output_log_other:
            results['logging'] = "[PASS] Some form of logging (host/monitor/buffered) is configured."
            if 'logging host' not in output_log:
                 results['logging'] += " (Warning: Remote host logging preferred)"
        else:
            results['logging'] = "[FAIL] No logging host, monitor, or buffered logging configured!"

        # --- 4. VTY Idle Timeout ---
        print("Checking Idle Session Timeout...")
        # Re-use output_vty from check 1
        match_timeout = re.search(r'exec-timeout (\d+) (\d+)', output_vty)
        max_timeout_minutes = 15 # Example threshold
        if match_timeout:
            minutes = int(match_timeout.group(1))
            seconds = int(match_timeout.group(2))
            if minutes < max_timeout_minutes or (minutes == max_timeout_minutes and seconds == 0):
                 results['idle_timeout'] = f"[PASS] Idle timeout is configured ({minutes}m {seconds}s <= {max_timeout_minutes}m)."
            else:
                 results['idle_timeout'] = f"[FAIL] Idle timeout ({minutes}m {seconds}s) is too long (Max: {max_timeout_minutes}m)!"
        else:
            results['idle_timeout'] = "[FAIL] Idle timeout (exec-timeout) is not configured on VTY lines!"

        # --- 5. Secure SNMP ---
        print("Checking SNMP Configuration...")
        output_snmp_user = net_connect.send_command('show snmp user', expect_string=prompt_regex, read_timeout=20.0)
        output_snmp_comm = net_connect.send_command('show running-config | include snmp-server community', expect_string=prompt_regex, read_timeout=20.0)
        snmp_secure = False
        snmp_issues = []
        if output_snmp_comm and "snmp-server community" in output_snmp_comm.lower():
            snmp_issues.append("Insecure SNMPv1/v2c community strings found!")
        if output_snmp_user and output_snmp_user.strip() and ('sha' in output_snmp_user.lower() or 'md5' in output_snmp_user.lower()):
             if 'priv' in output_snmp_user.lower():
                 snmp_secure = True
             else:
                 snmp_issues.append("SNMPv3 user found, but encryption (priv) is not enabled.")
        else:
             if not (output_snmp_comm and "snmp-server community" in output_snmp_comm.lower()):
                 snmp_issues.append("No secure SNMPv3 users (with auth) found.")

        if snmp_secure and not (output_snmp_comm and "snmp-server community" in output_snmp_comm.lower()):
             results['snmp'] = "[PASS] Secure SNMPv3 user (authPriv) found, and no v1/v2c communities detected."
        else:
             if not snmp_issues: snmp_issues.append("Configuration does not meet secure criteria.")
             results['snmp'] = "[FAIL] SNMP configuration issues: " + " | ".join(snmp_issues)


        # --- 6. Local Date & Time (NTP Check) ---
        print("Checking Date/Time Configuration...")
        output_ntp = net_connect.send_command('show running-config | include ntp server', expect_string=prompt_regex, read_timeout=20.0)
        output_clock = net_connect.send_command('show clock detail', expect_string=prompt_regex, read_timeout=20.0)
        if 'ntp server' in output_ntp:
            results['time_sync'] = f"[PASS] NTP server is configured. Current time: {output_clock.strip()}"
        else:
            results['time_sync'] = f"[FAIL] NTP server is not configured! Current time: {output_clock.strip()} (may be incorrect)"


        net_connect.disconnect()
        print("[+] Disconnected.")

    # Catch specific Netmiko exceptions first
    except (NetmikoTimeoutException, NetmikoAuthenticationException) as e:
        print(f"[X] Connection Error: {e}")
        results['connection'] = f"[FAIL] Could not connect or authenticate: {e}"
    # Catch general exceptions
    except Exception as e:
        print(f"[X] An unexpected error occurred during audit: {e}")
        results['connection'] = f"[FAIL] Could not connect or run audit: {e}"
    finally:
        # Ensure disconnection even if errors occurred before explicit disconnect
        if net_connect and net_connect.is_alive():
            net_connect.disconnect()
            print("[i] Session disconnected.")


    # --- Print Audit Summary ---
    print("\n--- Configuration Audit Summary ---")
    print(results.get('enable_mode', "[INFO] Enable Mode Check OK")) # Add status for enable
    print(results.get('vty_acl', "[INFO] VTY ACL Check Skipped"))
    print(results.get('min_pass_len', "[INFO] Min Pass Len Check Skipped"))
    print(results.get('logging', "[INFO] Logging Check Skipped"))
    print(results.get('idle_timeout', "[INFO] Idle Timeout Check Skipped"))
    print(results.get('snmp', "[INFO] SNMP Check Skipped"))
    print(results.get('time_sync', "[INFO] Time Sync Check Skipped"))
    if 'connection' in results: print(results['connection'])
    print("--- Audit Finished ---\n")
# --- END Audit Function ---

def print_menu(target_ip):
    """Prints the Python controller menu."""
    print("\n--- Python NetSec Controller ---")
    print(f"Target IP: {target_ip}")
    print("--------------------------------")
    print("  Scanner:")
    print("    0. Run Port Scan")
    print("  Floods:")
    print("    1. TCP SYN Flood")
    print("    2. UDP Flood")
    print("    3. ICMP Flood")
    print("  Brute-Force:")
    print("    5. Brute-Force Telnet")
    print("    6. Brute-Force SSH")
    if NETMIKO_AVAILABLE:
        print("  Audit:")
        print("    7. Run Configuration Audit")
    print("  Other:")
    print("    9. Exit")
    print("--------------------------------")

# --- Main Execution ---
if __name__ == "__main__":
    if not check_requirements():
        pass # Allow running even if netmiko is missing, just disable audit

    target_ip = input("Enter Target IP: ").strip()
    if not target_ip:
        print("[X] Target IP cannot be empty.")
        sys.exit(1)

    # Store credentials for reuse within the session
    ssh_username = None
    ssh_password = None
    telnet_password = None
    enable_secret_stored = None # Store enable secret

    while True:
        print_menu(target_ip)
        try:
            choice = int(input("Enter your choice: "))
        except ValueError:
            print("[X] Invalid input. Please enter a number.")
            continue

        command = ["sudo", SCANNER_CLI_PATH, "--target", target_ip]

        if choice == 0:
            command.append("--scan")
            run_command(command)
        elif choice == 1: # TCP
            threads = input(f"Enter number of threads (default {DEFAULT_THREADS}): ") or str(DEFAULT_THREADS)
            duration = input(f"Enter duration in seconds (default {DEFAULT_DURATION}): ") or str(DEFAULT_DURATION)
            command.extend(["--attack", "tcp", "--threads", threads, "--duration", duration])
            run_command(command)
        elif choice == 2: # UDP
            threads = input(f"Enter number of threads (default {DEFAULT_THREADS}): ") or str(DEFAULT_THREADS)
            duration = input(f"Enter duration in seconds (default {DEFAULT_DURATION}): ") or str(DEFAULT_DURATION)
            command.extend(["--attack", "udp", "--threads", threads, "--duration", duration])
            run_command(command)
        elif choice == 3: # ICMP
            threads = input(f"Enter number of threads (default {DEFAULT_THREADS}): ") or str(DEFAULT_THREADS)
            duration = input(f"Enter duration in seconds (default {DEFAULT_DURATION}): ") or str(DEFAULT_DURATION)
            command.extend(["--attack", "icmp", "--threads", threads, "--duration", duration])
            run_command(command)
        elif choice == 5: # Telnet Brute
            command.append("--brute-telnet")
            run_command(command)
        elif choice == 6: # SSH Brute
            ssh_user_input = input("Enter SSH Username: ").strip()
            if not ssh_user_input:
                print("[X] SSH Username cannot be empty.")
                continue
            command.extend(["--brute-ssh", "--user", ssh_user_input])
            run_command(command)
        elif choice == 7: # Configuration Audit
            if not NETMIKO_AVAILABLE:
                print("[X] Cannot run audit: 'netmiko' library is not installed.")
                continue

            protocol = input("Connect using (ssh/telnet): ").strip().lower()
            device_type = ""
            current_username = None
            current_password = None
            current_enable_secret = None

            if protocol == 'ssh':
                device_type = 'cisco_ios'
                if not ssh_username: ssh_username = input("Enter Router SSH Username: ").strip()
                if not ssh_password: ssh_password = getpass.getpass("Enter Router SSH Password: ")
                # Enable secret might be the same or different
                if not enable_secret_stored: enable_secret_stored = getpass.getpass("Enter Router ENABLE Secret (leave blank if none or same as password): ")
                current_username = ssh_username
                current_password = ssh_password
                current_enable_secret = enable_secret_stored if enable_secret_stored else current_password # Use login pass if enable blank

            elif protocol == 'telnet':
                device_type = 'cisco_ios_telnet'
                # Telnet might not require username for initial login
                current_username = input("Enter Router Telnet Username (leave blank if none): ").strip()
                if not telnet_password: telnet_password = getpass.getpass("Enter Router Telnet Login Password: ")
                # Ask for enable password specifically
                if not enable_secret_stored: enable_secret_stored = getpass.getpass("Enter Router ENABLE Password/Secret: ")
                current_password = telnet_password
                current_enable_secret = enable_secret_stored
                # Handle blank username case - Netmiko might accept ''
                # if not current_username: current_username = None

            else:
                print("[X] Invalid protocol. Please enter 'ssh' or 'telnet'.")
                continue

            if not current_password or not current_enable_secret: # Need both login and enable pass/secret
                 print("[X] Login Password and Enable Password/Secret are required for audit.")
                 # Clear stored creds
                 ssh_username = None
                 ssh_password = None
                 telnet_password = None
                 enable_secret_stored = None
                 continue

            check_config_features(target_ip, current_username, current_password, device_type, current_enable_secret)

        elif choice == 9:
            print("[i] Exiting controller.")
            break
        else:
            print("[X] Invalid choice. Please try again.")

