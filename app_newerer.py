#!/usr/bin/env python3

import subprocess
import shlex
import sys
import os
import getpass
import re
import json
import ipaddress
from functools import wraps
from datetime import datetime, timedelta
from flask import Flask, request, jsonify, render_template, send_file, send_from_directory, redirect, abort
from flask_cors import CORS

try:
    from dotenv import load_dotenv
    DOTENV_AVAILABLE = True
except ImportError:
    DOTENV_AVAILABLE = False

try:
    import psycopg2
    from psycopg2.extras import RealDictCursor
    PSYCOPG2_AVAILABLE = True
except ImportError:
    PSYCOPG2_AVAILABLE = False

try:
    from passlib.hash import argon2
    PASSLIB_AVAILABLE = True
except ImportError:
    PASSLIB_AVAILABLE = False

# --- Import netmiko ---
try:
    from netmiko import ConnectHandler
    from netmiko.exceptions import NetmikoTimeoutException, NetmikoAuthenticationException
    NETMIKO_AVAILABLE = True
except ImportError:
    NETMIKO_AVAILABLE = False
    # Mock class if netmiko is not found
    class ConnectHandler:
        def __init__(self, **kwargs):
            raise ImportError("Netmiko library is not installed.")
    class NetmikoTimeoutException(Exception): pass
    class NetmikoAuthenticationException(Exception): pass

# --- Import Report Generator ---
try:
    from report_generator import NetSecReportGenerator
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
    from reportlab.lib.enums import TA_LEFT, TA_CENTER
    from reportlab.lib.units import inch
    REPORT_GEN_AVAILABLE = True
except ImportError:
    REPORT_GEN_AVAILABLE = False
    print("[WARNING] ReportLab not installed. PDF generation will be disabled.", file=sys.stderr)

# --- Configuration ---
SCANNER_CLI_PATH = "./scanner_cli"  # Path to your compiled C executable
PASSWORD_FILE = "passwords.txt"    # Path to password file
SESSION_LOG_DIR = "./session_logs"  # Directory for session log files
API_INTEGRATION_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "API_Integration.py")
API_INTEGRATION_TIMEOUT = 120

app = Flask(__name__, template_folder='.')
# Enable CORS — restrict to localhost only (local-only app)
CORS(app, origins=['http://localhost:5000', 'http://127.0.0.1:5000'])

if DOTENV_AVAILABLE:
    load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL", "")
APP_SECRET_KEY = os.getenv("APP_SECRET_KEY", "dev-only-change-me")
app.config['SECRET_KEY'] = APP_SECRET_KEY

AUTH_READY = PSYCOPG2_AVAILABLE and PASSLIB_AVAILABLE and bool(DATABASE_URL)

MAX_LOGIN_ATTEMPTS = 3
LOGIN_LOCK_MINUTES = 15

# very simple in-memory token storage for phase-1 auth
AUTH_TOKENS = {}

# Create session log directory
os.makedirs(SESSION_LOG_DIR, exist_ok=True)

# Global session tracking
current_session_id = None
current_session_log = []

# Initialize report generator if available
if REPORT_GEN_AVAILABLE:
    report_gen = NetSecReportGenerator(output_dir="./reports")
else:
    report_gen = None

# --- Helper: Check Requirements ---
def check_requirements():
    """Checks for C executable and password file."""
    if not os.path.exists(SCANNER_CLI_PATH) or not os.access(SCANNER_CLI_PATH, os.X_OK):
        print(f"[FATAL] C executable not found or not executable at '{SCANNER_CLI_PATH}'", file=sys.stderr)
        print("    Compile it: gcc -o scanner_cli netsec_cli.c -lpthread -lssh", file=sys.stderr)
        print("    Make it executable: chmod +x scanner_cli", file=sys.stderr)
        return False
    if not os.path.exists(PASSWORD_FILE):
        print(f"[WARNING] Password file '{PASSWORD_FILE}' not found.", file=sys.stderr)
        print("    Brute-force attacks will fail unless you create it.", file=sys.stderr)
    if not NETMIKO_AVAILABLE:
        print("[FATAL] 'netmiko' library not found.", file=sys.stderr)
        print("    Configuration Audit will fail. Install it: sudo apt install python3-netmiko", file=sys.stderr)
        return False
    if not PSYCOPG2_AVAILABLE:
        print("[WARNING] 'psycopg2' not installed. Auth API will be disabled.", file=sys.stderr)
    if not PASSLIB_AVAILABLE:
        print("[WARNING] 'passlib' not installed. Auth API will be disabled.", file=sys.stderr)
    if not DOTENV_AVAILABLE:
        print("[WARNING] 'python-dotenv' not installed. .env file will not be loaded automatically.", file=sys.stderr)
    if not DATABASE_URL:
        print("[WARNING] DATABASE_URL is not set. Auth API will be disabled.", file=sys.stderr)
    return True

def extract_version_string(output_text):
    text = output_text or ""
    patterns = [
        r'(?im)^\s*Version[:\s]+([^\r\n]+)',
        r'(?i)\bCisco IOS Software.*?Version\s+([^,\s]+)',
        r'(?i)\bFortiGate.*?\bVersion[:\s]+([^\r\n]+)',
    ]

    for pattern in patterns:
        match = re.search(pattern, text)
        if match:
            return match.group(1).strip()

    for line in text.splitlines():
        if 'version' in line.lower():
            return line.strip()

    return ""

def extract_device_name(output_text):
    text = output_text or ""
    lines = [line.strip() for line in text.splitlines() if line.strip()]

    for line in lines:
        if re.search(r'(?i)\bversion\b', line) and re.search(r'(?i)\b(cisco|fortigate|fortinet)\b', line):
            return re.sub(r'(?i)\s*,?\s*version\s+.*$', '', line).strip().rstrip(',')

    for line in lines:
        if re.search(r'(?i)\b(cisco|fortigate|fortinet)\b', line):
            return line

    return ""

def get_db_connection():
    if not AUTH_READY:
        return None
    return psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor)

def init_auth_tables():
    if not AUTH_READY:
        return False
    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS users (
                        id SERIAL PRIMARY KEY,
                        username VARCHAR(50) UNIQUE NOT NULL,
                        email VARCHAR(120) UNIQUE NOT NULL,
                        password_hash TEXT NOT NULL,
                        failed_login_attempts INTEGER NOT NULL DEFAULT 0,
                        locked_until TIMESTAMP NULL,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    );
                    """
                )
                cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS failed_login_attempts INTEGER NOT NULL DEFAULT 0;")
                cur.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS locked_until TIMESTAMP NULL;")
                cur.execute("UPDATE users SET failed_login_attempts = 0 WHERE failed_login_attempts IS NULL;")
            conn.commit()
        return True
    except Exception as e:
        print(f"[WARNING] Could not initialize auth tables: {e}", file=sys.stderr)
        return False

def auth_disabled_response():
    return jsonify({
        "error": "Auth is not configured. Install psycopg2-binary, passlib[argon2], python-dotenv and set DATABASE_URL."
    }), 503

def require_auth_token(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get('Authorization', '')
        if not auth_header.startswith('Bearer '):
            return jsonify({"error": "Missing or invalid Authorization header"}), 401

        token = auth_header.replace('Bearer ', '', 1).strip()
        user_id = AUTH_TOKENS.get(token)
        if not user_id:
            return jsonify({"error": "Invalid or expired token"}), 401

        request.user_id = user_id
        return func(*args, **kwargs)

    return wrapper

# --- Helper: Run C Tool ---
def run_c_tool(command_list):
    """Executes the C program, captures, and returns its output."""
    try:
        # We add sudo here
        full_command = ["sudo"] + command_list
        print(f"[i] Running command: {' '.join(full_command)}", file=sys.stderr)
        
        # Use subprocess.run to wait for the command to finish and capture output
        result = subprocess.run(
            full_command,
            capture_output=True,
            text=True,
            timeout=600 # 2.5 minute timeout (longer than C tool's default 120s)
        )
        
        # Combine stdout and stderr for a full log
        output = result.stdout + result.stderr
        
        if result.returncode != 0:
            print(f"[!] C tool finished with error (code {result.returncode}):\n{output}", file=sys.stderr)
            # Still return output so user can see the error
        
        return output

    except subprocess.TimeoutExpired:
        print("[X] C tool command timed out!", file=sys.stderr)
        return "[X] Error: Command timed out. The flood attack may still be running."
    except Exception as e:
        print(f"[X] An error occurred running C tool: {e}", file=sys.stderr)
        return f"[X] Server error: {e}"


def run_api_integration_lookup(device_name, version, target_device_type=""):
    """
    Runs API_Integration.py as a standalone CLI helper.

    Usage comment for maintainers:
      python API_Integration.py "Cisco IOS 15.2"
    The script prints one JSON object to stdout, which we parse and forward to the frontend.
    """
    if not os.path.exists(API_INTEGRATION_PATH):
        return {
            "enabled": False,
            "error": f"API_Integration.py was not found at {API_INTEGRATION_PATH}",
        }

    lookup_terms = " ".join(part for part in [device_name, target_device_type, version] if part).strip()
    if not lookup_terms:
        return {
            "enabled": False,
            "error": "No device details were available for the threat intel lookup.",
        }

    try:
        result = subprocess.run(
            [sys.executable, API_INTEGRATION_PATH, lookup_terms],
            capture_output=True,
            text=True,
            timeout=API_INTEGRATION_TIMEOUT,
        )

        stdout = (result.stdout or "").strip()
        stderr = (result.stderr or "").strip()

        if result.returncode != 0:
            return {
                "enabled": False,
                "query": lookup_terms,
                "error": stderr or stdout or f"API_Integration.py exited with code {result.returncode}",
            }

        try:
            payload = json.loads(stdout) if stdout else {}
        except json.JSONDecodeError:
            return {
                "enabled": False,
                "query": lookup_terms,
                "error": stdout or stderr or "API_Integration.py did not return valid JSON output.",
            }

        if isinstance(payload, dict):
            payload.setdefault("enabled", True)
            payload.setdefault("query", lookup_terms)
            if stderr:
                payload.setdefault("stderr", stderr)
            return payload

        return {
            "enabled": False,
            "query": lookup_terms,
            "error": "API_Integration.py returned an unexpected payload.",
        }
    except subprocess.TimeoutExpired:
        return {
            "enabled": False,
            "query": lookup_terms,
            "error": "Threat intelligence lookup timed out.",
        }
    except Exception as exc:
        return {
            "enabled": False,
            "query": lookup_terms,
            "error": str(exc),
        }

# --- Helper: Run Audit Logic ---
# def _run_audit_logic(target_ip, username, password, device_type, enable_secret=""):
#     """
#     Connects via Netmiko and performs config checks.
#     Returns (log_list, summary_list)
#     """
#     print(f"[i] Running audit on {target_ip}...", file=sys.stderr) # Username might be empty
#     router = {
#         'device_type': device_type,
#         'host':   target_ip,
#         'username': username, # Pass username even if empty for SSH/potential future needs
#         'password': password,
#         'secret': enable_secret,
#         'session_log': 'netmiko_session.log'
#     }
#     # Netmiko handles empty username correctly for Telnet if device_type is cisco_ios_telnet
#     # No need to pop username explicitly here

#     log = []
#     summary = {}
#     net_connect = None

#     try:
#         log.append(f"Attempting connection to {target_ip} via {device_type}...")
#         net_connect = ConnectHandler(**router)
#         log.append("[+] Successfully connected.")
        
#         prompt = net_connect.base_prompt
#         # Check if already in enable mode (prompt ends with #)
#         if not prompt.strip().endswith('#'):
#             log.append("[i] Entering enable mode...")
#             net_connect.enable() # This uses the 'secret' provided
#             log.append("[+] Entered enable mode.")
#             prompt = net_connect.base_prompt # Update prompt to enable prompt (e.g., R1#)
#         else:
#             log.append("[i] Already in enable mode.")

#         # Use the detected prompt for expect_string
#         prompt_regex = re.escape(prompt.strip()) # Escape special chars in prompt

#         # --- Run Checks ---
#         # (Using expect_string=prompt_regex ensures commands complete)
#         cmd_timeout = 30.0 # Increase timeout for show commands

#         # 1. VTY Access Class
#         log.append("Checking VTY Access Control...")
#         output_vty = net_connect.send_command('show running-config | section line vty', expect_string=prompt_regex, read_timeout=cmd_timeout)
#         if 'access-class' in output_vty:
#             summary['vty_acl'] = "[PASS] VTY lines have an access-class applied."
#         else:
#             summary['vty_acl'] = "[FAIL] VTY lines are missing an access-class!"

#         # 2. Minimum Password Length
#         log.append("Checking Password Policy...")
#         output_pass = net_connect.send_command('show running-config | include security passwords min-length', expect_string=prompt_regex, read_timeout=cmd_timeout)
#         match = re.search(r'min-length (\d+)', output_pass)
#         min_len_threshold = 8
#         if match and int(match.group(1)) >= min_len_threshold:
#              summary['min_pass_len'] = f"[PASS] Minimum password length is set ({match.group(1)} >= {min_len_threshold})."
#         elif match:
#              summary['min_pass_len'] = f"[FAIL] Minimum password length ({match.group(1)}) is too short (Required: {min_len_threshold})!"
#         else:
#              summary['min_pass_len'] = "[FAIL] Minimum password length is not configured!"

#         # 3. Remote Logging Host
#         log.append("Checking Logging Configuration...")
#         output_log = net_connect.send_command('show running-config | include logging host', expect_string=prompt_regex, read_timeout=cmd_timeout)
#         output_log_other = net_connect.send_command('show running-config | include logging monitor|logging buffered', expect_string=prompt_regex, read_timeout=cmd_timeout)
#         def _has_logging(text):
#             for line in text.splitlines():
#                 entry = line.strip().lower()
#                 if not entry or entry.startswith('no '):
#                     continue
#                 if 'logging host' in entry or 'logging monitor' in entry or 'logging buffered' in entry:
#                     return True
#             return False

#         has_logging = _has_logging(output_log) or _has_logging(output_log_other)

#         if has_logging:
#             summary['logging'] = "[PASS] Some form of logging is configured."
#             if not _has_logging(output_log):
#                  summary['logging'] += " (Warning: Remote host logging preferred)"
#         else:
#             summary['logging'] = "[FAIL] No logging configured!"

#         # 4. VTY Idle Timeout
#         log.append("Checking Idle Session Timeout...")
#         match_timeout = re.search(r'exec-timeout (\d+) (\d+)', output_vty) # Reuse VTY output
#         max_timeout_minutes = 15
#         if match_timeout:
#             minutes = int(match_timeout.group(1))
#             seconds = int(match_timeout.group(2))
#             if minutes == 0 and seconds == 0:
#                  summary['idle_timeout'] = "[FAIL] Idle timeout is disabled (0m 0s)."
#             elif minutes < max_timeout_minutes or (minutes == max_timeout_minutes and seconds == 0):
#                  summary['idle_timeout'] = f"[PASS] Idle timeout is configured ({minutes}m {seconds}s)."
#             else:
#                  summary['idle_timeout'] = f"[FAIL] Idle timeout ({minutes}m {seconds}s) is too long!"
#         else:
#             summary['idle_timeout'] = "[FAIL] Idle timeout is not configured!"

#         # 5. Secure SNMP
#         log.append("Checking SNMP Configuration...")
#         # Add delay factor for potentially slow SNMP commands
#         output_snmp_user = net_connect.send_command('show snmp user', expect_string=prompt_regex, read_timeout=cmd_timeout, delay_factor=2)
#         output_snmp_comm = net_connect.send_command('show running-config | include snmp-server community', expect_string=prompt_regex, read_timeout=cmd_timeout)
#         snmp_secure = False
#         snmp_issues = []
#         # Check if community string line exists AND has content other than whitespace
#         if output_snmp_comm and "snmp-server community" in output_snmp_comm.lower() and output_snmp_comm.strip().split("snmp-server community")[1].strip():
#             snmp_issues.append("Insecure SNMPv1/v2c community strings found!")
#         # Check if user output is not empty and contains auth keywords
#         if output_snmp_user and output_snmp_user.strip() and ('sha' in output_snmp_user.lower() or 'md5' in output_snmp_user.lower()):
#              if 'priv' in output_snmp_user.lower(): # Check for encryption
#                  snmp_secure = True
#              else:
#                  snmp_issues.append("SNMPv3 user found, but encryption (priv) is not enabled.")
#         else:
#              # Only add "no user" issue if insecure communities are also not found
#              if not (output_snmp_comm and "snmp-server community" in output_snmp_comm.lower() and output_snmp_comm.strip().split("snmp-server community")[1].strip()):
#                  snmp_issues.append("No secure SNMPv3 users (with auth) found.")

#         # Final evaluation
#         if snmp_secure and not (output_snmp_comm and "snmp-server community" in output_snmp_comm.lower() and output_snmp_comm.strip().split("snmp-server community")[1].strip()):
#              summary['snmp'] = "[PASS] Secure SNMPv3 user (authPriv) found, and no v1/v2c communities detected."
#         else:
#              if not snmp_issues: snmp_issues.append("Config does not meet secure criteria.") # Generic fallback
#              summary['snmp'] = "[FAIL] SNMP issues: " + " | ".join(snmp_issues)

#         # 6. Local Date & Time (NTP Check)
#         log.append("Checking Date/Time Configuration...")
#         output_ntp = net_connect.send_command('show running-config | include ntp server', expect_string=prompt_regex, read_timeout=cmd_timeout)
#         output_clock = net_connect.send_command('show clock detail', expect_string=prompt_regex, read_timeout=cmd_timeout)
#         if 'ntp server' in output_ntp:
#             summary['time_sync'] = f"[PASS] NTP server is configured. Current time: {output_clock.strip()}"
#         else:
#             summary['time_sync'] = f"[FAIL] NTP server is not configured! Time: {output_clock.strip()}"
        

#         #adding code for switch here 

#         # ... [Check #6 NTP code is above this] ...
#         if 'ntp server' in output_ntp:
#             summary['time_sync'] = f"[PASS] NTP server is configured. Current time: {output_clock.strip()}"
#         else:
#             summary['time_sync'] = f"[FAIL] NTP server is not configured! Time: {output_clock.strip()}"

#         # ==========================================
#         #  >>> PASTE THIS NEW BLOCK HERE <<<
#         # ==========================================
#         # 7. Switch Port Security (New)
#         log.append("Checking Switch Port Security...")
#         output_port_sec = net_connect.send_command('show port-security', expect_string=prompt_regex, read_timeout=cmd_timeout)
        
#         if "Invalid input" in output_port_sec:
#             summary['port_security'] = "[INFO] Device does not support Port Security (Likely a Router)."
#         elif "Secure Port" in output_port_sec or "MaxSecureAddr" in output_port_sec:
#              summary['port_security'] = "[PASS] Port Security is active on at least one interface."
#         else:
#              summary['port_security'] = "[FAIL] Port Security is NOT enabled on this switch."
#         # ==========================================

       
#         # ...
#         #code for switch above 

#         log.append("[+] Audit logic complete.")
#         net_connect.disconnect()
#         log.append("[+] Disconnected.")

#     except (NetmikoTimeoutException, NetmikoAuthenticationException) as e:
#         log.append(f"[X] Connection/Authentication Error: {e}")
#         summary['connection'] = f"[FAIL] Could not connect or authenticate: {e}"
#     except Exception as e:
#         # Catch other potential errors during command execution
#         log.append(f"[X] An unexpected error occurred during audit: {e}")
#         summary['connection'] = f"[FAIL] Could not complete audit: {e}"
#     finally:
#         # Ensure disconnection even if errors occurred
#         if net_connect and net_connect.is_alive():
#             try:
#                 net_connect.disconnect()
#                 log.append("[i] Session disconnected.")
#             except Exception as e:
#                 log.append(f"[!] Error during disconnect: {e}")


#     # Convert summary dict to a list of strings for the frontend
#     summary_list = [
#         summary.get('vty_acl', "[INFO] VTY ACL Check Skipped / Error"),
#         summary.get('min_pass_len', "[INFO] Min Pass Len Check Skipped / Error"),
#         summary.get('logging', "[INFO] Logging Check Skipped / Error"),
#         summary.get('idle_timeout', "[INFO] Idle Timeout Check Skipped / Error"),
#         summary.get('snmp', "[INFO] SNMP Check Skipped / Error"),
#         summary.get('time_sync', "[INFO] Time Sync Check Skipped / Error")

#         summary.get('port_security', "[INFO] Port Security Check Skipped") # switch line addede here
#     ]
#     # Add connection error to summary if it happened
#     if 'connection' in summary:
#         summary_list.append(summary['connection'])

#     return log, summary_list

def _run_audit_logic(target_ip, username, password, device_type, enable_secret=""):
    """
    Connects via Netmiko and performs config checks.
    Returns (log_list, summary_list, detected_role)
    """
    print(f"[i] Running audit on {target_ip}...", file=sys.stderr) 
    router = {
        'device_type': device_type,
        'host':   target_ip,
        'username': username, 
        'password': password,
        'secret': enable_secret,
        'session_log': 'netmiko_session.log'
    }

    log = []
    summary = {}
    net_connect = None
    detected_role = 'unknown'

    try:
        log.append(f"Attempting connection to {target_ip} via {device_type}...")
        net_connect = ConnectHandler(**router)
        log.append("[+] Successfully connected.")
        
        prompt = net_connect.base_prompt
        # Check if already in enable mode (prompt ends with #)
        if not prompt.strip().endswith('#'):
            log.append("[i] Entering enable mode...")
            net_connect.enable() 
            log.append("[+] Entered enable mode.")
            prompt = net_connect.base_prompt 
        else:
            log.append("[i] Already in enable mode.")

        # Use the detected prompt for expect_string
        prompt_regex = re.escape(prompt.strip())
        cmd_timeout = 30.0

        def run_command(command, **kwargs):
            try:
                return net_connect.send_command(
                    command,
                    expect_string=prompt_regex,
                    read_timeout=cmd_timeout,
                    **kwargs
                )
            except Exception as command_error:
                log.append(f"[!] Command failed for '{command}': {command_error}")
                return ""

        def has_positive_line(text, keywords):
            for line in text.splitlines():
                entry = line.strip().lower()
                if not entry or entry.startswith('no '):
                    continue
                if any(keyword in entry for keyword in keywords):
                    return True
            return False

        def active_config_lines(text):
            return [
                line.strip().lower()
                for line in text.splitlines()
                if line.strip() and not line.strip().startswith('!')
            ]

        def has_active_command(lines, command):
            return any(line == command or line.startswith(command + ' ') for line in lines)

        def evaluate_exec_timeout(section_name, section_text, max_minutes=15):
            if not section_text.strip() or 'invalid input' in section_text.lower():
                return None

            match_timeout = re.search(r'exec-timeout (\d+) (\d+)', section_text)
            if not match_timeout:
                return f"{section_name} missing exec-timeout"

            minutes = int(match_timeout.group(1))
            seconds = int(match_timeout.group(2))
            if minutes == 0 and seconds == 0:
                return f"{section_name} timeout disabled (0m 0s)"
            if minutes > max_minutes or (minutes == max_minutes and seconds > 0):
                return f"{section_name} timeout too long ({minutes}m {seconds}s)"
            return None

        def detect_device_role(show_version_text, running_config_text, port_security_text):
            show_version_lower = (show_version_text or '').lower()
            running_config_lower_local = (running_config_text or '').lower()
            port_security_lower = (port_security_text or '').lower()

            switch_score = 0
            router_score = 0

            if any(token in show_version_lower for token in ['catalyst', 'switch ports model', 'lan base', 'lan lite', 'ws-c']):
                switch_score += 3
            if any(token in show_version_lower for token in ['router', 'isr', 'asr', 'cisco 26', 'cisco 28', 'cisco 29', 'cisco 43']):
                router_score += 3

            if 'switchport' in running_config_lower_local or 'spanning-tree' in running_config_lower_local:
                switch_score += 2
            if re.search(r'^\s*router\s+(ospf|eigrp|rip|bgp)\b', running_config_text or '', re.MULTILINE | re.IGNORECASE):
                router_score += 2

            if port_security_lower and 'invalid input' not in port_security_lower and 'incomplete command' not in port_security_lower:
                switch_score += 1

            if switch_score > router_score:
                return 'switch'
            if router_score > switch_score:
                return 'router'
            return 'unknown'

        running_config = run_command('show running-config')
        output_version = run_command('show version')
        output_vty = run_command('show running-config | section line vty')
        output_console = run_command('show running-config | section line con 0')
        output_aux = run_command('show running-config | section line aux 0')
        output_users = run_command('show running-config | include ^username')
        output_log_remote = run_command('show running-config | include logging host')
        output_log_local = run_command('show running-config | include logging monitor|logging buffered|logging console')
        output_snmp_user = run_command('show snmp user', delay_factor=2)
        output_snmp_comm = run_command('show running-config | include snmp-server community')
        output_ntp = run_command('show running-config | include ntp server')
        output_clock = run_command('show clock detail')
        output_port_sec = run_command('show port-security')
        # Spanning Tree information (used for STP checks)
        output_spanning_tree = run_command('show spanning-tree')
        output_ssh = run_command('show ip ssh')
        output_archive = run_command('show running-config | section archive')
        output_startup = run_command('show startup-config | include ^version|^hostname')

        running_config_lower = running_config.lower()
        vty_lower = output_vty.lower()
        console_lower = output_console.lower()
        aux_lower = output_aux.lower()
        ssh_lower = output_ssh.lower()
        config_lines = active_config_lines(running_config)
        username_lines = [line.strip() for line in output_users.splitlines() if line.strip()]
        detected_role = detect_device_role(output_version, running_config, output_port_sec)
        log.append(f"[i] Device role detection: {detected_role.upper()}")

        # 1. User Authentication
        log.append("Checking User Authentication...")
        aaa_enabled = 'aaa new-model' in running_config_lower
        aaa_authentication = 'aaa authentication login' in running_config_lower
        login_uses_local_or_aaa = any(token in vty_lower for token in ['login local', 'login authentication'])
        console_uses_local = 'login local' in console_lower or 'login authentication' in console_lower
        local_users_exist = bool(username_lines)
        if (aaa_enabled and (aaa_authentication or login_uses_local_or_aaa)) or (local_users_exist and (login_uses_local_or_aaa or console_uses_local)):
            summary['user_auth'] = "[PASS] Device management authentication uses AAA and/or local user credentials."
        else:
            summary['user_auth'] = "[FAIL] Device management authentication is not using AAA or local user-based login."

        # 2. User Account Management
        log.append("Checking User Account Management...")
        secret_users = [line for line in username_lines if ' secret ' in line.lower()]
        password_users = [line for line in username_lines if ' password ' in line.lower()]
        if not username_lines:
            summary['user_accounts'] = "[FAIL] No local user accounts are configured on the device."
        elif password_users:
            summary['user_accounts'] = f"[FAIL] {len(password_users)} local user account(s) use plaintext/reversible passwords instead of secrets."
        elif secret_users:
            summary['user_accounts'] = f"[PASS] {len(secret_users)} local user account(s) are configured with secret-based credentials."
        else:
            summary['user_accounts'] = "[FAIL] Local user accounts were found, but none are configured with secure secrets."

        # 3. Access Controller
        log.append("Checking Access Controller Configuration...")
        if 'access-class' in output_vty:
            summary['access_controller'] = "[PASS] VTY lines have an access-class applied."
        else:
            summary['access_controller'] = "[FAIL] VTY lines are missing an access-class."

        # 4. Local and Remote Logging
        log.append("Checking Local and Remote Logging...")
        has_remote_logging = has_positive_line(output_log_remote, ['logging host'])
        has_local_logging = has_positive_line(output_log_local, ['logging monitor', 'logging buffered', 'logging console'])
        logging_issues = []
        if not has_local_logging:
            logging_issues.append('local logging is not configured')
        if not has_remote_logging:
            logging_issues.append('remote syslog host is not configured')
        if logging_issues:
            summary['logging'] = "[FAIL] Logging issues: " + " | ".join(logging_issues)
        else:
            summary['logging'] = "[PASS] Both local logging and remote syslog logging are configured."

        # 5. Password Management
        log.append("Checking Password Management...")
        output_pass = run_command('show running-config | include security passwords min-length')
        match = re.search(r'min-length (\d+)', output_pass)
        password_issues = []
        min_len_threshold = 8
        if not match:
            password_issues.append('minimum password length is not configured')
        elif int(match.group(1)) < min_len_threshold:
            password_issues.append(f"minimum password length is too short ({match.group(1)} < {min_len_threshold})")
        if not has_active_command(config_lines, 'service password-encryption'):
            password_issues.append('service password-encryption is not enabled')
        if not has_active_command(config_lines, 'enable secret'):
            password_issues.append('enable secret is not configured')
        if password_issues:
            summary['password_mgmt'] = "[FAIL] Password management issues: " + " | ".join(password_issues)
        else:
            summary['password_mgmt'] = "[PASS] Minimum password length, password encryption, and enable secret are configured."

        # 6. Port Security
        log.append("Checking Switch Port Security...")
        if "invalid input" in output_port_sec.lower() or not output_port_sec.strip():
            summary['port_security'] = "[INFO] Port security is not supported on this device type or platform."
        elif "secure port" in output_port_sec.lower() or "maxsecureaddr" in output_port_sec.lower():
            summary['port_security'] = "[PASS] Port security is active on at least one interface."
        else:
            summary['port_security'] = "[FAIL] Port security is not enabled on this switch."

        # 6a. Spanning Tree Protocol (STP)
        log.append("Checking Spanning Tree Protocol...")
        stp_output = (output_spanning_tree or "").strip()
        stp_lower = stp_output.lower()
        if 'invalid input' in stp_lower or not stp_output:
            summary['stp'] = "[INFO] Spanning Tree (STP) command not supported on this platform."
        elif 'spanning tree is not enabled' in stp_lower or 'spanning-tree disabled' in stp_lower:
            summary['stp'] = "[FAIL] Spanning Tree appears to be disabled on this device!"
        else:
            # Heuristic checks for common STP output markers
            if any(token in stp_lower for token in ['spanning tree enabled', 'root', 'vlan']):
                summary['stp'] = "[PASS] Spanning Tree appears to be enabled and running."
            else:
                summary['stp'] = "[WARN] Spanning Tree output present but could not conclusively verify configuration."

        # 7. Secure Management
        log.append("Checking Secure Management...")
        management_issues = []
        transport_line = next((line.strip().lower() for line in output_vty.splitlines() if 'transport input' in line.lower()), '')
        if not transport_line:
            management_issues.append('VTY transport is not restricted to SSH')
        elif 'ssh' not in transport_line or 'telnet' in transport_line:
            management_issues.append(f"VTY transport allows insecure protocols ({transport_line})")
        if 'version 2' not in ssh_lower and 'ip ssh version 2' not in running_config_lower:
            management_issues.append('SSH version 2 is not confirmed')
        if has_active_command(config_lines, 'ip http server'):
            management_issues.append('HTTP management server is enabled')
        if has_active_command(config_lines, 'ip http secure-server'):
            management_issues.append('HTTPS management server is enabled')
        if management_issues:
            summary['secure_mgmt'] = "[FAIL] Secure management issues: " + " | ".join(management_issues)
        else:
            summary['secure_mgmt'] = "[PASS] Management access is restricted to SSH and web management services are disabled."

        # 8. Idle Session Timeout
        log.append("Checking Idle Session Timeout...")
        timeout_issues = []
        for section_name, section_text in [('VTY', output_vty), ('Console', output_console), ('Aux', output_aux)]:
            timeout_issue = evaluate_exec_timeout(section_name, section_text)
            if timeout_issue:
                timeout_issues.append(timeout_issue)
        if timeout_issues:
            summary['idle_timeout'] = "[FAIL] Idle timeout issues: " + " | ".join(timeout_issues)
        else:
            summary['idle_timeout'] = "[PASS] Idle timeouts are configured appropriately on available management lines."

        # 9. Secure SNMP
        log.append("Checking SNMP Configuration...")
        snmp_secure = False
        snmp_issues = []
        if output_snmp_comm and "snmp-server community" in output_snmp_comm.lower() and output_snmp_comm.strip().split("snmp-server community")[1].strip():
            snmp_issues.append("insecure SNMPv1/v2c community strings found")
        if output_snmp_user and output_snmp_user.strip() and ('sha' in output_snmp_user.lower() or 'md5' in output_snmp_user.lower()):
            if 'priv' in output_snmp_user.lower():
                snmp_secure = True
            else:
                snmp_issues.append('SNMPv3 user found without privacy encryption')
        elif not snmp_issues:
            snmp_issues.append('no secure SNMPv3 users found')

        if snmp_secure and not any('community' in issue for issue in snmp_issues):
            summary['snmp'] = "[PASS] Secure SNMPv3 user (authPriv) found, and no v1/v2c communities detected."
        else:
            summary['snmp'] = "[FAIL] SNMP issues: " + " | ".join(snmp_issues)

        # 10. Wireless Card/WiFi
        log.append("Checking Wireless Configuration...")
        wireless_present = any(keyword in running_config_lower for keyword in ['dot11', 'ssid', 'wireless'])
        if not wireless_present:
            summary['wireless'] = "[INFO] No wireless configuration detected; this check appears not applicable on the current device."
        else:
            wireless_secure = any(keyword in running_config_lower for keyword in ['wpa', 'wpa2', 'wpa-psk', 'key-management wpa', 'dot1x'])
            if wireless_secure:
                summary['wireless'] = "[PASS] Wireless configuration is present and appears to use secure authentication."
            else:
                summary['wireless'] = "[FAIL] Wireless configuration is present but secure wireless authentication was not detected."

        # 11. Local/Remote Date and Time (NTP)
        log.append("Checking Date/Time Configuration...")
        if 'ntp server' in output_ntp.lower():
            summary['time_sync'] = f"[PASS] NTP server is configured. Current time: {output_clock.strip()}"
        else:
            summary['time_sync'] = f"[FAIL] NTP server is not configured. Time: {output_clock.strip()}"

        # 12. Route Authentication
        log.append("Checking Route Authentication...")
        routing_protocols = []
        route_auth_issues = []
        if re.search(r'^\s*router ospf\b', running_config, re.MULTILINE | re.IGNORECASE):
            routing_protocols.append('OSPF')
            ospf_authenticated = any(token in running_config_lower for token in [
                'area authentication',
                'ip ospf authentication',
                'ip ospf message-digest-key',
                'ip ospf authentication-key'
            ])
            if not ospf_authenticated:
                route_auth_issues.append('OSPF is configured without authentication')
        if re.search(r'^\s*router eigrp\b', running_config, re.MULTILINE | re.IGNORECASE):
            routing_protocols.append('EIGRP')
            eigrp_authenticated = 'ip authentication mode eigrp' in running_config_lower and 'ip authentication key-chain eigrp' in running_config_lower
            if not eigrp_authenticated:
                route_auth_issues.append('EIGRP is configured without authentication')
        if re.search(r'^\s*router rip\b', running_config, re.MULTILINE | re.IGNORECASE):
            routing_protocols.append('RIP')
            rip_authenticated = 'ip rip authentication' in running_config_lower or 'key chain' in running_config_lower
            if not rip_authenticated:
                route_auth_issues.append('RIP is configured without authentication')
        if re.search(r'^\s*router bgp\b', running_config, re.MULTILINE | re.IGNORECASE):
            routing_protocols.append('BGP')
            bgp_authenticated = bool(re.search(r'^\s*neighbor\s+\S+\s+password\b', running_config, re.MULTILINE | re.IGNORECASE))
            if not bgp_authenticated:
                route_auth_issues.append('BGP neighbors are configured without passwords')

        if not routing_protocols:
            summary['route_auth'] = "[INFO] No dynamic routing protocol configuration detected; route authentication is not applicable."
        elif route_auth_issues:
            summary['route_auth'] = "[FAIL] Route authentication issues: " + " | ".join(route_auth_issues)
        else:
            summary['route_auth'] = f"[PASS] Route authentication is configured for detected routing protocols: {', '.join(routing_protocols)}."

        # 13. Backup and Restore
        log.append("Checking Backup and Restore Configuration...")
        archive_configured = 'archive' in output_archive.lower() and 'path ' in output_archive.lower()
        startup_available = bool(output_startup.strip()) and 'invalid input' not in output_startup.lower()
        if archive_configured:
            summary['backup_restore'] = "[PASS] IOS archive configuration is present for backup/restore operations."
        elif startup_available:
            summary['backup_restore'] = "[FAIL] Startup configuration exists, but IOS archive backup/restore is not configured."
        else:
            summary['backup_restore'] = "[FAIL] Backup/restore configuration could not be verified."

        log.append("[+] Audit logic complete.")
        net_connect.disconnect()
        log.append("[+] Disconnected.")

    except (NetmikoTimeoutException, NetmikoAuthenticationException) as e:
        log.append(f"[X] Connection/Authentication Error: {e}")
        summary['connection'] = f"[FAIL] Could not connect or authenticate: {e}"
    except Exception as e:
        log.append(f"[X] An unexpected error occurred during audit: {e}")
        summary['connection'] = f"[FAIL] Could not complete audit: {e}"
    finally:
        if net_connect and net_connect.is_alive():
            try:
                net_connect.disconnect()
                log.append("[i] Session disconnected.")
            except Exception as e:
                log.append(f"[!] Error during disconnect: {e}")

    # Convert summary dict to a list of strings for the frontend
    summary_list = [
        summary.get('user_auth', "[INFO] User Authentication Check Skipped / Error"),
        summary.get('user_accounts', "[INFO] User Account Management Check Skipped / Error"),
        summary.get('access_controller', "[INFO] Access Controller Check Skipped / Error"),
        summary.get('logging', "[INFO] Logging Check Skipped / Error"),
        summary.get('password_mgmt', "[INFO] Password Management Check Skipped / Error"),
        summary.get('port_security', "[INFO] Port Security Check Skipped / Error"),
        summary.get('stp', "[INFO] Spanning Tree (STP) Check Skipped / Error"),
        summary.get('secure_mgmt', "[INFO] Secure Management Check Skipped / Error"),
        summary.get('idle_timeout', "[INFO] Idle Timeout Check Skipped / Error"),
        summary.get('snmp', "[INFO] SNMP Check Skipped / Error"),
        summary.get('wireless', "[INFO] Wireless Check Skipped / Error"),
        summary.get('time_sync', "[INFO] Time Sync Check Skipped / Error"),
        summary.get('route_auth', "[INFO] Route Authentication Check Skipped / Error"),
        summary.get('backup_restore', "[INFO] Backup and Restore Check Skipped / Error")
    ]
    
    if 'connection' in summary:
        summary_list.append(summary['connection'])

    return log, summary_list, detected_role


def _run_firewall_audit_logic(target_ip, username, password, device_type):
    """Firewall-specific audit path for App Security and Custom Rules checks."""
    print(f"[i] Running firewall audit on {target_ip}...", file=sys.stderr)

    connection = {
        'device_type': device_type,
        'host': target_ip,
        'username': username,
        'password': password,
        'session_log': 'netmiko_firewall_session.log'
    }

    log = []
    summary = {}
    net_connect = None
    detected_role = 'firewall'

    try:
        log.append(f"Attempting connection to {target_ip} via {device_type}...")
        net_connect = ConnectHandler(**connection)
        log.append("[+] Successfully connected.")

        prompt = net_connect.base_prompt
        prompt_regex = re.escape(prompt.strip()) if prompt else r'[>#]'

        def run_command(command):
            try:
                return net_connect.send_command(command, expect_string=prompt_regex, read_timeout=45.0)
            except Exception:
                try:
                    return net_connect.send_command(command, read_timeout=45.0)
                except Exception as command_error:
                    log.append(f"[!] Command failed for '{command}': {command_error}")
                    return ""

        policy_output = run_command('show firewall policy')
        policy_lower = (policy_output or '').lower()

        log.append("Checking App Security...")
        app_security_markers = [
            'application-list',
            'app-control',
            'ips-sensor',
            'av-profile',
            'webfilter-profile',
            'ssl-ssh-profile',
            'utm-status enable'
        ]
        if any(marker in policy_lower for marker in app_security_markers):
            summary['secure_mgmt'] = "[PASS] App Security controls are configured in firewall policy profiles."
        else:
            summary['secure_mgmt'] = "[FAIL] App Security controls were not detected in firewall policy configuration."

        log.append("Checking Custom based security rules...")
        has_custom_rules = bool(re.search(r'^\s*edit\s+\d+', policy_output or '', re.MULTILINE | re.IGNORECASE))
        if has_custom_rules:
            summary['access_controller'] = "[PASS] Custom policy/rule entries are present."
        else:
            summary['access_controller'] = "[FAIL] No custom firewall policy/rule entries were detected."

        log.append("[+] Firewall audit logic complete.")
        net_connect.disconnect()
        log.append("[+] Disconnected.")

    except (NetmikoTimeoutException, NetmikoAuthenticationException) as e:
        log.append(f"[X] Connection/Authentication Error: {e}")
        summary['connection'] = f"[FAIL] Could not connect or authenticate: {e}"
    except Exception as e:
        log.append(f"[X] An unexpected error occurred during firewall audit: {e}")
        summary['connection'] = f"[FAIL] Could not complete audit: {e}"
    finally:
        if net_connect and net_connect.is_alive():
            try:
                net_connect.disconnect()
                log.append("[i] Session disconnected.")
            except Exception as e:
                log.append(f"[!] Error during disconnect: {e}")

    summary_list = [
        summary.get('user_auth', "[INFO] User Authentication Check Skipped / Error"),
        summary.get('user_accounts', "[INFO] User Account Management Check Skipped / Error"),
        summary.get('access_controller', "[INFO] Access Controller Check Skipped / Error"),
        summary.get('logging', "[INFO] Logging Check Skipped / Error"),
        summary.get('password_mgmt', "[INFO] Password Management Check Skipped / Error"),
        summary.get('port_security', "[INFO] Port Security Check Skipped / Error"),
        summary.get('stp', "[INFO] Spanning Tree (STP) Check Skipped / Error"),
        summary.get('secure_mgmt', "[INFO] Secure Management Check Skipped / Error"),
        summary.get('idle_timeout', "[INFO] Idle Timeout Check Skipped / Error"),
        summary.get('snmp', "[INFO] SNMP Check Skipped / Error"),
        summary.get('wireless', "[INFO] Wireless Check Skipped / Error"),
        summary.get('time_sync', "[INFO] Time Sync Check Skipped / Error"),
        summary.get('route_auth', "[INFO] Route Authentication Check Skipped / Error"),
        summary.get('backup_restore', "[INFO] Backup and Restore Check Skipped / Error")
    ]

    if 'connection' in summary:
        summary_list.append(summary['connection'])

    return log, summary_list, detected_role

# --- Secure Configuration Remediation Helpers ---
def _apply_security_config(
    target_ip,
    username,
    password,
    device_type,
    enable_secret="",
    selected_features=None,
    feature_inputs=None,
    client_ip=""
):
    """
    Applies selected security configurations only.
    selected_features: dict like {'access_controller': True, 'snmp': False}
    feature_inputs: dict with per-feature user values
    Returns (remediation_log, results_summary)
    """
    print(f"[i] Applying selective security configurations to {target_ip}...", file=sys.stderr)

    selected_features = selected_features or {}
    feature_inputs = feature_inputs or {}

    router = {
        'device_type': device_type,
        'host': target_ip,
        'username': username,
        'password': password,
        'secret': enable_secret,
        'session_log': 'netmiko_remediation.log'
    }

    log = []
    results = {}
    net_connect = None

    def is_selected(feature_key):
        return bool(selected_features.get(feature_key, False))

    def parse_local_user_entry(entry):
        if isinstance(entry, dict):
            uname = (entry.get('username') or '').strip()
            secret = (entry.get('secret') or '').strip()
            privilege_raw = str(entry.get('privilege', '15')).strip()
            if not uname or not secret:
                return None
            try:
                privilege = int(privilege_raw) if privilege_raw else 15
            except ValueError:
                return None
            return uname, secret, privilege

        if isinstance(entry, str):
            value = entry.strip()
            if not value:
                return None
            parts = [p.strip() for p in value.split(':')] if ':' in value else [p.strip() for p in value.split()]
            if len(parts) < 2:
                return None
            uname = parts[0]
            secret = parts[1]
            privilege = 15
            if len(parts) >= 3 and parts[2]:
                try:
                    privilege = int(parts[2])
                except ValueError:
                    return None
            if not uname or not secret:
                return None
            return uname, secret, privilege

        return None

    def normalize_acl_entry(entry):
        value = (entry or '').strip()
        if not value:
            return ''

        if '/' in value:
            try:
                network = ipaddress.ip_network(value, strict=False)
                if isinstance(network, ipaddress.IPv4Network):
                    return f"{network.network_address} {network.hostmask}"
                return ''
            except ValueError:
                return ''

        try:
            ip = ipaddress.ip_address(value)
            if isinstance(ip, ipaddress.IPv4Address):
                return f"{ip} 0.0.0.0"
            return ''
        except ValueError:
            return value

    def apply_commands(feature_key, commands, success_msg, fail_msg, exit_config_mode=False):
        if not commands:
            results[feature_key] = "[SKIPPED] No commands to apply."
            return
        try:
            net_connect.send_config_set(commands, exit_config_mode=exit_config_mode)
            results[feature_key] = f"[SUCCESS] {success_msg}"
            log.append(f"[+] {success_msg}")
        except Exception as e:
            results[feature_key] = f"[FAILED] {fail_msg}: {e}"
            log.append(f"[!] {fail_msg}: {e}")

    try:
        log.append(f"[*] Connecting to {target_ip} via {device_type}...")
        net_connect = ConnectHandler(**router)
        log.append("[+] Successfully connected.")

        prompt = net_connect.base_prompt
        if not prompt.strip().endswith('#'):
            log.append("[*] Entering enable mode...")
            net_connect.enable()
            log.append("[+] Entered enable mode.")
        else:
            log.append("[i] Already in enable mode.")

        # Enter config mode once
        try:
            net_connect.config_mode()
            log.append("[+] Entered configuration mode.")
        except Exception as e:
            log.append(f"[!] Warning entering config mode: {e}")

        # User Authentication
        if is_selected('user_auth'):
            commands = [
                'aaa new-model',
                'aaa authentication login default local',
                'line vty 0 4',
                'login local',
                'exit'
            ]
            apply_commands('user_auth', commands, 'User authentication hardening applied.', 'Could not apply user authentication hardening')
        else:
            results['user_auth'] = '[SKIPPED] User Authentication skipped by user.'

        # User Account Management
        if is_selected('user_accounts'):
            local_users = feature_inputs.get('user_accounts', {}).get('localUsers', [])
            commands = []
            for user in local_users:
                parsed_user = parse_local_user_entry(user)
                if parsed_user:
                    uname, secret, privilege = parsed_user
                    commands.append(f"username {uname} privilege {privilege} secret {secret}")
            if not commands:
                results['user_accounts'] = '[SKIPPED] No valid local user entries provided.'
            else:
                apply_commands('user_accounts', commands, 'Local user accounts configured.', 'Could not configure local user accounts')
        else:
            results['user_accounts'] = '[SKIPPED] User Account Management skipped by user.'

        # Access Controller (VTY ACL)
        if is_selected('access_controller'):
            acl_entries = feature_inputs.get('access_controller', {}).get('allowNetworks', [])
            # Always include caller IP when available to reduce lockout risk
            if client_ip and ':' not in client_ip:
                caller_entry = f"{client_ip} 0.0.0.0"
                if caller_entry not in acl_entries:
                    acl_entries.append(caller_entry)

            if not acl_entries:
                results['access_controller'] = '[SKIPPED] No allowNetworks provided. Skipped to avoid lockout.'
                log.append('[!] Access controller skipped because allow list was empty.')
            else:
                commands = ['ip access-list standard VTY_ACCESS']
                for entry in acl_entries:
                    acl_value = normalize_acl_entry(entry)
                    if acl_value:
                        commands.append(f'permit {acl_value}')
                commands.extend([
                    'deny any',
                    'exit',
                    'line vty 0 4',
                    'access-class VTY_ACCESS in',
                    'exit'
                ])
                apply_commands('access_controller', commands, 'VTY access control list applied.', 'Could not apply VTY access control list')
        else:
            results['access_controller'] = '[SKIPPED] Access Controller skipped by user.'

        # Logging
        if is_selected('logging'):
            remote_host = (feature_inputs.get('logging', {}).get('remoteHost') or '').strip()
            commands = [
                'logging buffered 4096',
                'logging console critical',
                'logging monitor informational',
            ]
            if remote_host:
                commands.append(f'logging host {remote_host}')
            apply_commands('logging', commands, 'Logging configuration applied.', 'Could not configure logging')
        else:
            results['logging'] = '[SKIPPED] Logging skipped by user.'

        # Password Management
        if is_selected('password_mgmt'):
            pwd_input = feature_inputs.get('password_mgmt', {})
            min_len = int(pwd_input.get('minLength', 10))
            new_enable_secret = (pwd_input.get('enableSecret') or '').strip()
            commands = [
                f'security passwords min-length {max(min_len, 8)}',
                'service password-encryption',
            ]
            if new_enable_secret:
                commands.append(f'enable secret {new_enable_secret}')
            apply_commands('password_mgmt', commands, 'Password management configuration applied.', 'Could not configure password management')
        else:
            results['password_mgmt'] = '[SKIPPED] Password Management skipped by user.'

        # Port Security
        if is_selected('port_security'):
            ps_input = feature_inputs.get('port_security', {})
            interfaces = ps_input.get('interfaces', [])
            max_mac = int(ps_input.get('maxSecureMac', 2))
            if not interfaces:
                results['port_security'] = '[SKIPPED] No interfaces provided for port-security.'
            else:
                commands = []
                for iface in interfaces:
                    iface = (iface or '').strip()
                    if iface:
                        commands.extend([
                            f'interface {iface}',
                            'switchport mode access',
                            'switchport port-security',
                            f'switchport port-security maximum {max_mac}',
                            'switchport port-security violation restrict',
                            'switchport port-security mac-address sticky',
                            'exit'
                        ])
                apply_commands('port_security', commands, 'Port security configured on selected interfaces.', 'Could not configure port security')
        else:
            results['port_security'] = '[SKIPPED] Port Security skipped by user.'

        # Spanning Tree Protocol (STP)
        if is_selected('stp'):
            stp_input = feature_inputs.get('stp', {})
            # Allow user to request rapid-pvst or default mode; default to rapid-pvst for modern switches
            prefer_rapid = bool(stp_input.get('preferRapid', True))
            commands = []
            if prefer_rapid:
                commands.append('spanning-tree mode rapid-pvst')
            else:
                commands.append('spanning-tree mode pvst')
            apply_commands('stp', commands, 'Spanning Tree configuration applied.', 'Could not configure Spanning Tree')
        else:
            results['stp'] = '[SKIPPED] Spanning Tree (STP) skipped by user.'

        # Secure Management
        if is_selected('secure_mgmt'):
            sm_input = feature_inputs.get('secure_mgmt', {})
            enforce_ssh_only = bool(sm_input.get('enforceSshOnly', False))
            disable_http = bool(sm_input.get('disableHttpServer', True))
            confirm_telnet_lockout = bool(sm_input.get('confirmTelnetLockout', False))

            if enforce_ssh_only and device_type == 'cisco_ios_telnet' and not confirm_telnet_lockout:
                results['secure_mgmt'] = '[SKIPPED] SSH-only change blocked: confirmation missing while connected over Telnet.'
                log.append('[!] Prevented potential lockout: SSH-only was requested over Telnet without explicit confirmation.')
            else:
                commands = ['ip ssh version 2']
                if enforce_ssh_only:
                    commands.extend([
                        'line vty 0 4',
                        'transport input ssh',
                        'login local',
                        'exit'
                    ])
                if disable_http:
                    commands.extend([
                        'no ip http server',
                        'no ip http secure-server'
                    ])
                apply_commands('secure_mgmt', commands, 'Secure management configuration applied.', 'Could not configure secure management')
        else:
            results['secure_mgmt'] = '[SKIPPED] Secure Management skipped by user.'

        # Idle Timeout
        if is_selected('idle_timeout'):
            it_input = feature_inputs.get('idle_timeout', {})
            minutes = int(it_input.get('minutes', 5))
            seconds = int(it_input.get('seconds', 0))
            line_targets = it_input.get('lineTargets', ['vty', 'con', 'aux'])
            commands = []
            if 'vty' in line_targets:
                commands.extend(['line vty 0 4', f'exec-timeout {minutes} {seconds}', 'exit'])
            if 'con' in line_targets:
                commands.extend(['line con 0', f'exec-timeout {minutes} {seconds}', 'exit'])
            if 'aux' in line_targets:
                commands.extend(['line aux 0', f'exec-timeout {minutes} {seconds}', 'exit'])
            apply_commands('idle_timeout', commands, 'Idle session timeout configured.', 'Could not configure idle session timeout')
        else:
            results['idle_timeout'] = '[SKIPPED] Idle Session Timeout skipped by user.'

        # SNMP
        if is_selected('snmp'):
            snmp_input = feature_inputs.get('snmp', {})
            snmp_user = (snmp_input.get('username') or '').strip()
            auth_pass = (snmp_input.get('authPassword') or '').strip()
            priv_pass = (snmp_input.get('privPassword') or '').strip()
            if not snmp_user or not auth_pass or not priv_pass:
                results['snmp'] = '[SKIPPED] SNMPv3 user/auth/priv inputs are required.'
            else:
                commands = [
                    'no snmp-server community public ro',
                    'no snmp-server community private rw',
                    'snmp-server group SNMP_GROUP v3 auth',
                    f'snmp-server user {snmp_user} SNMP_GROUP v3 auth sha {auth_pass} priv aes 128 {priv_pass}',
                ]
                apply_commands('snmp', commands, 'SNMPv3 security configured.', 'Could not configure SNMP security')
        else:
            results['snmp'] = '[SKIPPED] Secure SNMP skipped by user.'

        # Wireless
        if is_selected('wireless'):
            wl_commands = feature_inputs.get('wireless', {}).get('commands', [])
            if not wl_commands:
                results['wireless'] = '[SKIPPED] No wireless commands provided (platform-specific).'
            else:
                apply_commands('wireless', wl_commands, 'Wireless hardening commands applied.', 'Could not apply wireless hardening')
        else:
            results['wireless'] = '[SKIPPED] Wireless hardening skipped by user.'

        # NTP/Time Sync
        if is_selected('time_sync'):
            ntp_servers = feature_inputs.get('time_sync', {}).get('servers', [])
            commands = ['ntp authenticate']
            for server in ntp_servers:
                server = (server or '').strip()
                if server:
                    commands.append(f'ntp server {server}')
            if len(commands) == 1:
                results['time_sync'] = '[SKIPPED] No NTP servers provided.'
            else:
                apply_commands('time_sync', commands, 'NTP configuration applied.', 'Could not configure NTP')
        else:
            results['time_sync'] = '[SKIPPED] NTP/Time Sync skipped by user.'

        # Route Authentication
        if is_selected('route_auth'):
            ra_commands = feature_inputs.get('route_auth', {}).get('commands', [])
            if not ra_commands:
                results['route_auth'] = '[SKIPPED] No route authentication commands provided.'
            else:
                apply_commands('route_auth', ra_commands, 'Route authentication commands applied.', 'Could not apply route authentication configuration')
        else:
            results['route_auth'] = '[SKIPPED] Route Authentication skipped by user.'

        # Backup/Restore
        if is_selected('backup_restore'):
            br_input = feature_inputs.get('backup_restore', {})
            archive_path = (br_input.get('archivePath') or '').strip()
            write_memory = False
            commands = []
            if archive_path:
                commands.extend([
                    'archive',
                    f'path {archive_path}',
                    'write-memory',
                    'exit'
                ])
            if commands:
                apply_commands('backup_restore', commands, 'Backup/restore archive configured.', 'Could not configure backup/restore')
            else:
                results['backup_restore'] = '[SKIPPED] archivePath not provided for backup/restore.'

            results['save'] = '[SKIPPED] Configuration not saved to NVRAM (revert-friendly mode).'
        else:
            results['backup_restore'] = '[SKIPPED] Backup/Restore skipped by user.'
            results['save'] = "[SKIPPED] Configuration not saved to NVRAM."

        log.append('[+] Selective hardening process completed.')

    except (NetmikoTimeoutException, NetmikoAuthenticationException) as e:
        log.append(f"[X] Connection/Authentication Error: {e}")
        results['connection'] = f"[FAILED] Could not connect or authenticate: {e}"
    except Exception as e:
        log.append(f"[X] An unexpected error occurred: {e}")
        results['error'] = f"[FAILED] Unexpected error: {e}"
    finally:
        if net_connect and net_connect.is_alive():
            try:
                net_connect.disconnect()
                log.append("[i] Session disconnected.")
            except Exception as e:
                log.append(f"[!] Error during disconnect: {e}")

    return log, results


SUMMARY_ORDER = [
    'user_auth',
    'user_accounts',
    'access_controller',
    'logging',
    'password_mgmt',
    'port_security',
    'stp',
    'secure_mgmt',
    'idle_timeout',
    'snmp',
    'wireless',
    'time_sync',
    'route_auth',
    'backup_restore'
]

ROUTER_SWITCH_FEATURES = [
    'user_auth',
    'user_accounts',
    'access_controller',
    'logging',
    'password_mgmt',
    'port_security',
    'stp',
    'secure_mgmt',
    'idle_timeout',
    'snmp',
    'wireless',
    'time_sync'
]

DEVICE_PROFILE_FEATURES = {
    'router': ROUTER_SWITCH_FEATURES + ['route_auth', 'backup_restore'],
    'switch': ROUTER_SWITCH_FEATURES,
    # Requirements.md: firewall should focus on app security and custom rules.
    'firewall': ['secure_mgmt', 'access_controller']
}

CHECK_LOG_TO_FEATURE = {
    'Checking User Authentication...': 'user_auth',
    'Checking User Account Management...': 'user_accounts',
    'Checking Access Controller Configuration...': 'access_controller',
    'Checking Custom based security rules...': 'access_controller',
    'Checking Local and Remote Logging...': 'logging',
    'Checking Password Management...': 'password_mgmt',
    'Checking Switch Port Security...': 'port_security',
    'Checking Spanning Tree Protocol...': 'stp',
    'Checking Secure Management...': 'secure_mgmt',
    'Checking App Security...': 'secure_mgmt',
    'Checking Idle Session Timeout...': 'idle_timeout',
    'Checking SNMP Configuration...': 'snmp',
    'Checking Wireless Configuration...': 'wireless',
    'Checking Date/Time Configuration...': 'time_sync',
    'Checking Route Authentication...': 'route_auth',
    'Checking Backup and Restore Configuration...': 'backup_restore'
}


def summarize_to_dict(summary_lines):
    mapped = {}
    for idx, key in enumerate(SUMMARY_ORDER):
        mapped[key] = summary_lines[idx] if idx < len(summary_lines) else "[INFO] Check output unavailable"
    return mapped


def resolve_target_profile(requested_profile, detected_role):
    requested = (requested_profile or '').strip().lower()
    if requested in DEVICE_PROFILE_FEATURES:
        return requested
    detected = (detected_role or '').strip().lower()
    if detected in ('router', 'switch'):
        return detected
    return 'router'


def get_applicable_features(profile):
    return DEVICE_PROFILE_FEATURES.get(profile, DEVICE_PROFILE_FEATURES['router'])


def filter_audit_log_lines(log_lines, applicable_features):
    allowed = set(applicable_features)
    filtered = []
    for line in log_lines or []:
        feature = CHECK_LOG_TO_FEATURE.get(line)
        if feature and feature not in allowed:
            continue
        filtered.append(line)
    return filtered

# --- Session Management Helpers ---
def get_session_id():
    """Get or create current session ID"""
    global current_session_id
    if current_session_id is None:
        current_session_id = datetime.now().strftime('%Y%m%d_%H%M%S')
    return current_session_id

def log_session_activity(test_type, target, status, output):
    """Log an activity to the current session"""
    global current_session_log
    session_id = get_session_id()
    
    activity = {
        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'test_type': test_type,
        'target': target,
        'status': status,
        'output': output
    }
    
    current_session_log.append(activity)
    
    # Save to file
    log_file = os.path.join(SESSION_LOG_DIR, f"session_{session_id}.json")
    with open(log_file, 'w') as f:
        json.dump(current_session_log, f, indent=2)
    
    return session_id

def reset_session():
    """Reset the current session"""
    global current_session_id, current_session_log
    current_session_id = None
    current_session_log = []

def generate_session_pdf(session_id):
    """Generate a PDF report from session log file"""
    if not REPORT_GEN_AVAILABLE or not report_gen:
        return None, "ReportLab not available"
    
    log_file = os.path.join(SESSION_LOG_DIR, f"session_{session_id}.json")
    if not os.path.exists(log_file):
        return None, "Session log file not found"
    
    try:
        # Read session log
        with open(log_file, 'r') as f:
            session_data = json.load(f)
        
        if not session_data:
            return None, "No activities in session log"
        
        # Create PDF
        reports_dir = report_gen.output_dir if report_gen else "./reports"
        os.makedirs(reports_dir, exist_ok=True)
        filename = f"session_report_{session_id}.pdf"
        pdf_path = os.path.join(reports_dir, filename)
        
        doc = SimpleDocTemplate(pdf_path, pagesize=A4, leftMargin=50, rightMargin=50, topMargin=50, bottomMargin=50)
        
        styles = getSampleStyleSheet()
        # Define custom styles with unique names to avoid conflicts
        Title = ParagraphStyle(
            'CustomTitle',
            parent=styles['Normal'],
            fontSize=24,
            leading=28,
            spaceAfter=12,
            alignment=TA_CENTER,
            textColor=colors.HexColor('#1f2937'),
            fontName='Helvetica-Bold'
        )
        Heading1 = ParagraphStyle(
            'CustomHeading1',
            parent=styles['Normal'],
            fontSize=16,
            leading=20,
            spaceAfter=12,
            spaceBefore=12,
            textColor=colors.HexColor('#374151'),
            fontName='Helvetica-Bold'
        )
        Heading2 = ParagraphStyle(
            'CustomHeading2',
            parent=styles['Normal'],
            fontSize=14,
            leading=18,
            spaceAfter=8,
            spaceBefore=8,
            textColor=colors.HexColor('#4b5563'),
            fontName='Helvetica-Bold'
        )
        BodyText = ParagraphStyle(
            'CustomBodyText',
            parent=styles['Normal'],
            fontSize=10,
            leading=14,
            spaceAfter=6,
            textColor=colors.HexColor('#1f2937')
        )
        Code = ParagraphStyle(
            'CustomCode',
            parent=styles['Normal'],
            fontName='Courier',
            fontSize=8,
            leading=10,
            spaceAfter=4,
            textColor=colors.HexColor('#1f2937'),
            leftIndent=20
        )
        
        story = []
        
        # Title Page
        story.append(Spacer(1, 1*inch))
        story.append(Paragraph("NetSec Security Assessment Report", Title))
        story.append(Spacer(1, 0.3*inch))
        story.append(Paragraph(f"Session ID: {session_id}", BodyText))
        story.append(Paragraph(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", BodyText))
        story.append(Paragraph(f"Total Tests Conducted: {len(session_data)}", BodyText))
        story.append(Spacer(1, 0.5*inch))
        
        # Executive Summary
        story.append(Paragraph("Executive Summary", Heading1))
        test_counts = {}
        for activity in session_data:
            test_type = activity.get('test_type', 'Unknown')
            test_counts[test_type] = test_counts.get(test_type, 0) + 1
        
        summary_data = [['Test Type', 'Count']]
        for test_type, count in sorted(test_counts.items()):
            summary_data.append([test_type, str(count)])
        
        summary_table = Table(summary_data, colWidths=[3*inch, 1.5*inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#3b82f6')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#f3f4f6')),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#d1d5db')),
            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 1), (-1, -1), 10),
            ('TOPPADDING', (0, 1), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 1), (-1, -1), 8),
        ]))
        story.append(summary_table)
        story.append(PageBreak())
        
        # Detailed Test Results
        story.append(Paragraph("Detailed Test Results", Heading1))
        story.append(Spacer(1, 0.2*inch))
        
        for idx, activity in enumerate(session_data, 1):
            # Test header
            story.append(Paragraph(f"Test {idx}: {activity.get('test_type', 'Unknown')}", Heading2))
            
            # Test details
            details_data = [
                ['Timestamp:', activity.get('timestamp', 'N/A')],
                ['Target:', activity.get('target', 'N/A')],
                ['Status:', activity.get('status', 'N/A')]
            ]
            
            details_table = Table(details_data, colWidths=[1.2*inch, 4*inch])
            details_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#e5e7eb')),
                ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                ('FONTNAME', (1, 0), (1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#9ca3af')),
                ('TOPPADDING', (0, 0), (-1, -1), 6),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                ('LEFTPADDING', (0, 0), (-1, -1), 8),
            ]))
            story.append(details_table)
            story.append(Spacer(1, 0.1*inch))
            
            # Output section
            story.append(Paragraph("Output:", BodyText))
            output_text = activity.get('output', 'No output recorded')
            
            # Clean and format output
            output_lines = output_text.replace('\r', '').split('\n')
            for line in output_lines[:100]:  # Limit to first 100 lines per test
                if line.strip():
                    safe_line = line.replace('<', '&lt;').replace('>', '&gt;').replace('&', '&amp;')
                    story.append(Paragraph(safe_line, Code))
            
            if len(output_lines) > 100:
                story.append(Paragraph(f"... ({len(output_lines) - 100} more lines truncated)", Code))
            
            story.append(Spacer(1, 0.2*inch))
            
            # Add page break every 3 tests to avoid crowding
            if idx % 3 == 0 and idx < len(session_data):
                story.append(PageBreak())
        
        # Build PDF
        doc.build(story)
        print(f"[+] PDF successfully created at: {pdf_path}", file=sys.stderr)
        return pdf_path, filename
        
    except Exception as e:
        error_msg = f"Error generating PDF: {str(e)}"
        print(f"[ERROR] {error_msg}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        return None, error_msg

# --- Serve frontend pages through Flask (prevents direct file:// access) ---

@app.route('/')
def serve_login_root():
    return send_file('login_new.html', mimetype='text/html')

@app.route('/login')
def serve_login():
    return send_file('login_new.html', mimetype='text/html')

@app.route('/dashboard')
def serve_dashboard():
    """Serve dashboard only if a valid auth token is provided via query param or header."""
    token = request.args.get('token') or request.headers.get('Authorization', '').replace('Bearer ', '', 1).strip()
    if not token or token not in AUTH_TOKENS:
        return redirect('/login')
    return send_file('dashboard_new.html', mimetype='text/html')


@app.route('/<path:filename>')
def serve_root_images(filename):
    """Serve root-level image assets referenced by the HTML pages."""
    allowed_ext = {'.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.ico'}
    ext = os.path.splitext(filename)[1].lower()
    if ext not in allowed_ext:
        abort(404)

    # Serve only files that exist in the app's working directory.
    if not os.path.isfile(filename):
        abort(404)
    return send_from_directory('.', filename)

# --- API Endpoints ---

@app.route('/api/auth/signup', methods=['POST'])
def api_auth_signup():
    if not AUTH_READY:
        return auth_disabled_response()

    data = request.json or {}
    username = (data.get('username') or '').strip()
    email = (data.get('email') or '').strip().lower()
    password = data.get('password') or ''

    if not username or not email or not password:
        return jsonify({"error": "username, email and password are required"}), 400

    if len(password) < 8:
        return jsonify({"error": "password must be at least 8 characters"}), 400

    password_hash = argon2.hash(password)

    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO users (username, email, password_hash, failed_login_attempts, locked_until)
                    VALUES (%s, %s, %s, 0, NULL)
                    RETURNING id, username, email, created_at
                    """,
                    (username, email, password_hash)
                )
                user = cur.fetchone()
            conn.commit()

        return jsonify({"message": "Signup successful", "user": user}), 201
    except psycopg2.errors.UniqueViolation:
        return jsonify({"error": "username or email already exists"}), 409
    except Exception as e:
        print(f"[ERROR] Signup failed: {e}", file=sys.stderr)
        return jsonify({"error": "Failed to create user"}), 500

@app.route('/api/auth/login', methods=['POST'])
def api_auth_login():
    if not AUTH_READY:
        return auth_disabled_response()

    data = request.json or {}
    email = (data.get('email') or '').strip().lower()
    password = data.get('password') or ''

    if not email or not password:
        return jsonify({"error": "email and password are required"}), 400

    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, username, email, password_hash, failed_login_attempts, locked_until
                    FROM users
                    WHERE email = %s
                    """,
                    (email,)
                )
                user = cur.fetchone()

                if not user:
                    return jsonify({"error": "Invalid credentials"}), 401

                locked_until = user.get('locked_until')
                now = datetime.utcnow()
                if locked_until and locked_until > now:
                    remaining_seconds = int((locked_until - now).total_seconds())
                    remaining_minutes = max(1, (remaining_seconds + 59) // 60)
                    return jsonify({
                        "error": f"Account locked after {MAX_LOGIN_ATTEMPTS} failed attempts. Try again in {remaining_minutes} minute(s).",
                        "locked": True,
                        "retry_after_seconds": remaining_seconds
                    }), 423

                password_valid = False
                try:
                    password_valid = argon2.verify(password, user['password_hash'])
                except Exception:
                    password_valid = False

                if not password_valid:
                    failed_attempts = int(user.get('failed_login_attempts') or 0) + 1
                    if failed_attempts >= MAX_LOGIN_ATTEMPTS:
                        locked_until = now + timedelta(minutes=LOGIN_LOCK_MINUTES)
                        cur.execute(
                            """
                            UPDATE users
                            SET failed_login_attempts = %s,
                                locked_until = %s
                            WHERE id = %s
                            """,
                            (failed_attempts, locked_until, user['id'])
                        )
                        conn.commit()
                        return jsonify({
                            "error": f"Account locked after {MAX_LOGIN_ATTEMPTS} failed attempts. Try again in {LOGIN_LOCK_MINUTES} minute(s).",
                            "locked": True,
                            "retry_after_seconds": LOGIN_LOCK_MINUTES * 60
                        }), 423

                    cur.execute(
                        """
                        UPDATE users
                        SET failed_login_attempts = %s
                        WHERE id = %s
                        """,
                        (failed_attempts, user['id'])
                    )
                    conn.commit()
                    attempts_left = MAX_LOGIN_ATTEMPTS - failed_attempts
                    return jsonify({
                        "error": f"Invalid credentials. {attempts_left} attempt(s) remaining before lockout.",
                        "attempts_left": attempts_left
                    }), 401

                cur.execute(
                    """
                    UPDATE users
                    SET failed_login_attempts = 0,
                        locked_until = NULL
                    WHERE id = %s
                    """,
                    (user['id'],)
                )
                conn.commit()

        token = os.urandom(24).hex()
        AUTH_TOKENS[token] = user['id']
        return jsonify({
            "message": "Login successful",
            "token": token,
            "user": {
                "id": user['id'],
                "username": user['username'],
                "email": user['email']
            }
        })
    except Exception as e:
        print(f"[ERROR] Login failed: {e}", file=sys.stderr)
        return jsonify({"error": "Login failed"}), 500

@app.route('/api/auth/me', methods=['GET'])
@require_auth_token
def api_auth_me():
    if not AUTH_READY:
        return auth_disabled_response()

    try:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT id, username, email, created_at
                    FROM users
                    WHERE id = %s
                    """,
                    (request.user_id,)
                )
                user = cur.fetchone()

        if not user:
            return jsonify({"error": "User not found"}), 404

        return jsonify({"user": user})
    except Exception as e:
        print(f"[ERROR] /api/auth/me failed: {e}", file=sys.stderr)
        return jsonify({"error": "Failed to fetch user"}), 500

@app.route('/api/scan', methods=['POST'])
@require_auth_token
def api_scan():
    """Port scan endpoint"""
    data = request.json
    target_ip = data.get('targetIP')
    if not target_ip:
        return jsonify({"error": "Target IP is required"}), 400
    
    command = [SCANNER_CLI_PATH, "--target", target_ip, "--scan"]
    output = run_c_tool(command)
    
    # Log to session
    status = "Completed" if "error" not in output.lower() else "Failed"
    session_id = log_session_activity("Port Scan", target_ip, status, output)
    
    return jsonify({"output": output, "session_id": session_id})

@app.route('/api/attack', methods=['POST'])
@require_auth_token
def api_attack():
    """Flood attack endpoint"""
    data = request.json
    target_ip = data.get('targetIP')
    attack_type = data.get('attackType')
    threads = data.get('threads', 50)
    duration = data.get('duration', 15)
    
    if not target_ip or not attack_type:
        return jsonify({"error": "Target IP and Attack Type are required"}), 400
        
    command = [
        SCANNER_CLI_PATH, 
        "--target", target_ip, 
        "--attack", attack_type,
        "--threads", str(threads),
        "--duration", str(duration)
    ]
    
    output = run_c_tool(command)
    
    # Log to session
    status = "Completed" if "error" not in output.lower() else "Failed"
    session_id = log_session_activity(f"Flood Attack ({attack_type})", target_ip, status, output)
    
    return jsonify({"output": output, "session_id": session_id})

@app.route('/api/brute', methods=['POST'])
@require_auth_token
def api_brute():
    """Brute-force attack endpoint"""
    data = request.json
    target_ip = data.get('targetIP')
    attack_type = data.get('attackType')
    
    if not target_ip or not attack_type:
        return jsonify({"error": "Target IP and Attack Type are required"}), 400

    command = [SCANNER_CLI_PATH, "--target", target_ip]
    if attack_type == 'telnet':
        command.append("--brute-telnet")
    elif attack_type == 'ssh':
        username = data.get('username')
        if not username:
            return jsonify({"error": "Username is required for SSH brute-force"}), 400
        command.extend(["--brute-ssh", "--user", username])
    else:
        return jsonify({"error": "Invalid brute-force type"}), 400
        
    output = run_c_tool(command)
    
    # Log to session
    status = "Completed" if "error" not in output.lower() else "Failed"
    session_id = log_session_activity(f"Brute Force ({attack_type})", target_ip, status, output)
    
    return jsonify({"output": output, "session_id": session_id})

@app.route('/api/audit', methods=['POST'])
@require_auth_token
def api_audit():
    """Configuration audit endpoint with PDF report generation"""
    if not NETMIKO_AVAILABLE:
        return jsonify({"error": "Netmiko library not installed on server"}), 500
        
    data = request.json
    target_ip = data.get('targetIP')
    protocol = data.get('protocol', 'ssh')
    target_device_type = (data.get('targetDeviceType') or '').strip().lower()
    username = data.get('username', '')
    password = data.get('password', '')
    enable_secret = data.get('enableSecret', '')

    # --- VALIDATION ---
    if not target_ip or not password:
        return jsonify({"error": "Target IP and Login Password are required"}), 400

    if target_device_type == 'firewall':
        protocol = 'telnet'

    if target_device_type != 'firewall' and not enable_secret:
        return jsonify({"error": "Enable Secret is required for router/switch audit"}), 400
    
    # Require username ONLY if protocol is SSH
    if protocol == 'ssh' and not username:
        return jsonify({"error": "Username is required for SSH audit"}), 400

    device_type = 'cisco_ios' if protocol == 'ssh' else 'cisco_ios_telnet'

    if target_device_type == 'firewall':
        log, summary, detected_role = _run_firewall_audit_logic(target_ip, username, password, device_type)
        effective_profile = 'firewall'
    else:
        log, summary, detected_role = _run_audit_logic(target_ip, username, password, device_type, enable_secret)
        effective_profile = resolve_target_profile(target_device_type, detected_role)

    summary_map = summarize_to_dict(summary)
    applicable_features = get_applicable_features(effective_profile)
    filtered_summary = [summary_map[key] for key in applicable_features if key in summary_map]
    filtered_log = filter_audit_log_lines(log, applicable_features)
    
    # Log to session
    output = "\n".join(filtered_log) + "\n\nSummary:\n" + "\n".join(filtered_summary)
    status = "Completed" if all("[FAIL]" not in s for s in filtered_summary) else "Issues Found"
    session_id = log_session_activity(f"Configuration Audit ({protocol})", target_ip, status, output)
    
    return jsonify({
        "log": filtered_log,
        "summary": filtered_summary,
        "session_id": session_id,
        "deviceRole": detected_role,
        "targetDeviceType": effective_profile
    })

@app.route('/api/version-check', methods=['POST'])
@require_auth_token
def api_version_check():
    if not NETMIKO_AVAILABLE:
        return jsonify({"error": "Netmiko library not installed on server"}), 500

    data = request.json or {}
    target_ip = data.get('targetIP')
    protocol = (data.get('protocol', 'ssh') or 'ssh').strip().lower()
    target_device_type = (data.get('targetDeviceType') or 'router').strip().lower()
    username = data.get('username', '')
    password = data.get('password', '')
    include_threat_intel = bool(data.get('includeThreatIntel', False))

    if not target_ip or not password:
        return jsonify({"error": "Target IP and Login Password are required"}), 400

    if protocol == 'ssh' and not username:
        return jsonify({"error": "Username is required for SSH version check"}), 400

    if target_device_type == 'firewall':
        device_type = 'fortinet' if protocol == 'ssh' else 'cisco_ios_telnet'
    else:
        device_type = 'cisco_ios' if protocol == 'ssh' else 'cisco_ios_telnet'

    version_command = 'get system status' if target_device_type == 'firewall' else 'show version'
    command_output = ''

    try:
        net_connect = ConnectHandler(
            device_type=device_type,
            host=target_ip,
            username=username,
            password=password,
        )
        try:
            command_output = net_connect.send_command(version_command, read_timeout=45.0)
        finally:
            try:
                net_connect.disconnect()
            except Exception:
                pass
    except (NetmikoTimeoutException, NetmikoAuthenticationException) as exc:
        return jsonify({"error": "Could not connect or authenticate", "details": str(exc)}), 502
    except Exception as exc:
        return jsonify({"error": "Version check failed", "details": str(exc)}), 500

    version = extract_version_string(command_output)
    device_name = extract_device_name(command_output)
    return jsonify({
        "version": version or None,
        "deviceName": device_name or None,
        "targetDeviceType": target_device_type or 'router',
        "deviceType": device_type,
        "threatIntel": run_api_integration_lookup(device_name or target_device_type, version or "", target_device_type) if include_threat_intel else None,
    })

@app.route('/api/apply-secure-config', methods=['POST'])
@require_auth_token
def api_apply_secure_config():
    """
    Two-step hardening flow.
    1) action=plan (default): run audit, identify gaps, return per-feature input requirements.
    2) action=apply: apply only user-selected features with provided inputs.
    """
    if not NETMIKO_AVAILABLE:
        return jsonify({"error": "Netmiko library not installed on server"}), 500

    data = request.json or {}
    action = (data.get('action') or 'plan').strip().lower()
    target_ip = data.get('targetIP')
    protocol = data.get('protocol', 'ssh')
    target_device_type = (data.get('targetDeviceType') or '').strip().lower()
    username = data.get('username', '')
    password = data.get('password', '')
    enable_secret = data.get('enableSecret', '')

    # --- VALIDATION ---
    if not target_ip or not password:
        return jsonify({"error": "Target IP and Login Password are required"}), 400

    if target_device_type == 'firewall':
        protocol = 'telnet'

    if target_device_type != 'firewall' and not enable_secret:
        return jsonify({"error": "Enable Secret is required for router/switch hardening"}), 400
    
    if protocol == 'ssh' and not username:
        return jsonify({"error": "Username is required for SSH configuration"}), 400

    device_type = 'cisco_ios' if protocol == 'ssh' else 'cisco_ios_telnet'

    # Least dependent controls first; dependent controls later.
    feature_order = [
        'password_mgmt',
        'logging',
        'idle_timeout',
        'time_sync',
        'backup_restore',
        'user_accounts',
        'user_auth',
        'secure_mgmt',
        'access_controller',
        'stp',
        'snmp',
        'route_auth',
        'port_security',
        'wireless'
    ]

    feature_dependencies = {
        'user_auth': ['user_accounts'],
        'secure_mgmt': ['user_auth', 'user_accounts'],
        'access_controller': ['secure_mgmt']
    }
    feature_labels = {
        'user_auth': 'User Authentication',
        'user_accounts': 'User Account Management',
        'access_controller': 'Access Controller',
        'logging': 'Local and Remote Logging',
        'password_mgmt': 'Password Management',
        'port_security': 'Port Security',
        'stp': 'Spanning Tree Protocol (STP)',
        'secure_mgmt': 'Secure Management',
        'idle_timeout': 'Idle Session Timeout',
        'snmp': 'Secure SNMP',
        'wireless': 'Wireless Card/Wifi',
        'time_sync': 'Local/Remote Date and Time (NTP)',
        'route_auth': 'Route Authentication',
        'backup_restore': 'Backup and Restore'
    }

    def build_prompt_for_feature(feature_key, finding, profile):
        profile_label_overrides = {
            'firewall': {
                'secure_mgmt': 'App Security',
                'access_controller': 'Custom based security (Rules can be defined)'
            }
        }
        effective_label = profile_label_overrides.get(profile, {}).get(feature_key, feature_labels.get(feature_key, feature_key))

        base = {
            'feature': feature_key,
            'label': effective_label,
            'finding': finding,
            'defaultAction': 'skip',
            'allowedActions': ['apply', 'skip'],
            'dependsOn': feature_dependencies.get(feature_key, [])
        }

        if feature_key == 'user_auth':
            base['inputs'] = [
                {'name': 'applyAaa', 'type': 'boolean', 'required': False, 'default': True, 'help': 'Enable AAA with local login'}
            ]
        elif feature_key == 'user_accounts':
            base['inputs'] = [
                {'name': 'localUsers', 'type': 'array', 'required': True, 'help': 'Entries like "username:secret" or "username:secret:privilege"'}
            ]
        elif feature_key == 'access_controller':
            base['inputs'] = [
                {'name': 'allowNetworks', 'type': 'array', 'required': True, 'help': 'Entries like "10.0.0.0 0.0.0.255"'},
            ]
            base['warning'] = 'Incorrect ACL entries can lock out management access.'
        elif feature_key == 'logging':
            base['inputs'] = [
                {'name': 'remoteHost', 'type': 'string', 'required': False, 'help': 'Remote syslog host IP or hostname'}
            ]
        elif feature_key == 'password_mgmt':
            base['inputs'] = [
                {'name': 'minLength', 'type': 'number', 'required': True, 'default': 10, 'help': 'Minimum password length, at least 8'},
                {'name': 'enableSecret', 'type': 'string', 'required': False, 'help': 'New enable secret (recommended)'}
            ]
        elif feature_key == 'port_security':
            base['inputs'] = [
                {'name': 'interfaces', 'type': 'array', 'required': True, 'help': 'Interface list, e.g. FastEthernet0/1'},
                {'name': 'maxSecureMac', 'type': 'number', 'required': False, 'default': 2}
            ]
        elif feature_key == 'secure_mgmt':
            base['inputs'] = [
                {'name': 'enforceSshOnly', 'type': 'boolean', 'required': False, 'default': False},
                {'name': 'disableHttpServer', 'type': 'boolean', 'required': False, 'default': True},
                {'name': 'confirmTelnetLockout', 'type': 'boolean', 'required': False, 'default': False, 'help': 'Required if connected via Telnet and enforcing SSH-only'}
            ]
            base['warning'] = 'Enforcing SSH-only can terminate future Telnet access.'
        elif feature_key == 'idle_timeout':
            base['inputs'] = [
                {'name': 'minutes', 'type': 'number', 'required': True, 'default': 5},
                {'name': 'seconds', 'type': 'number', 'required': False, 'default': 0},
                {'name': 'lineTargets', 'type': 'array', 'required': False, 'default': ['vty', 'con', 'aux']}
            ]
        elif feature_key == 'snmp':
            base['inputs'] = [
                {'name': 'username', 'type': 'string', 'required': True},
                {'name': 'authPassword', 'type': 'string', 'required': True},
                {'name': 'privPassword', 'type': 'string', 'required': True}
            ]
        elif feature_key == 'wireless':
            base['inputs'] = [
                {'name': 'commands', 'type': 'array', 'required': True, 'help': 'Platform-specific wireless hardening commands'}
            ]
        elif feature_key == 'time_sync':
            base['inputs'] = [
                {'name': 'servers', 'type': 'array', 'required': True, 'help': 'NTP servers list'}
            ]
        elif feature_key == 'route_auth':
            base['inputs'] = [
                {'name': 'commands', 'type': 'array', 'required': True, 'help': 'Routing authentication commands for your protocol(s)'}
            ]
        elif feature_key == 'backup_restore':
            base['inputs'] = [
                {'name': 'archivePath', 'type': 'string', 'required': True, 'help': 'Archive path, e.g. flash:/archive-$h-$t'},
                {'name': 'writeMemory', 'type': 'boolean', 'required': False, 'default': False}
            ]

        return base

    try:
        # Always run audit first for plan mode
        if action == 'plan':
            if target_device_type == 'firewall':
                audit_log, audit_summary, detected_role = _run_firewall_audit_logic(target_ip, username, password, device_type)
                effective_profile = 'firewall'
            else:
                audit_log, audit_summary, detected_role = _run_audit_logic(target_ip, username, password, device_type, enable_secret)
                effective_profile = resolve_target_profile(target_device_type, detected_role)

            mapped = summarize_to_dict(audit_summary)
            applicable_features = get_applicable_features(effective_profile)

            pending = []
            for feature_key in feature_order:
                if feature_key not in applicable_features:
                    continue
                finding = mapped.get(feature_key, '[INFO] No finding')
                if finding.startswith('[FAIL]') or finding.startswith('[INFO]'):
                    pending.append(build_prompt_for_feature(feature_key, finding, effective_profile))

            filtered_summary = {key: mapped.get(key, '[INFO] No finding') for key in applicable_features}
            filtered_log = filter_audit_log_lines(audit_log, applicable_features)

            response = {
                'action': 'plan',
                'targetIP': target_ip,
                'protocol': protocol,
                'deviceRole': detected_role,
                'targetDeviceType': effective_profile,
                'auditLog': filtered_log,
                'auditSummary': filtered_summary,
                'pendingFeatures': pending,
                'instructions': 'Review pendingFeatures and submit action=apply with selections and featureInputs.'
            }
            return jsonify(response)

        if action != 'apply':
            return jsonify({"error": "Invalid action. Use 'plan' or 'apply'."}), 400

        selections = data.get('selections') or {}
        feature_inputs = data.get('featureInputs') or {}

        # Dependency enforcement safety net (prevents API bypass of UI rules).
        if target_device_type == 'firewall':
            _, current_summary, detected_role = _run_firewall_audit_logic(target_ip, username, password, device_type)
            effective_profile = 'firewall'
        else:
            _, current_summary, detected_role = _run_audit_logic(target_ip, username, password, device_type, enable_secret)
            effective_profile = resolve_target_profile(target_device_type, detected_role)

        current_mapped = summarize_to_dict(current_summary)
        applicable_features = get_applicable_features(effective_profile)
        applicable_set = set(applicable_features)

        selections = {
            key: bool(value)
            for key, value in selections.items()
            if key in applicable_set
        }
        for key in applicable_features:
            selections.setdefault(key, False)
        feature_inputs = {
            key: value
            for key, value in feature_inputs.items()
            if key in applicable_set
        }

        def is_configured(feature_key):
            finding = current_mapped.get(feature_key, '')
            return isinstance(finding, str) and finding.startswith('[PASS]')

        for feature_key, deps in feature_dependencies.items():
            if feature_key not in applicable_set:
                continue
            if not bool(selections.get(feature_key, False)):
                continue
            unmet = [dep for dep in deps if not bool(selections.get(dep, False)) and not is_configured(dep)]
            if unmet:
                unmet_labels = ', '.join(feature_labels.get(dep, dep) for dep in unmet)
                return jsonify({
                    "error": f"{feature_labels.get(feature_key, feature_key)} cannot be applied because prerequisite controls are not configured or selected: {unmet_labels}."
                }), 400

        # Policy: do not persist startup config from this workflow.
        if not isinstance(feature_inputs.get('backup_restore'), dict):
            feature_inputs['backup_restore'] = {}
        feature_inputs['backup_restore']['writeMemory'] = False

        # Safety prechecks for lockout scenarios before applying config
        secure_mgmt_sel = bool(selections.get('secure_mgmt', False))
        secure_mgmt_input = feature_inputs.get('secure_mgmt', {})
        enforce_ssh_only = bool(secure_mgmt_input.get('enforceSshOnly', False))
        confirm_telnet_lockout = bool(secure_mgmt_input.get('confirmTelnetLockout', False))

        if secure_mgmt_sel and enforce_ssh_only and protocol == 'telnet' and not confirm_telnet_lockout:
            return jsonify({
                "error": "Potential lockout detected. Set featureInputs.secure_mgmt.confirmTelnetLockout=true to apply SSH-only while using Telnet."
            }), 400

        access_sel = bool(selections.get('access_controller', False))
        access_inputs = feature_inputs.get('access_controller', {})
        allow_networks = access_inputs.get('allowNetworks') or []
        if access_sel and not allow_networks:
            return jsonify({
                "error": "Potential lockout detected. access_controller requires featureInputs.access_controller.allowNetworks."
            }), 400

        client_ip = request.remote_addr or ''

        log, results = _apply_security_config(
            target_ip,
            username,
            password,
            device_type,
            enable_secret,
            selected_features=selections,
            feature_inputs=feature_inputs,
            client_ip=client_ip
        )

        output = "\n".join(log) + "\n\nResults:\n" + "\n".join([f"{k}: {v}" for k, v in results.items()])
        non_skipped = [v for v in results.values() if v and "[SKIPPED]" not in v]
        status = "Successfully Applied" if non_skipped and all("[SUCCESS]" in v for v in non_skipped) else "Partially Applied"
        session_id = log_session_activity(f"Apply Secure Config ({protocol})", target_ip, status, output)

        return jsonify({
            "action": "apply",
            "log": log,
            "results": results,
            "session_id": session_id,
            "status": status
        })
    except Exception as e:
        error_msg = f"Error applying secure configuration: {str(e)}"
        print(f"[ERROR] {error_msg}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        return jsonify({"error": error_msg}), 500

@app.route('/api/reports/<filename>', methods=['GET'])
@require_auth_token
def download_report(filename):
    """Download generated PDF report"""
    try:
        reports_dir = "./reports"
        if REPORT_GEN_AVAILABLE and report_gen:
            reports_dir = report_gen.output_dir
        
        file_path = os.path.join(reports_dir, filename)
        
        if not os.path.exists(file_path):
            print(f"[ERROR] Report file not found: {file_path}", file=sys.stderr)
            return jsonify({"error": "Report file not found"}), 404
        
        print(f"[*] Downloading report: {file_path}", file=sys.stderr)
        return send_file(
            file_path,
            mimetype='application/pdf',
            as_attachment=True,
            download_name=filename
        )
    except Exception as e:
        return jsonify({"error": f"Report not found: {str(e)}"}), 404

@app.route('/api/reports/list', methods=['GET'])
@require_auth_token
def list_reports():
    """List all generated reports"""
    if not REPORT_GEN_AVAILABLE or not report_gen:
        return jsonify({"reports": []})
    
    try:
        if os.path.exists(report_gen.output_dir):
            reports = os.listdir(report_gen.output_dir)
            report_info = []
            for report in reports:
                filepath = os.path.join(report_gen.output_dir, report)
                size = os.path.getsize(filepath)
                created = os.path.getctime(filepath)
                report_info.append({
                    "filename": report,
                    "size": size,
                    "created": created
                })
            return jsonify({"reports": report_info})
        else:
            return jsonify({"reports": []})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/session-report', methods=['POST'])
@require_auth_token
def generate_session_report():
    """Generate PDF report for current session"""
    try:
        if not REPORT_GEN_AVAILABLE:
            print("[ERROR] ReportLab not available", file=sys.stderr)
            return jsonify({"error": "PDF generation not available - ReportLab not installed"}), 500
        
        session_id = get_session_id()
        
        # Check if session log exists
        log_file = os.path.join(SESSION_LOG_DIR, f"session_{session_id}.json")
        if not os.path.exists(log_file):
            return jsonify({"error": "No session log found. Please run at least one test first."}), 400
        
        print(f"[*] Generating PDF for session {session_id}", file=sys.stderr)
        pdf_path, result = generate_session_pdf(session_id)
        
        if pdf_path:
            print(f"[+] PDF generated successfully: {pdf_path}", file=sys.stderr)
            return jsonify({"report_filename": result, "session_id": session_id})
        else:
            print(f"[ERROR] PDF generation failed: {result}", file=sys.stderr)
            return jsonify({"error": result}), 500
            
    except Exception as e:
        error_msg = f"Unexpected error generating report: {str(e)}"
        print(f"[ERROR] {error_msg}", file=sys.stderr)
        import traceback
        traceback.print_exc()
        return jsonify({"error": error_msg}), 500

@app.route('/api/session-reset', methods=['POST'])
@require_auth_token
def reset_session_endpoint():
    """Reset current session to start a new one"""
    reset_session()
    new_session_id = get_session_id()
    return jsonify({"message": "Session reset", "session_id": new_session_id})

# --- Main Execution ---
if __name__ == '__main__':
    if not check_requirements():
        print("[FATAL] Required components are missing. Exiting.", file=sys.stderr)
        sys.exit(1)
        
    print("[i] Starting NetSec Backend Server...")
    print("[i] Access the frontend by opening 'index.html' in your browser.")
    if REPORT_GEN_AVAILABLE:
        print("[+] PDF Report Generation: ENABLED")
    else:
        print("[!] PDF Report Generation: DISABLED (ReportLab not installed)")

    if AUTH_READY and init_auth_tables():
        print("[+] PostgreSQL auth: ENABLED")
    else:
        print("[!] PostgreSQL auth: DISABLED (check DATABASE_URL and auth dependencies)")
    
    # Bind to localhost only — local use, not exposed to network
    app.run(host='127.0.0.1', port=5000, debug=False)
