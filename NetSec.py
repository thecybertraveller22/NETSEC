#!/usr/bin/env python3

import subprocess
import shlex
import sys
import os
import getpass
import re
import json
from datetime import datetime
from flask import Flask, request, jsonify, render_template, send_file
from flask_cors import CORS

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

app = Flask(__name__)
# Enable CORS to allow frontend to communicate
CORS(app)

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
    return True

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
            timeout=150 # 2.5 minute timeout (longer than C tool's default 120s)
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

# --- Helper: Run Audit Logic ---
def _run_audit_logic(target_ip, username, password, device_type, enable_secret=""):
    """
    Connects via Netmiko and performs config checks.
    Returns (log_list, summary_list)
    """
    print(f"[i] Running audit on {target_ip}...", file=sys.stderr) # Username might be empty
    router = {
        'device_type': device_type,
        'host':   target_ip,
        'username': username, # Pass username even if empty for SSH/potential future needs
        'password': password,
        'secret': enable_secret,
        'session_log': 'netmiko_session.log'
    }
    # Netmiko handles empty username correctly for Telnet if device_type is cisco_ios_telnet
    # No need to pop username explicitly here

    log = []
    summary = {}
    net_connect = None

    try:
        log.append(f"Attempting connection to {target_ip} via {device_type}...")
        net_connect = ConnectHandler(**router)
        log.append("[+] Successfully connected.")
        
        prompt = net_connect.base_prompt
        # Check if already in enable mode (prompt ends with #)
        if not prompt.strip().endswith('#'):
            log.append("[i] Entering enable mode...")
            net_connect.enable() # This uses the 'secret' provided
            log.append("[+] Entered enable mode.")
            prompt = net_connect.base_prompt # Update prompt to enable prompt (e.g., R1#)
        else:
            log.append("[i] Already in enable mode.")

        # Use the detected prompt for expect_string
        prompt_regex = re.escape(prompt.strip()) # Escape special chars in prompt

        # --- Run Checks ---
        # (Using expect_string=prompt_regex ensures commands complete)
        cmd_timeout = 30.0 # Increase timeout for show commands

        # 1. VTY Access Class
        log.append("Checking VTY Access Control...")
        output_vty = net_connect.send_command('show running-config | section line vty', expect_string=prompt_regex, read_timeout=cmd_timeout)
        if 'access-class' in output_vty:
            summary['vty_acl'] = "[PASS] VTY lines have an access-class applied."
        else:
            summary['vty_acl'] = "[FAIL] VTY lines are missing an access-class!"

        # 2. Minimum Password Length
        log.append("Checking Password Policy...")
        output_pass = net_connect.send_command('show running-config | include security passwords min-length', expect_string=prompt_regex, read_timeout=cmd_timeout)
        match = re.search(r'min-length (\d+)', output_pass)
        min_len_threshold = 8
        if match and int(match.group(1)) >= min_len_threshold:
             summary['min_pass_len'] = f"[PASS] Minimum password length is set ({match.group(1)} >= {min_len_threshold})."
        elif match:
             summary['min_pass_len'] = f"[FAIL] Minimum password length ({match.group(1)}) is too short (Required: {min_len_threshold})!"
        else:
             summary['min_pass_len'] = "[FAIL] Minimum password length is not configured!"

        # 3. Remote Logging Host
        log.append("Checking Logging Configuration...")
        output_log = net_connect.send_command('show running-config | include logging host', expect_string=prompt_regex, read_timeout=cmd_timeout)
        output_log_other = net_connect.send_command('show running-config | include logging monitor|logging buffered', expect_string=prompt_regex, read_timeout=cmd_timeout)
        def _has_logging(text):
            for line in text.splitlines():
                entry = line.strip().lower()
                if not entry or entry.startswith('no '):
                    continue
                if 'logging host' in entry or 'logging monitor' in entry or 'logging buffered' in entry:
                    return True
            return False

        has_logging = _has_logging(output_log) or _has_logging(output_log_other)

        if has_logging:
            summary['logging'] = "[PASS] Some form of logging is configured."
            if not _has_logging(output_log):
                 summary['logging'] += " (Warning: Remote host logging preferred)"
        else:
            summary['logging'] = "[FAIL] No logging configured!"

        # 4. VTY Idle Timeout
        log.append("Checking Idle Session Timeout...")
        match_timeout = re.search(r'exec-timeout (\d+) (\d+)', output_vty) # Reuse VTY output
        max_timeout_minutes = 15
        if match_timeout:
            minutes = int(match_timeout.group(1))
            seconds = int(match_timeout.group(2))
            if minutes == 0 and seconds == 0:
                 summary['idle_timeout'] = "[FAIL] Idle timeout is disabled (0m 0s)."
            elif minutes < max_timeout_minutes or (minutes == max_timeout_minutes and seconds == 0):
                 summary['idle_timeout'] = f"[PASS] Idle timeout is configured ({minutes}m {seconds}s)."
            else:
                 summary['idle_timeout'] = f"[FAIL] Idle timeout ({minutes}m {seconds}s) is too long!"
        else:
            summary['idle_timeout'] = "[FAIL] Idle timeout is not configured!"

        # 5. Secure SNMP
        log.append("Checking SNMP Configuration...")
        # Add delay factor for potentially slow SNMP commands
        output_snmp_user = net_connect.send_command('show snmp user', expect_string=prompt_regex, read_timeout=cmd_timeout, delay_factor=2)
        output_snmp_comm = net_connect.send_command('show running-config | include snmp-server community', expect_string=prompt_regex, read_timeout=cmd_timeout)
        snmp_secure = False
        snmp_issues = []
        # Check if community string line exists AND has content other than whitespace
        if output_snmp_comm and "snmp-server community" in output_snmp_comm.lower() and output_snmp_comm.strip().split("snmp-server community")[1].strip():
            snmp_issues.append("Insecure SNMPv1/v2c community strings found!")
        # Check if user output is not empty and contains auth keywords
        if output_snmp_user and output_snmp_user.strip() and ('sha' in output_snmp_user.lower() or 'md5' in output_snmp_user.lower()):
             if 'priv' in output_snmp_user.lower(): # Check for encryption
                 snmp_secure = True
             else:
                 snmp_issues.append("SNMPv3 user found, but encryption (priv) is not enabled.")
        else:
             # Only add "no user" issue if insecure communities are also not found
             if not (output_snmp_comm and "snmp-server community" in output_snmp_comm.lower() and output_snmp_comm.strip().split("snmp-server community")[1].strip()):
                 snmp_issues.append("No secure SNMPv3 users (with auth) found.")

        # Final evaluation
        if snmp_secure and not (output_snmp_comm and "snmp-server community" in output_snmp_comm.lower() and output_snmp_comm.strip().split("snmp-server community")[1].strip()):
             summary['snmp'] = "[PASS] Secure SNMPv3 user (authPriv) found, and no v1/v2c communities detected."
        else:
             if not snmp_issues: snmp_issues.append("Config does not meet secure criteria.") # Generic fallback
             summary['snmp'] = "[FAIL] SNMP issues: " + " | ".join(snmp_issues)

        # 6. Local Date & Time (NTP Check)
        log.append("Checking Date/Time Configuration...")
        output_ntp = net_connect.send_command('show running-config | include ntp server', expect_string=prompt_regex, read_timeout=cmd_timeout)
        output_clock = net_connect.send_command('show clock detail', expect_string=prompt_regex, read_timeout=cmd_timeout)
        if 'ntp server' in output_ntp:
            summary['time_sync'] = f"[PASS] NTP server is configured. Current time: {output_clock.strip()}"
        else:
            summary['time_sync'] = f"[FAIL] NTP server is not configured! Time: {output_clock.strip()}"
        
        log.append("[+] Audit logic complete.")
        net_connect.disconnect()
        log.append("[+] Disconnected.")

    except (NetmikoTimeoutException, NetmikoAuthenticationException) as e:
        log.append(f"[X] Connection/Authentication Error: {e}")
        summary['connection'] = f"[FAIL] Could not connect or authenticate: {e}"
    except Exception as e:
        # Catch other potential errors during command execution
        log.append(f"[X] An unexpected error occurred during audit: {e}")
        summary['connection'] = f"[FAIL] Could not complete audit: {e}"
    finally:
        # Ensure disconnection even if errors occurred
        if net_connect and net_connect.is_alive():
            try:
                net_connect.disconnect()
                log.append("[i] Session disconnected.")
            except Exception as e:
                log.append(f"[!] Error during disconnect: {e}")


    # Convert summary dict to a list of strings for the frontend
    summary_list = [
        summary.get('vty_acl', "[INFO] VTY ACL Check Skipped / Error"),
        summary.get('min_pass_len', "[INFO] Min Pass Len Check Skipped / Error"),
        summary.get('logging', "[INFO] Logging Check Skipped / Error"),
        summary.get('idle_timeout', "[INFO] Idle Timeout Check Skipped / Error"),
        summary.get('snmp', "[INFO] SNMP Check Skipped / Error"),
        summary.get('time_sync', "[INFO] Time Sync Check Skipped / Error")
    ]
    # Add connection error to summary if it happened
    if 'connection' in summary:
        summary_list.append(summary['connection'])

    return log, summary_list

# --- Secure Configuration Remediation Helpers ---
def _apply_security_config(target_ip, username, password, device_type, enable_secret="", allow_networks=None):
    """
    Applies security configurations to fix audit findings.
    Returns (remediation_log, results_summary)
    """
    print(f"[i] Applying security configurations to {target_ip}...", file=sys.stderr)
    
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

    try:
        log.append(f"[*] Connecting to {target_ip} via {device_type}...")
        net_connect = ConnectHandler(**router)
        log.append("[+] Successfully connected.")
        
        prompt = net_connect.base_prompt
        if not prompt.strip().endswith('#'):
            log.append("[*] Entering enable mode...")
            net_connect.enable()
            log.append("[+] Entered enable mode.")
            prompt = net_connect.base_prompt
        else:
            log.append("[i] Already in enable mode.")

        prompt_regex = re.escape(prompt.strip())
        cmd_timeout = 30.0

        # Enter config mode
        log.append("[*] Entering configuration mode...")
        try:
            net_connect.config_mode()
            log.append("[+] Entered configuration mode.")
        except Exception as e:
            log.append(f"[!] Warning: {e}")

        cmd_timeout = 30.0

        # 1. Configure VTY Access Control
        log.append("\n[*] Configuring VTY Access Control List...")
        try:
            acl_entries = []
            # Use provided allow list or sensible defaults
            if allow_networks:
                for entry in allow_networks:
                    if entry:
                        acl_entries.append(entry)
            else:
                # Defaults: lab mgmt + internal; keep broad but safe
                acl_entries.extend([
                    '203.0.113.0 0.0.0.255',
                    '10.0.0.0 0.0.0.255',
                ])

            commands = [
                'ip access-list standard VTY_ACCESS',
            ]
            for entry in acl_entries:
                commands.append(f"permit {entry}")
            commands.extend([
                'deny any',
                'exit',
                'line vty 0 4',
                'access-class VTY_ACCESS in',
                'exit'
            ])
            output = net_connect.send_config_set(commands)
            log.append(f"[+] VTY Access Control configured successfully.")
            results['vty_acl'] = "[SUCCESS] VTY access control list applied."
        except Exception as e:
            log.append(f"[!] Error configuring VTY ACL: {e}")
            results['vty_acl'] = "[FAILED] Could not configure VTY ACL."

        # 2. Configure Minimum Password Length
        log.append("\n[*] Configuring minimum password length policy...")
        try:
            commands = [
                'security passwords min-length 10',
            ]
            output = net_connect.send_config_set(commands, exit_config_mode=False)
            log.append("[+] Minimum password length configured to 10.")
            results['min_pass'] = "[SUCCESS] Minimum password length set to 10."
        except Exception as e:
            log.append(f"[!] Error configuring minimum password length: {e}")
            results['min_pass'] = "[FAILED] Could not configure minimum password length."

        # 3. Configure Logging
        log.append("\n[*] Configuring logging...")
        try:
            commands = [
                'logging buffered 4096',
                'logging console critical',
                'logging monitor informational',
            ]
            output = net_connect.send_config_set(commands, exit_config_mode=False)
            log.append("[+] Logging configured successfully.")
            results['logging'] = "[SUCCESS] Logging configured (buffered + console + monitor)."
        except Exception as e:
            log.append(f"[!] Error configuring logging: {e}")
            results['logging'] = "[FAILED] Could not configure logging."

        # 4. Configure Idle Timeout
        log.append("\n[*] Configuring idle session timeout...")
        try:
            commands = [
                'line vty 0 4',
                'exec-timeout 5 0',
                'exit'
            ]
            output = net_connect.send_config_set(commands, exit_config_mode=False)
            log.append("[+] Idle timeout configured successfully.")
            results['idle_timeout'] = "[SUCCESS] Idle timeout set to 5 minutes."
        except Exception as e:
            log.append(f"[!] Error configuring idle timeout: {e}")
            results['idle_timeout'] = "[FAILED] Could not configure idle timeout."

        # 5. Disable insecure SNMP and configure SNMPv3
        log.append("\n[*] Configuring secure SNMP...")
        try:
            commands = [
                'no snmp-server community public ro',
                'no snmp-server community private rw',
                'snmp-server group SNMP_GROUP v3 auth',
                'snmp-server user SNMP_USER SNMP_GROUP v3 auth sha SNMPAuth123 priv aes 128 SNMPPriv123',
            ]
            output = net_connect.send_config_set(commands, exit_config_mode=False)
            log.append("[+] SNMP security configured successfully.")
            results['snmp'] = "[SUCCESS] SNMPv3 user configured with authentication and encryption."
        except Exception as e:
            log.append(f"[!] Error configuring SNMP: {e}")
            results['snmp'] = "[FAILED] Could not configure SNMP security."

        # 6. Configure NTP
        log.append("\n[*] Configuring NTP time synchronization...")
        try:
            commands = [
                'ntp server 8.8.8.8',
                'ntp server 8.8.4.4',
                'ntp authenticate',
            ]
            output = net_connect.send_config_set(commands, exit_config_mode=False)
            log.append("[+] NTP configured successfully.")
            results['ntp'] = "[SUCCESS] NTP servers configured (Google DNS)."
        except Exception as e:
            log.append(f"[!] Error configuring NTP: {e}")
            results['ntp'] = "[FAILED] Could not configure NTP."

        # Exit config mode and save
        log.append("\n[*] Exiting configuration mode...")
        try:
            net_connect.exit_config_mode()
            log.append("[+] Exited configuration mode.")
        except Exception as e:
            log.append(f"[!] Warning during exit: {e}")

        # Skipping save to NVRAM by request
        log.append("[*] Skipping 'write memory' (per request - not saved to NVRAM).")
        results['save'] = "[SKIPPED] Configuration not saved to NVRAM."

        log.append("\n[+] Remediation process completed.")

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

# --- API Endpoints ---

@app.route('/api/scan', methods=['POST'])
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
def api_audit():
    """Configuration audit endpoint with PDF report generation"""
    if not NETMIKO_AVAILABLE:
        return jsonify({"error": "Netmiko library not installed on server"}), 500
        
    data = request.json
    target_ip = data.get('targetIP')
    protocol = data.get('protocol', 'ssh')
    username = data.get('username', '')
    password = data.get('password', '')
    enable_secret = data.get('enableSecret', '')

    # --- VALIDATION ---
    # Basic requirements: IP, Password, Secret
    if not target_ip or not password or not enable_secret:
        return jsonify({"error": "Target IP, Login Password, and Enable Secret are required"}), 400
    
    # Require username ONLY if protocol is SSH
    if protocol == 'ssh' and not username:
        return jsonify({"error": "Username is required for SSH audit"}), 400

    device_type = 'cisco_ios' if protocol == 'ssh' else 'cisco_ios_telnet'
    
    log, summary = _run_audit_logic(target_ip, username, password, device_type, enable_secret)
    
    # Log to session
    output = "\n".join(log) + "\n\nSummary:\n" + "\n".join(summary)
    status = "Completed" if all("[FAIL]" not in s for s in summary) else "Issues Found"
    session_id = log_session_activity(f"Configuration Audit ({protocol})", target_ip, status, output)
    
    return jsonify({"log": log, "summary": summary, "session_id": session_id})

@app.route('/api/apply-secure-config', methods=['POST'])
def api_apply_secure_config():
    """Apply security configurations to fix audit findings"""
    if not NETMIKO_AVAILABLE:
        return jsonify({"error": "Netmiko library not installed on server"}), 500
    
    data = request.json
    target_ip = data.get('targetIP')
    protocol = data.get('protocol', 'ssh')
    username = data.get('username', '')
    password = data.get('password', '')
    enable_secret = data.get('enableSecret', '')

    # --- VALIDATION ---
    if not target_ip or not password or not enable_secret:
        return jsonify({"error": "Target IP, Login Password, and Enable Secret are required"}), 400
    
    if protocol == 'ssh' and not username:
        return jsonify({"error": "Username is required for SSH configuration"}), 400

    device_type = 'cisco_ios' if protocol == 'ssh' else 'cisco_ios_telnet'
    
    try:
        allow_networks = data.get('allowNetworks') or []
        # Always include caller IP to avoid lockout
        client_ip = request.remote_addr or ''
        if client_ip and ':' not in client_ip:  # basic IPv4 check
            allow_networks.append(f"{client_ip} 0.0.0.0")

        log, results = _apply_security_config(target_ip, username, password, device_type, enable_secret, allow_networks=allow_networks)

        # Log to session (include all results, even skipped)
        output = "\n".join(log) + "\n\nResults:\n" + "\n".join([f"{k}: {v}" for k, v in results.items()])

        non_skipped = [v for v in results.values() if v and "[SKIPPED]" not in v]
        status = "Successfully Applied" if non_skipped and all("[SUCCESS]" in v for v in non_skipped) else "Partially Applied"
        session_id = log_session_activity(f"Apply Secure Config ({protocol})", target_ip, status, output)
        
        return jsonify({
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
    
    # Runs on localhost, port 5000. 
    # debug=True provides helpful error messages during development.
    app.run(host='0.0.0.0', port=5000, debug=True)
