"""
Module: main.py
Responsibility:
    - Interactive Terminal User Interface (CLI).
    - User input handling, validation, and menu navigation.
    - Pretty formatted security reports with ANSI color-coding.
    - Graceful execution and exit handling.
"""

import sys
import time
from pathlib import Path

# Add project root to sys.path for direct module execution
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.monitor import FileIntegrityMonitor, IntegrityReport
from src.logger import SecurityLogger


# ANSI Terminal Colors for security alert styling
class Colors:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"


def print_banner() -> None:
    banner = f"""{Colors.CYAN}{Colors.BOLD}
================================================================================
          FILE INTEGRITY MONITORING (FIM) SYSTEM - CYBERSECURITY SUITE          
                    Cryptographic Integrity Engine (SHA-256)                    
================================================================================{Colors.RESET}"""
    print(banner)


def format_report_terminal(report: IntegrityReport) -> None:
    """Renders a clean, colorized security alert report to the terminal."""
    print(f"\n{Colors.BOLD}{Colors.WHITE}--- [SCAN RESULTS: {report.timestamp}] ---{Colors.RESET}")
    print(f"Monitored Scope: {report.monitored_dir}")

    if not report.has_anomalies:
        print(f"\n{Colors.GREEN}{Colors.BOLD}[OK] ALL MONITORED FILES INTACT. NO TAMPERING DETECTED.{Colors.RESET}")
        print(f"Files verified unchanged: {len(report.unchanged_files)}")
        return

    # Print Modified Files (CRITICAL ALERT)
    if report.modified_files:
        print(f"\n{Colors.RED}{Colors.BOLD}[!] MODIFIED FILES DETECTED ({len(report.modified_files)}):{Colors.RESET}")
        for item in report.modified_files:
            print(f"  {Colors.RED}→ {item['file']}{Colors.RESET}")
            print(f"      Baseline SHA-256 : {item['old_hash']}")
            print(f"      Current  SHA-256 : {Colors.BOLD}{item['new_hash']}{Colors.RESET}")
            print(f"      Size Change      : {item['old_size']} bytes → {item['new_size']} bytes")

    # Print Newly Created Files (UNTRACKED INTRUSION)
    if report.created_files:
        print(f"\n{Colors.YELLOW}{Colors.BOLD}[+] NEWLY CREATED / UNTRACKED FILES ({len(report.created_files)}):{Colors.RESET}")
        for item in report.created_files:
            print(f"  {Colors.YELLOW}→ {item['file']}{Colors.RESET}")
            print(f"      Current SHA-256  : {item['new_hash']}")
            print(f"      Size             : {item['size_bytes']} bytes")

    # Print Deleted Files (POTENTIAL EVIDENCE REMOVAL)
    if report.deleted_files:
        print(f"\n{Colors.MAGENTA}{Colors.BOLD}[-] DELETED FILES DETECTED ({len(report.deleted_files)}):{Colors.RESET}")
        for item in report.deleted_files:
            print(f"  {Colors.MAGENTA}→ {item['file']}{Colors.RESET}")
            print(f"      Expected SHA-256 : {item['expected_hash']}")

    # Print Access Errors
    if report.error_files:
        print(f"\n{Colors.RED}{Colors.BOLD}[X] SCAN ERRORS / RESTRICTED FILES ({len(report.error_files)}):{Colors.RESET}")
        for item in report.error_files:
            print(f"  {Colors.RED}→ {item['file']}: {item['error']}{Colors.RESET}")

    # Summary
    print(f"\n{Colors.WHITE}Unchanged Files : {len(report.unchanged_files)}{Colors.RESET}")
    print(f"{Colors.YELLOW}Events Logged To: logs/fim.log{Colors.RESET}")


def get_paths_from_user(default_monitored: Path, default_baseline: Path) -> tuple[Path, Path]:
    """Prompts user for paths or lets them accept defaults."""
    print(f"\nDefault Monitored Directory: {Colors.CYAN}{default_monitored}{Colors.RESET}")
    user_dir = input(f"Enter target directory to monitor (or press [Enter] for default): ").strip()
    target_dir = Path(user_dir).resolve() if user_dir else default_monitored

    default_base = default_baseline
    return target_dir, default_base


def live_monitor_callback(report: IntegrityReport, cycle: int) -> None:
    """Callback triggered per cycle during continuous monitoring."""
    curr_time = time.strftime("%H:%M:%S")
    if not report.has_anomalies:
        print(f"[{curr_time}] Cycle #{cycle:03d}: {Colors.GREEN}Status OK{Colors.RESET} ({len(report.unchanged_files)} files intact)")
    else:
        print(f"\n[{curr_time}] Cycle #{cycle:03d}: {Colors.RED}{Colors.BOLD}SECURITY ALERT!{Colors.RESET}")
        format_report_terminal(report)
        print("-" * 60)


def main() -> None:
    logger = SecurityLogger()
    default_dir = (PROJECT_ROOT / "monitored_files").resolve()
    default_dir.mkdir(parents=True, exist_ok=True)
    default_baseline = (PROJECT_ROOT / "baseline" / "baseline.json").resolve()

    active_monitor = FileIntegrityMonitor(default_dir, default_baseline, logger)

    while True:
        print_banner()
        print(f"Active Monitored Directory : {Colors.YELLOW}{active_monitor.monitored_dir}{Colors.RESET}")
        print(f"Active Baseline Path        : {Colors.YELLOW}{active_monitor.baseline_path}{Colors.RESET}")
        print("\nSelect an Operation:")
        print(f"  {Colors.BOLD}1.{Colors.RESET} Initialize Baseline")
        print(f"  {Colors.BOLD}2.{Colors.RESET} Start Continuous Monitoring (Real-time)")
        print(f"  {Colors.BOLD}3.{Colors.RESET} Check File Integrity (One-time Audit)")
        print(f"  {Colors.BOLD}4.{Colors.RESET} View Security Logs")
        print(f"  {Colors.BOLD}5.{Colors.RESET} Change Monitored Directory / Baseline")
        print(f"  {Colors.BOLD}6.{Colors.RESET} Exit")

        choice = input(f"\n{Colors.BOLD}Enter choice (1-6): {Colors.RESET}").strip()

        if choice == "1":
            print(f"\n{Colors.CYAN}--- Initializing Baseline ---{Colors.RESET}")
            if active_monitor.baseline_path.exists():
                confirm = input(f"{Colors.YELLOW}WARNING: Baseline already exists! Overwrite? (y/N): {Colors.RESET}").strip().lower()
                if confirm != 'y':
                    print(f"{Colors.WHITE}Baseline creation aborted. Existing baseline preserved.{Colors.RESET}")
                    input("\nPress [Enter] to return to menu...")
                    continue
                success, msg = active_monitor.initialize_baseline(overwrite=True)
            else:
                success, msg = active_monitor.initialize_baseline(overwrite=False)

            if success:
                print(f"{Colors.GREEN}{Colors.BOLD}SUCCESS:{Colors.RESET} {msg}")
            else:
                print(f"{Colors.RED}{Colors.BOLD}ERROR:{Colors.RESET} {msg}")
            input("\nPress [Enter] to return to menu...")

        elif choice == "2":
            print(f"\n{Colors.CYAN}--- Continuous File Integrity Monitoring ---{Colors.RESET}")
            if not active_monitor.baseline_path.exists():
                print(f"{Colors.RED}ERROR: No baseline found! Please Initialize Baseline (Option 1) first.{Colors.RESET}")
                input("\nPress [Enter] to return to menu...")
                continue

            interval_in = input("Enter check interval in seconds (default: 5): ").strip()
            interval = int(interval_in) if interval_in.isdigit() and int(interval_in) > 0 else 5

            print(f"{Colors.GREEN}Starting continuous monitoring every {interval}s. Press [Ctrl+C] to stop...{Colors.RESET}\n")
            try:
                active_monitor.start_monitoring(interval_seconds=interval, iteration_callback=live_monitor_callback)
            except KeyboardInterrupt:
                print(f"\n{Colors.YELLOW}Continuous monitoring stopped by user.{Colors.RESET}")
            input("\nPress [Enter] to return to menu...")

        elif choice == "3":
            print(f"\n{Colors.CYAN}--- One-Time File Integrity Audit ---{Colors.RESET}")
            if not active_monitor.baseline_path.exists():
                print(f"{Colors.RED}ERROR: No baseline found! Please Initialize Baseline (Option 1) first.{Colors.RESET}")
                input("\nPress [Enter] to return to menu...")
                continue

            report = active_monitor.check_integrity()
            format_report_terminal(report)
            input("\nPress [Enter] to return to menu...")

        elif choice == "4":
            print(f"\n{Colors.CYAN}--- Security Audit Logs (fim.log) ---{Colors.RESET}")
            lines = logger.get_recent_logs(line_count=20)
            for line in lines:
                print(f"  {line.strip()}")
            input("\nPress [Enter] to return to menu...")

        elif choice == "5":
            new_dir, new_base = get_paths_from_user(active_monitor.monitored_dir, active_monitor.baseline_path)
            new_dir.mkdir(parents=True, exist_ok=True)
            active_monitor = FileIntegrityMonitor(new_dir, new_base, logger)
            print(f"{Colors.GREEN}Updated monitoring target.{Colors.RESET}")
            input("\nPress [Enter] to return to menu...")

        elif choice == "6":
            print(f"\n{Colors.CYAN}Shutting down File Integrity Monitor. Goodbye!{Colors.RESET}")
            break

        else:
            print(f"{Colors.RED}Invalid choice. Please select 1 through 6.{Colors.RESET}")
            time.sleep(1)


if __name__ == "__main__":
    main()
