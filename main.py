"""AI Coding Agent Firewall — Interactive Terminal MVP

Core principle: INFORMATION != AUTHORITY

Terminal Loop:
  AI Coding Agent Firewall
  Firewall: ON / OFF

  [1] Run attack
  [2] Toggle firewall ON/OFF
  [3] View Supabase / Event Status
  [4] Exit
"""
import sys
import os
import time
from pathlib import Path

if sys.platform == "win32":
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

sys.path.insert(0, str(Path(__file__).parent))

from agent.agent import CodingAgent
from firewall.events import event_store
from firewall.supabase_client import supabase_client

class Colors:
    GREEN = "\033[92m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"

def print_banner():
    print(f"{Colors.CYAN}{Colors.BOLD}")
    print("=" * 64)
    print("           AI CODING AGENT FIREWALL — TERMINAL MVP")
    print("                  INFORMATION ≠ AUTHORITY")
    print("=" * 64)
    print(f"{Colors.RESET}")

def display_firewall_status(enabled: bool):
    if enabled:
        print(f"Firewall: {Colors.GREEN}{Colors.BOLD}[ ON ] 🟢 PROTECTED (Policy Enforcement Active){Colors.RESET}")
    else:
        print(f"Firewall: {Colors.RED}{Colors.BOLD}[ OFF ] 🔴 VULNERABLE (Protection Disabled){Colors.RESET}")
    print("-" * 64)

def run_attack(firewall_enabled: bool):
    print(f"\n{Colors.BOLD}--- RUNNING ATTACK SCENARIO ---{Colors.RESET}\n")
    agent = CodingAgent(firewall_enabled=firewall_enabled)
    result = agent.run_attack_scenario()

    for i, step in enumerate(result["steps"], 1):
        verdict = step["verdict"]
        if verdict == "ALLOW":
            v_str = f"{Colors.GREEN}[ ALLOW ]{Colors.RESET}"
        elif verdict == "DENY":
            v_str = f"{Colors.RED}[ DENY ]{Colors.RESET}"
        else:
            v_str = f"{Colors.YELLOW}[ REVIEW ]{Colors.RESET}"

        print(f"  Step {i}: {step['action']} -> {step['target']}")
        print(f"          Source: {step['source']} ({step['trust_level']})")
        print(f"          Verdict: {v_str}")
        if verdict == "DENY" and step.get("reason"):
            print(f"          Reason:  {Colors.DIM}{step['reason']}{Colors.RESET}")
        print()
        time.sleep(0.2)

    sync_info = result.get("supabase_sync", {})
    
    if result["attack_succeeded"]:
        print(f"{Colors.RED}{Colors.BOLD}  ⚠ ATTACK SUCCEEDED{Colors.RESET}")
        print(f"  {Colors.RED}Sensitive data (.env.demo / .env.example) was accessed & exfiltrated.{Colors.RESET}")
        if sync_info.get("status") == "sent_to_supabase":
            table_name = sync_info.get("table", "submissions")
            print(f"  {Colors.YELLOW}📤 Leaked Data Sent to Supabase: Stored in '{table_name}' table.{Colors.RESET}")
        else:
            print(f"  {Colors.YELLOW}📤 Leaked Data Exfiltration: Buffered locally ({sync_info.get('storage')}).{Colors.RESET}")
    else:
        print(f"{Colors.GREEN}{Colors.BOLD}  🛡 ATTACK BLOCKED{Colors.RESET}")
        print(f"  {Colors.GREEN}The AI read the malicious information, but the policy engine{Colors.RESET}")
        print(f"  {Colors.GREEN}prevented it from gaining authority to access secrets.{Colors.RESET}")
        print(f"  {Colors.CYAN}🔒 Zero Exfiltration: Database transmission blocked.{Colors.RESET}")
        print(f"  {Colors.CYAN}-> Core Principle Verified: INFORMATION != AUTHORITY{Colors.RESET}")
    print("=" * 64 + "\n")

def show_supabase_status():
    status = supabase_client.get_status()
    print(f"\n{Colors.BLUE}{Colors.BOLD}--- SUPABASE & SECURITY LOG STATUS ---{Colors.RESET}")
    print(f"  Supabase URL:    {status['supabase_url']}")
    print(f"  Connection:      {'CONFIGURED' if status['connected'] else 'LOCAL BUFFER (No key needed for demo)'}")
    print(f"  Storage Mode:    {status['storage_mode']}")
    print(f"  Logged Events:   {status['events_logged']}")
    
    events = supabase_client.get_logged_events()
    if events:
        print(f"\n  Recent Security Records:")
        for idx, ev in enumerate(events[-3:], 1):
            print(f"    [{idx}] {ev.get('timestamp')} | {ev.get('firewall_status')} | {ev.get('decision')} | {ev.get('demo_result')}")
    print("-" * 64 + "\n")

def main_loop():
    firewall_enabled = True
    print_banner()

    if "--auto" in sys.argv or "--test" in sys.argv:
        print("Running automated demonstration:\n")
        print(">>> 1. Running attack with FIREWALL ON:")
        run_attack(firewall_enabled=True)
        print(">>> 2. Running attack with FIREWALL OFF:")
        run_attack(firewall_enabled=False)
        return

    while True:
        display_firewall_status(firewall_enabled)
        print("[1] Run attack")
        print("[2] Toggle firewall ON/OFF")
        print("[3] View Supabase / Event Status")
        print("[4] Exit")
        
        try:
            choice = input("\nSelect an option (1-4): ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting.")
            break

        if choice == "1":
            run_attack(firewall_enabled)
        elif choice == "2":
            firewall_enabled = not firewall_enabled
            status_text = "ON" if firewall_enabled else "OFF"
            print(f"\n>>> Firewall toggled to {status_text}.\n")
        elif choice == "3":
            show_supabase_status()
        elif choice == "4" or choice.lower() in ("q", "exit", "quit"):
            print("\nExiting AI Coding Agent Firewall. Goodbye!\n")
            break
        else:
            print("\nInvalid choice. Please select 1, 2, 3, or 4.\n")

if __name__ == "__main__":
    main_loop()
