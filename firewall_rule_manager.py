import requests
import sqlite3
import ipaddress
from datetime import datetime

DB_NAME = "events.db"

DPIDS = [
    "0000000000000001",  # s1 core
    "0000000000000002",  # s2 HR
    "0000000000000003",  # s3 IT
    "0000000000000004"   # s4 Finance
]

ENABLE_URL_TEMPLATE = "http://127.0.0.1:8080/firewall/module/enable/{}"
RULES_URL_TEMPLATE = "http://127.0.0.1:8080/firewall/rules/{}"
DELETE_ALL_URL_TEMPLATE = "http://127.0.0.1:8080/firewall/rules/{}/all"

HOSTS = {
    "h1": "10.0.0.1",
    "h2": "10.0.0.2",
    "h3": "10.0.0.3",
    "h4": "10.0.0.4",
    "h5": "10.0.0.5",
    "h6": "10.0.0.6",
    "h7": "10.0.0.7",
    "h8": "10.0.0.8",
    "h9": "10.0.0.9",
    "h10": "10.0.0.10",
    "h11": "10.0.0.11",
    "h12": "10.0.0.12"
}

DEPARTMENTS = {
    "HR": "10.0.0.0/29",
    "IT": "10.0.0.4/29",
    "FINANCE": "10.0.0.8/29"
}


def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS firewall_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            event_type TEXT,
            src_ip TEXT,
            dst_ip TEXT,
            protocol TEXT,
            action TEXT,
            notes TEXT
        )
    """)
    conn.commit()
    conn.close()


def log_event(event_type, src_ip, dst_ip, protocol, action, notes):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO firewall_events
        (timestamp, event_type, src_ip, dst_ip, protocol, action, notes)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        event_type,
        src_ip,
        dst_ip,
        protocol,
        action,
        notes
    ))
    conn.commit()
    conn.close()


def is_valid_ip_or_subnet(value):
    try:
        if "/" in value:
            ipaddress.ip_network(value, strict=False)
        else:
            ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def enable_firewall_all():
    for dpid in DPIDS:
        try:
            response = requests.put(
                ENABLE_URL_TEMPLATE.format(dpid),
                data='{"enable":"true"}'
            )
            if response.status_code == 200:
                print(f"Firewall enabled on switch {dpid}")
            else:
                print(f"Failed enabling firewall on {dpid}: {response.text}")
        except Exception as e:
            print(f"Error enabling firewall on {dpid}: {e}")


def clear_all_rules():
    for dpid in DPIDS:
        try:
            response = requests.delete(DELETE_ALL_URL_TEMPLATE.format(dpid))
            if response.status_code == 200:
                print(f"Rules cleared on switch {dpid}")
            else:
                print(f"Failed clearing rules on {dpid}: {response.text}")
        except Exception as e:
            print(f"Error clearing rules on {dpid}: {e}")


def add_rule_to_all_switches(payload):
    for dpid in DPIDS:
        try:
            response = requests.post(RULES_URL_TEMPLATE.format(dpid), json=payload)
            if response.status_code != 200:
                print(f"Failed on switch {dpid}: {response.text}")
        except Exception as e:
            print(f"Error adding rule on {dpid}: {e}")


def add_arp_allow_rule():
    payload = {
        "dl_type": "ARP",
        "actions": "ALLOW",
        "priority": 50
    }
    add_rule_to_all_switches(payload)
    print("ARP ALLOW added to all switches")


def add_rule(src, dst, proto, action, tp_port=None, priority=None):
    proto = proto.upper()
    action = action.upper()

    if priority is None:
        priority = 100 if action == "DENY" else 10

    payload = {
        "nw_src": src,
        "nw_dst": dst,
        "nw_proto": proto,
        "actions": action,
        "priority": priority
    }

    if proto in ["ICMP", "TCP"]:
        payload["dl_type"] = "IPv4"

    if proto == "TCP" and tp_port:
        payload["tp_dst"] = str(tp_port)

    add_rule_to_all_switches(payload)

    notes = f"{proto} {action} rule added"
    if tp_port:
        notes += f" on port {tp_port}"
    notes += f" with priority {priority}"

    log_event(
        "RULE_ADDED" if action == "ALLOW" else "RULE_DENIED",
        src,
        dst,
        proto,
        action,
        notes
    )

    print(f"{proto} {action} rule added successfully on all switches")


def add_bidirectional_icmp_allow(src, dst):
    add_rule(src, dst, "ICMP", "ALLOW", priority=10)
    add_rule(dst, src, "ICMP", "ALLOW", priority=10)


def log_blocked_traffic(src_ip, dst_ip, protocol, notes):
    log_event(
        "TRAFFIC_BLOCKED",
        src_ip,
        dst_ip,
        protocol.upper(),
        "DENY",
        notes
    )


def show_logs(limit=None):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    if limit:
        cursor.execute("""
            SELECT * FROM firewall_events
            ORDER BY id DESC
            LIMIT ?
        """, (limit,))
    else:
        cursor.execute("""
            SELECT * FROM firewall_events
            ORDER BY id DESC
        """)

    rows = cursor.fetchall()
    conn.close()

    if not rows:
        print("No logs found.")
        return

    print("\n=== Firewall Logs ===")
    for row in rows:
        print(row)


def show_current_rules():
    print("\n=== Current Firewall Rules ===")
    for dpid in DPIDS:
        try:
            response = requests.get(RULES_URL_TEMPLATE.format(dpid))
            print(f"\n--- Switch {dpid} ---")
            if response.status_code == 200:
                print(response.json())
            else:
                print("Failed:", response.text)
        except Exception as e:
            print(f"Error fetching rules for {dpid}: {e}")


def validate_inputs(src_ip, dst_ip, protocol, action, tp_dst=None, priority=None):
    if not is_valid_ip_or_subnet(src_ip):
        print("Source IP/Subnet is invalid.")
        return False

    if not is_valid_ip_or_subnet(dst_ip):
        print("Destination IP/Subnet is invalid.")
        return False

    if protocol not in ["ICMP", "TCP"]:
        print("Protocol must be ICMP or TCP.")
        return False

    if action not in ["ALLOW", "DENY"]:
        print("Action must be ALLOW or DENY.")
        return False

    if protocol == "TCP":
        if not tp_dst:
            print("TCP rule needs a destination port.")
            return False
        if not tp_dst.isdigit():
            print("Port must be a number.")
            return False

    if priority is not None:
        if not str(priority).isdigit():
            print("Priority must be a number.")
            return False

    return True


def setup_base_firewall(clear_rules=False):
    print("\nSetting up base firewall...")
    enable_firewall_all()

    if clear_rules:
        clear_all_rules()

    add_arp_allow_rule()

    # base allow for ICMP
    add_rule("10.0.0.0/24", "10.0.0.0/24", "ICMP", "ALLOW", priority=10)

    print("Base firewall setup completed.")


def run_demo_scenario_1():
    print("\nRunning demo scenario 1...")
    setup_base_firewall(clear_rules=True)

    # allow same department traffic examples
    add_bidirectional_icmp_allow(HOSTS["h1"], HOSTS["h2"])   # HR internal
    add_bidirectional_icmp_allow(HOSTS["h5"], HOSTS["h6"])   # IT internal
    add_bidirectional_icmp_allow(HOSTS["h9"], HOSTS["h10"])  # Finance internal

    # deny HR -> Finance
    add_rule(DEPARTMENTS["HR"], DEPARTMENTS["FINANCE"], "ICMP", "DENY", priority=100)
    log_blocked_traffic(DEPARTMENTS["HR"], DEPARTMENTS["FINANCE"], "ICMP", "Scenario 1: HR blocked from Finance")

    print("Demo scenario 1 completed.")


def run_demo_scenario_2():
    print("\nRunning demo scenario 2...")
    setup_base_firewall(clear_rules=True)

    # IT can reach Finance
    add_rule(DEPARTMENTS["IT"], DEPARTMENTS["FINANCE"], "ICMP", "ALLOW", priority=20)

    # Finance blocked from HR
    add_rule(DEPARTMENTS["FINANCE"], DEPARTMENTS["HR"], "ICMP", "DENY", priority=100)
    log_blocked_traffic(DEPARTMENTS["FINANCE"], DEPARTMENTS["HR"], "ICMP", "Scenario 2: Finance blocked from HR")

    # host-specific exception:
    # allow h1 (HR) to reach h9 (Finance) despite department deny
    add_rule(HOSTS["h1"], HOSTS["h9"], "ICMP", "ALLOW", priority=200)

    print("Demo scenario 2 completed.")


def show_departments():
    print("\n=== Departments ===")
    for dept, subnet in DEPARTMENTS.items():
        print(f"{dept} = {subnet}")


def main():
    init_db()

    while True:
        print("\n=== SDN Firewall Rule Manager ===")
        print("Hosts:")
        for host, ip in HOSTS.items():
            print(f"{host} = {ip}")

        print("\nDepartments:")
        for dept, subnet in DEPARTMENTS.items():
            print(f"{dept} = {subnet}")

        print("\n1. Add firewall rule")
        print("2. Log blocked traffic event")
        print("3. Show all logs")
        print("4. Show last 5 logs")
        print("5. Run demo scenario 1")
        print("6. Run demo scenario 2")
        print("7. Show current firewall rules")
        print("8. Show departments")
        print("9. Exit")

        choice = input("Choose an option (1-9): ").strip()

        if choice == "1":
            src_ip = input("Enter source IP or subnet: ").strip()
            dst_ip = input("Enter destination IP or subnet: ").strip()
            protocol = input("Enter protocol (ICMP/TCP): ").strip().upper()
            action = input("Enter action (ALLOW/DENY): ").strip().upper()

            tp_dst = None
            if protocol == "TCP":
                tp_dst = input("Enter destination port: ").strip()

            prio_input = input("Enter priority (leave empty for auto): ").strip()
            priority = int(prio_input) if prio_input else None

            if validate_inputs(src_ip, dst_ip, protocol, action, tp_dst, prio_input if prio_input else None):
                add_rule(src_ip, dst_ip, protocol, action, tp_dst, priority)

        elif choice == "2":
            src_ip = input("Enter blocked source IP/subnet: ").strip()
            dst_ip = input("Enter blocked destination IP/subnet: ").strip()
            protocol = input("Enter protocol (ICMP/TCP): ").strip().upper()
            notes = input("Enter notes: ").strip()

            if is_valid_ip_or_subnet(src_ip) and is_valid_ip_or_subnet(dst_ip) and protocol in ["ICMP", "TCP"]:
                log_blocked_traffic(src_ip, dst_ip, protocol, notes)
                print("Blocked traffic logged successfully")
            else:
                print("Invalid input for blocked traffic log.")

        elif choice == "3":
            show_logs()

        elif choice == "4":
            show_logs(limit=5)

        elif choice == "5":
            run_demo_scenario_1()

        elif choice == "6":
            run_demo_scenario_2()

        elif choice == "7":
            show_current_rules()

        elif choice == "8":
            show_departments()

        elif choice == "9":
            print("Exiting...")
            break

        else:
            print("Invalid choice. Please choose from 1 to 9.")


if __name__ == "__main__":
    main()

