from flask import Flask, render_template, request, redirect, url_for
import sqlite3
import requests
import subprocess
import time
from datetime import datetime

app = Flask(__name__)
DB_NAME = "events.db"

DPIDS = [
    "0000000000000001",
    "0000000000000002",
    "0000000000000003",
    "0000000000000004"
]

SWITCHES = ["s1", "s2", "s3", "s4"]

DEPARTMENTS = {
    "HR": "10.0.0.0/29",
    "IT": "10.0.0.4/29",
    "FINANCE": "10.0.0.8/29"
}


def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db_connection()

    conn.execute("""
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

    conn.execute("""
        CREATE TABLE IF NOT EXISTS persistent_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            src_ip TEXT,
            dst_ip TEXT,
            protocol TEXT,
            action TEXT,
            priority INTEGER,
            tp_port TEXT,
            description TEXT,
            created_at TEXT
        )
    """)

    conn.commit()
    conn.close()


def log_event(event_type, src, dst, proto, action, notes):
    conn = get_db_connection()
    conn.execute("""
        INSERT INTO firewall_events
        (timestamp, event_type, src_ip, dst_ip, protocol, action, notes)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        event_type,
        src,
        dst,
        proto,
        action,
        notes
    ))
    conn.commit()
    conn.close()


def build_payload(src, dst, proto, action, priority, tp_port=None):
    payload = {
        "nw_src": src,
        "nw_dst": dst,
        "nw_proto": proto.upper(),
        "actions": action.upper(),
        "priority": int(priority)
    }

    if proto.upper() in ["ICMP", "TCP"]:
        payload["dl_type"] = "IPv4"

    if proto.upper() == "TCP" and tp_port:
        payload["tp_dst"] = str(tp_port)

    return payload


def add_rule_all_switches(payload):
    for dpid in DPIDS:
        url = f"http://127.0.0.1:8080/firewall/rules/{dpid}"
        requests.post(url, json=payload, timeout=5)


def enable_firewall_all():
    for dpid in DPIDS:
        url = f"http://127.0.0.1:8080/firewall/module/enable/{dpid}"
        requests.put(url, data='{"enable":"true"}', timeout=5)


def clear_flows():
    for sw in SWITCHES:
        subprocess.run(
            ["ovs-ofctl", "-O", "OpenFlow13", "del-flows", sw],
            check=False
        )


def add_base_rules():
    arp_payload = {
        "dl_type": "ARP",
        "actions": "ALLOW",
        "priority": 50
    }

    icmp_payload = {
        "nw_src": "10.0.0.0/24",
        "nw_dst": "10.0.0.0/24",
        "nw_proto": "ICMP",
        "dl_type": "IPv4",
        "actions": "ALLOW",
        "priority": 10
    }

    add_rule_all_switches(arp_payload)
    add_rule_all_switches(icmp_payload)

    # ✅ استنى Ryu يبعت الـ rules للسويتشات
    # بعدين امسح الـ flow cache
    # عشان كل packet يرجع لـ Ryu ويتسجل
    time.sleep(2)
    clear_flows()


def save_rule(src, dst, proto, action, priority, tp_port=None, desc=None):
    conn = get_db_connection()

    exists = conn.execute("""
        SELECT id FROM persistent_rules
        WHERE src_ip = ?
        AND dst_ip = ?
        AND protocol = ?
        AND action = ?
        AND priority = ?
        AND COALESCE(tp_port, '') = COALESCE(?, '')
    """, (
        src,
        dst,
        proto.upper(),
        action.upper(),
        int(priority),
        tp_port
    )).fetchone()

    if exists is None:
        conn.execute("""
            INSERT INTO persistent_rules
            (src_ip, dst_ip, protocol, action, priority, tp_port, description, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            src,
            dst,
            proto.upper(),
            action.upper(),
            int(priority),
            tp_port,
            desc,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))
        conn.commit()

    conn.close()


def load_saved_rules():
    conn = get_db_connection()
    rules = conn.execute("""
        SELECT * FROM persistent_rules
        ORDER BY priority DESC, id ASC
    """).fetchall()
    conn.close()

    for rule in rules:
        payload = build_payload(
            rule["src_ip"],
            rule["dst_ip"],
            rule["protocol"],
            rule["action"],
            rule["priority"],
            rule["tp_port"]
        )
        add_rule_all_switches(payload)


@app.route("/")
def index():
    conn = get_db_connection()

    events = conn.execute("""
        SELECT * FROM firewall_events
        ORDER BY id DESC
    """).fetchall()

    saved_rules = conn.execute("""
        SELECT * FROM persistent_rules
        ORDER BY priority DESC, id ASC
    """).fetchall()

    alerts = conn.execute("""
        SELECT
            src_ip,
            COUNT(*) as deny_count
        FROM firewall_events
        WHERE action='DENY'
        AND src_ip != '-'
        GROUP BY src_ip
        ORDER BY deny_count DESC
    """).fetchall()

    conn.close()

    return render_template(
        "index.html",
        events=events,
        saved_rules=saved_rules,
        departments=DEPARTMENTS,
        alerts=alerts
    )


@app.route("/initialize_network", methods=["POST"])
def initialize_network():
    try:
        enable_firewall_all()
        add_base_rules()  # ✅ جواها بتستنى 2 ثانية وبتمسح الـ flows
        load_saved_rules()

        log_event(
            "NETWORK_INITIALIZED",
            "-", "-", "-", "-",
            "Firewall enabled, base rules added, flow cache cleared, saved rules restored"
        )

    except Exception as e:
        print("Initialize error:", e)
        log_event("ERROR", "-", "-", "-", "-", f"Initialize failed: {e}")

    return redirect(url_for("index"))


@app.route("/add_rule", methods=["POST"])
def add_rule():
    src = request.form["src_ip"].strip()
    dst = request.form["dst_ip"].strip()
    proto = request.form["protocol"].upper().strip()
    action = request.form["action"].upper().strip()
    priority = int(request.form["priority"].strip())
    tp_port = request.form.get("tp_port", "").strip() or None
    desc = request.form.get("description", "").strip() or None

    try:
        payload = build_payload(src, dst, proto, action, priority, tp_port)

        add_rule_all_switches(payload)
        save_rule(src, dst, proto, action, priority, tp_port, desc)

        log_event(
            "RULE_ADDED" if action == "ALLOW" else "RULE_DENIED",
            src,
            dst,
            proto,
            action,
            f"{proto} {action} rule saved and applied with priority {priority}"
        )

    except Exception as e:
        print("Add rule error:", e)
        log_event("ERROR", src, dst, proto, action, f"Add rule failed: {e}")

    return redirect(url_for("index"))


@app.route("/scenario1", methods=["POST"])
def scenario1():
    try:
        src = DEPARTMENTS["HR"]
        dst = DEPARTMENTS["FINANCE"]

        payload = build_payload(src, dst, "ICMP", "DENY", 100)
        add_rule_all_switches(payload)
        save_rule(src, dst, "ICMP", "DENY", 100, None, "Block HR to Finance")

        # ✅ امسح الـ flows عشان الـ rule الجديد يتطبق فوراً
        time.sleep(1)
        clear_flows()

        log_event(
            "RULE_DENIED",
            src, dst, "ICMP", "DENY",
            "Scenario 1: HR blocked from Finance"
        )

        log_event(
            "TRAFFIC_BLOCKED",
            src, dst, "ICMP", "DENY",
            "Ping traffic blocked between HR and Finance"
        )

    except Exception as e:
        print("Scenario 1 error:", e)
        log_event("ERROR", "-", "-", "-", "-", f"Scenario 1 failed: {e}")

    return redirect(url_for("index"))


@app.route("/scenario2", methods=["POST"])
def scenario2():
    try:
        src1 = DEPARTMENTS["FINANCE"]
        dst1 = DEPARTMENTS["HR"]

        payload1 = build_payload(src1, dst1, "ICMP", "DENY", 100)
        add_rule_all_switches(payload1)
        save_rule(src1, dst1, "ICMP", "DENY", 100, None, "Block Finance to HR")

        src2 = "10.0.0.1"
        dst2 = "10.0.0.8/29"

        payload2 = build_payload(src2, dst2, "ICMP", "ALLOW", 200)
        add_rule_all_switches(payload2)
        save_rule(src2, dst2, "ICMP", "ALLOW", 200, None, "Exception h1 to Finance subnet")

        # ✅ امسح الـ flows عشان الـ rules الجديدة تتطبق فوراً
        time.sleep(1)
        clear_flows()

        log_event(
            "RULE_DENIED",
            src1, dst1, "ICMP", "DENY",
            "Scenario 2: Finance blocked from HR"
        )

        log_event(
            "TRAFFIC_BLOCKED",
            src1, dst1, "ICMP", "DENY",
            "Ping traffic blocked between Finance and HR"
        )

        log_event(
            "RULE_ADDED",
            src2, dst2, "ICMP", "ALLOW",
            "Scenario 2: h1 allowed to Finance subnet"
        )

    except Exception as e:
        print("Scenario 2 error:", e)
        log_event("ERROR", "-", "-", "-", "-", f"Scenario 2 failed: {e}")

    return redirect(url_for("index"))


@app.route("/clear_flows", methods=["POST"])
def clear_flows_route():
    try:
        clear_flows()
        log_event(
            "FLOW_CACHE_CLEARED",
            "-", "-", "-", "-",
            "All switch flow caches cleared"
        )

    except Exception as e:
        print("Clear flows error:", e)

    return redirect(url_for("index"))


@app.route("/show_rules")
def show_rules():
    all_rules = {}

    for dpid in DPIDS:
        try:
            url = f"http://127.0.0.1:8080/firewall/rules/{dpid}"
            response = requests.get(url, timeout=5)

            if response.status_code == 200:
                all_rules[dpid] = response.json()
            else:
                all_rules[dpid] = {"error": response.text}

        except Exception as e:
            all_rules[dpid] = {"error": str(e)}

    return render_template("rules.html", all_rules=all_rules)


@app.route("/daily_report")
def daily_report():
    conn = get_db_connection()

    logs = conn.execute("""
        SELECT
            DATE(timestamp) AS log_date,
            id,
            timestamp,
            event_type,
            src_ip,
            dst_ip,
            protocol,
            action,
            notes
        FROM firewall_events
        ORDER BY DATE(timestamp) DESC, id DESC
    """).fetchall()

    conn.close()

    grouped_logs = {}

    for log in logs:
        day = log["log_date"]
        if day not in grouped_logs:
            grouped_logs[day] = []
        grouped_logs[day].append(log)

    return render_template("daily_report.html", grouped_logs=grouped_logs)


if __name__ == "__main__":
    init_db()
    app.run(debug=True)