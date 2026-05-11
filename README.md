# SDN Firewall Project

This project implements an SDN-based firewall using:
- Ryu Controller
- Mininet
- Flask Dashboard
- OpenFlow

## Run

Start Ryu:
ryu-manager my_firewall.py

Run topology:
sudo mn --custom company_topology.py --topo company --controller remote

Start Flask:
python3 app.py
