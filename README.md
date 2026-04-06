# Multi-Switch Flow Table Analyzer
### SDN Project — Computer Networks (UE24CS252B) | PES University

---

## Problem Statement

In traditional networks, every switch independently decides how to forward packets using its own local routing table — the control logic is *distributed* and *hidden* inside proprietary hardware. This makes it nearly impossible to:

- See which forwarding rules are actually being used
- Identify stale or unused rules wasting table space
- Dynamically change network behavior without touching hardware

This project solves these problems using **Software Defined Networking (SDN)**. By separating the *control plane* (what Ryu does) from the *data plane* (what switches do), the controller gains complete visibility into — and control over — every flow rule on every switch simultaneously.

The **Multi-Switch Flow Table Analyzer** demonstrates:
- How a Ryu SDN controller installs explicit OpenFlow match-action rules
- How flow statistics (packet counts, byte counts, duration) are retrieved per switch
- How rules are classified as **ACTIVE** (matched traffic) or **UNUSED** (no traffic yet / idle)
- How the flow table evolves dynamically as traffic patterns change

---

## Architecture

```
                   ┌─────────────────────┐
                   │   Ryu SDN Controller │
                   │  (flow_analyzer.py) │
                   └──────┬──────┬───────┘
                    OF1.3 │      │ OF1.3
           ┌──────────────┘      └──────────────┐
           ▼                                     ▼
     ┌──────────┐   data plane   ┌──────────┐   ┌──────────┐
     │ Switch S1 │───────────────│ Switch S2 │───│ Switch S3 │
     └─────┬────┘               └─────┬─────┘   └─────┬────┘
          / \                        / \               / \
        H1   H2                    H3   H4           H5   H6
   10.0.0.1  10.0.0.2        10.0.0.3 10.0.0.4  10.0.0.5 10.0.0.6
```

**Control plane:** Ryu ↔ each switch via OpenFlow 1.3 (TCP port 6633)  
**Data plane:** S1 — S2 — S3 linear chain + host links  
**Stats polling:** Controller requests FlowStatsReply from every switch every 10 seconds

---

## File Structure

```
sdn_project/
├── flow_analyzer_controller.py  # Ryu controller (main application)
├── multi_switch_topo.py         # Mininet topology script
└── README.md                    # This file
```

---

## Prerequisites

| Requirement       | Version        | Install command                       |
|-------------------|----------------|---------------------------------------|
| Ubuntu            | 20.04 / 22.04  | —                                     |
| Python            | 3.8+           | pre-installed                         |
| Mininet           | 2.3+           | `sudo apt install mininet -y`         |
| Open vSwitch      | 2.13+          | `sudo apt install openvswitch-switch` |
| Ryu               | 4.34+          | `pip install ryu --break-system-packages` |

---

## Setup Steps

### 1. Install dependencies
```bash
sudo apt update && sudo apt upgrade -y
sudo apt install mininet openvswitch-switch git python3-pip -y
pip install ryu --break-system-packages
```

### 2. Clone this repository
```bash
git clone https://github.com/<your-username>/multi-switch-flow-analyzer
cd multi-switch-flow-analyzer
```

### 3. Verify Mininet works
```bash
sudo mn --test pingall
sudo mn -c    # clean up after test
```

---

## Execution Steps

You need **two terminals** open simultaneously.

### Terminal 1 — Start the Ryu Controller
```bash
ryu-manager flow_analyzer_controller.py --verbose
```

Wait until you see:
```
Flow Table Analyzer Controller started
Poll interval : 10s
```

### Terminal 2 — Start the Mininet Topology
```bash
sudo python3 multi_switch_topo.py
```

You will see `pingall` run automatically, then drop into the `mininet>` CLI.

---

## Test Scenarios

### Scenario 1: Active Traffic (ping)

```bash
# Inside mininet> CLI:
h1 ping -c 5 h6        # Cross-switch ping: h1 → s1 → s2 → s3 → h6
h3 ping -c 5 h4        # Same-switch ping:  h3 → s2 → h4
pingall                # All-pairs connectivity test
```

**What to observe (in Terminal 1 after ~10s):**
```
======================================================================
  FLOW TABLE REPORT  |  14:32:05
======================================================================

  Switch S1 (dpid=0x0000000000000001)
   Pri  Match                                  Pkts      Bytes  Age(s)  Status
  ------------------------------------------------------------------
     1  port=1, src=00:5e:..., dst=00:5e:...      5        490      12  ACTIVE
     1  port=3, src=00:5e:..., dst=00:5e:...      5        490      12  ACTIVE
     0  <table-miss>                               3        198      45  UNUSED
```

Rules matching the ping traffic show `ACTIVE`. The table-miss rule (priority 0) shows `UNUSED` because actual traffic now flows through the installed rules.

### Scenario 2: No Traffic → Unused Rules

After the ping completes and before new traffic, run only one ping pair:
```bash
h1 ping -c 2 h2        # Only h1 ↔ h2 traffic; all other rules are unused
```

**Expected output (10 seconds later):**
- Rules for h1↔h2 on S1 → `ACTIVE`
- Rules for h3, h4, h5, h6 → `UNUSED` (installed but no traffic hit them)
- Rules on S3 → `UNUSED` (traffic never crossed S3)

```
  Switch S3 (dpid=0x0000000000000003)
   Pri  Match                         Pkts      Bytes  Age(s)  Status
  ------------------------------------------------------------------
     0  <table-miss>                     0          0      30  UNUSED
```

This demonstrates that flow rules on switches unrelated to the active traffic path remain `UNUSED`.

### Scenario 3: Throughput with iperf

```bash
# Inside mininet> :
h1 iperf -s &              # Start iperf server on h1 (background)
h6 iperf -c 10.0.0.1       # Run iperf client from h6 to h1 for 10s
```

After iperf, the flow report shows very high `Bytes` counts on the active rules, confirming real bulk data transfer went through the installed rules (not the controller).

### Scenario 4: Direct OVS flow table inspection

```bash
# Inside mininet> (or a separate terminal):
sh ovs-ofctl dump-flows s1 -O OpenFlow13
sh ovs-ofctl dump-flows s2 -O OpenFlow13
sh ovs-ofctl dump-flows s3 -O OpenFlow13
```

This shows the raw OpenFlow flow table from OVS's perspective, matching what Ryu reports.

---

## Expected Output Samples

### Controller terminal during pingall:
```
[+] Switch connected: dpid=0x0000000000000001
[S1] Table-miss rule installed.
[S1] Learned 00:00:00:00:00:01 → port 1
[S1] 00:00:...01 → 00:00:...02 via FLOOD (unknown dst)
[S1] 00:00:...01 → 00:00:...02 via port 2 (unicast)
[S1] Flow installed: in_port=1, 00:...01 → 00:...02, out_port=2
```

### Periodic report (every 10s):
```
======================================================================
  FLOW TABLE REPORT  |  14:35:22
======================================================================

  Switch S1 (dpid=0x0000000000000001)
   Pri  Match                         Pkts      Bytes  Age(s)  Status
  ------------------------------------------------------------------
     1  port=1, src=:0001, dst=:0002     12       1176      33  ACTIVE
     1  port=2, src=:0002, dst=:0001     11       1078      33  ACTIVE
     0  <table-miss>                      2        196      45  UNUSED

  Switch S2 (dpid=0x0000000000000002)
   ...

----------------------------------------------------------------------
  SUMMARY: 4 ACTIVE rules, 5 UNUSED rules, 9 total
======================================================================
```

---

## Performance Observation

### Measuring Latency (ping RTT)
```bash
# Inside mininet>
h1 ping -c 20 h6
```
- **First ping:** higher RTT (~10ms) — packet_in round trip to controller
- **Subsequent pings:** lower RTT (~1–2ms) — flow rule installed, no controller hop

### Measuring Throughput (iperf)
```bash
h1 iperf -s &
h6 iperf -c 10.0.0.1 -t 10
```
- With 3 switches (each adds ~1ms): typical throughput 90–950 Mbps (VM-dependent)
- Run with `--bw 10`: `sudo python3 multi_switch_topo.py --bw 10` to cap at 10 Mbps

---

## Proof of Execution (Screenshots to include)

1. `ryu-manager` terminal showing switch connections and packet_in events
2. Mininet `pingall` output showing 0% dropped
3. Flow Table Report showing ACTIVE vs UNUSED classification
4. `ovs-ofctl dump-flows s1` output
5. iperf throughput results

---

## References

1. Ryu SDN Framework — https://ryu.readthedocs.io/en/latest/
2. OpenFlow 1.3 Specification — https://opennetworking.org/wp-content/uploads/2014/10/openflow-spec-v1.3.0.pdf
3. Mininet Walkthrough — https://mininet.org/walkthrough/
4. Open vSwitch — https://www.openvswitch.org/
5. Ryu ofproto_v1_3_parser API — https://ryu.readthedocs.io/en/latest/ofproto_v1_3_ref.html
