#!/usr/bin/env python3
"""
=============================================================================
  Multi-Switch Flow Table Analyzer - Ryu SDN Controller
  Course   : Computer Networks (UE24CS252B)
  Project  : SDN Mininet-based Simulation
=============================================================================

WHAT THIS CONTROLLER DOES:
  1. Acts as a Learning Switch (L2 MAC learning) for all connected switches.
  2. Installs explicit OpenFlow match-action flow rules per switch.
  3. Periodically polls every switch for flow statistics (packet counts,
     byte counts, idle time).
  4. Classifies each flow rule as ACTIVE or UNUSED based on packet count
     and time since last match.
  5. Prints a formatted Flow Table Report to the terminal every 10 seconds.

OPENFLOW CONCEPTS USED:
  - packet_in   : Switch → Controller when no matching flow rule exists
  - flow_mod    : Controller → Switch to install/remove flow rules
  - flow_stats  : Controller polls switch; switch replies with FlowStatsReply
  - match       : Criteria a packet must meet  (e.g., eth_dst = aa:bb:cc:...)
  - action      : What to do if matched        (e.g., output port 2)
  - idle_timeout: Flow rule removed after N seconds of no matching traffic
  - hard_timeout: Flow rule removed after N seconds regardless of traffic
=============================================================================
"""

# ---------------------------------------------------------------------------
# Standard Ryu imports
# ---------------------------------------------------------------------------
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3          # We use OpenFlow 1.3
from ryu.lib.packet import packet, ethernet, arp, ipv4
from ryu.lib import hub                        # For spawning green threads

import time
import collections


# ---------------------------------------------------------------------------
# Constants  (tweak these to experiment during demo)
# ---------------------------------------------------------------------------
IDLE_TIMEOUT   = 30    # seconds: flow removed if no matching traffic
HARD_TIMEOUT   = 120   # seconds: flow removed after this regardless
POLL_INTERVAL  = 10    # seconds: how often to request flow stats from switches
ACTIVE_THRESH  = 1     # minimum packet_count to be considered "active"


# ---------------------------------------------------------------------------
# Helper: pretty-print a MAC address
# ---------------------------------------------------------------------------
def _mac(addr):
    return addr if addr else "??"


# ===========================================================================
#  Main Controller Application
# ===========================================================================
class FlowTableAnalyzer(app_manager.RyuApp):
    """
    Ryu application that combines:
      - L2 learning switch (installs per-MAC forwarding rules)
      - Periodic flow statistics poller
      - Active vs Unused rule classifier
    """

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]   # Lock to OpenFlow 1.3

    def __init__(self, *args, **kwargs):
        super(FlowTableAnalyzer, self).__init__(*args, **kwargs)

        # -------------------------------------------------------------------
        # mac_table[dpid][mac] = port_number
        #   Remembers which port a MAC address was last seen on, per switch.
        #   This is the "learning" in a learning switch.
        # -------------------------------------------------------------------
        self.mac_table = collections.defaultdict(dict)

        # -------------------------------------------------------------------
        # datapaths[dpid] = datapath_object
        #   Ryu datapath = a connected OpenFlow switch.
        #   We store them so we can send messages (e.g., stats requests)
        #   to switches at any time, not just inside event handlers.
        # -------------------------------------------------------------------
        self.datapaths = {}

        # -------------------------------------------------------------------
        # flow_stats_store[dpid] = list of FlowStats objects
        #   Updated every POLL_INTERVAL seconds by the stats reply handler.
        # -------------------------------------------------------------------
        self.flow_stats_store = collections.defaultdict(list)

        # -------------------------------------------------------------------
        # install_time[dpid][(match_key)] = unix timestamp
        #   We track when each (switch, match) flow was first installed so
        #   we can compute "age" in the report.
        # -------------------------------------------------------------------
        self.install_time = collections.defaultdict(dict)

        # Spawn a background green-thread that polls switches for stats
        self.monitor_thread = hub.spawn(self._monitor_loop)

        self.logger.info("=" * 60)
        self.logger.info("  Flow Table Analyzer Controller started")
        self.logger.info(f"  Poll interval : {POLL_INTERVAL}s")
        self.logger.info(f"  Idle timeout  : {IDLE_TIMEOUT}s")
        self.logger.info(f"  Hard timeout  : {HARD_TIMEOUT}s")
        self.logger.info("=" * 60)


    # =======================================================================
    #  EVENT: Switch connects and sends its capabilities (Feature Reply)
    # =======================================================================
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """
        Called once when a switch first connects to the controller.
        We install a single "table-miss" flow rule with the lowest priority.

        TABLE-MISS RULE:
          match  = <everything>   (no specific fields = matches all packets)
          action = send to controller (OFPP_CONTROLLER)
          priority = 0  (lowest possible — only matches if nothing else does)

        This ensures that packets with no matching rule are forwarded to the
        controller via packet_in, rather than being silently dropped.
        """
        datapath = ev.msg.datapath
        ofproto  = datapath.ofproto
        parser   = datapath.ofproto_parser
        dpid     = datapath.id

        # Save the datapath so our monitor thread can reach this switch
        self.datapaths[dpid] = datapath
        self.logger.info(f"[+] Switch connected: dpid={dpid:#018x}")

        # Build an empty match (matches every packet)
        match = parser.OFPMatch()

        # Build the action: send packet to the controller
        # max_len = 65535 means "send the entire packet", not just the header
        actions = [
            parser.OFPActionOutput(
                ofproto.OFPP_CONTROLLER,
                ofproto.OFPCML_NO_BUFFER   # Do not buffer at switch
            )
        ]

        # Wrap actions in an instruction
        instructions = [
            parser.OFPInstructionActions(
                ofproto.OFPIT_APPLY_ACTIONS,
                actions
            )
        ]

        # Send the flow_mod message to the switch
        self._send_flow_mod(
            datapath    = datapath,
            priority    = 0,
            match       = match,
            instructions= instructions,
            idle_timeout= 0,   # 0 = never expire (table-miss must always be present)
            hard_timeout= 0
        )
        self.logger.info(f"  [S{dpid}] Table-miss rule installed.")


    # =======================================================================
    #  EVENT: packet_in — a packet arrived at a switch with no matching rule
    # =======================================================================
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        """
        Core of the learning switch logic.

        Steps:
          1. Parse the incoming packet to extract src/dst MAC.
          2. Learn: record src_mac → in_port in the mac table.
          3. Decide output port:
               - If dst_mac is known → use the learned port (unicast)
               - If unknown          → flood to all ports (broadcast)
          4. Install a flow rule so future packets with same dst_mac
             bypass the controller (go directly through the switch).
          5. Forward this specific packet using a packet_out message.
        """
        msg      = ev.msg
        datapath = msg.datapath
        ofproto  = datapath.ofproto
        parser   = datapath.ofproto_parser
        dpid     = datapath.id
        in_port  = msg.match['in_port']

        # --- Parse the Ethernet frame ----------------------------------------
        pkt     = packet.Packet(msg.data)
        eth_pkt = pkt.get_protocol(ethernet.ethernet)

        if eth_pkt is None:
            return   # Not an Ethernet frame, ignore

        dst_mac = eth_pkt.dst
        src_mac = eth_pkt.src

        # Ignore LLDP (Link Layer Discovery Protocol) packets
        # ethertype 0x88cc = LLDP
        if eth_pkt.ethertype == 0x88cc:
            return

        # --- Step 2: Learn src_mac → in_port ---------------------------------
        self.mac_table[dpid][src_mac] = in_port
        self.logger.debug(
            f"  [S{dpid}] Learned {_mac(src_mac)} → port {in_port}"
        )

        # --- Step 3: Determine output port -----------------------------------
        if dst_mac in self.mac_table[dpid]:
            out_port = self.mac_table[dpid][dst_mac]
            self.logger.info(
                f"  [S{dpid}] {_mac(src_mac)} → {_mac(dst_mac)} "
                f"via port {out_port} (unicast)"
            )
        else:
            out_port = ofproto.OFPP_FLOOD
            self.logger.info(
                f"  [S{dpid}] {_mac(src_mac)} → {_mac(dst_mac)} "
                f"via FLOOD (unknown dst)"
            )

        # --- Step 4: Install flow rule (only for unicast) --------------------
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(
                in_port = in_port,
                eth_dst = dst_mac,
                eth_src = src_mac
            )
            actions = [parser.OFPActionOutput(out_port)]
            instructions = [
                parser.OFPInstructionActions(
                    ofproto.OFPIT_APPLY_ACTIONS,
                    actions
                )
            ]
            self._send_flow_mod(
                datapath     = datapath,
                priority     = 1,         # Higher than table-miss (0)
                match        = match,
                instructions = instructions,
                idle_timeout = IDLE_TIMEOUT,
                hard_timeout = HARD_TIMEOUT,
                buffer_id    = msg.buffer_id
            )
            # Record when this rule was installed
            match_key = (in_port, src_mac, dst_mac)
            self.install_time[dpid][match_key] = time.time()
            self.logger.info(
                f"  [S{dpid}] Flow installed: "
                f"in_port={in_port}, "
                f"{_mac(src_mac)} → {_mac(dst_mac)}, "
                f"out_port={out_port}"
            )

        # --- Step 5: Send packet_out to forward this specific packet ---------
        # If the switch buffered the packet (buffer_id is set), we don't need
        # to re-send the raw data — just reference the buffer_id.
        if msg.buffer_id != ofproto.OFP_NO_BUFFER:
            # Packet is buffered at the switch; just reference it
            self._send_packet_out(
                datapath  = datapath,
                buffer_id = msg.buffer_id,
                in_port   = in_port,
                actions   = [parser.OFPActionOutput(out_port)],
                data      = None
            )
        else:
            # Packet was not buffered; send the raw data back
            self._send_packet_out(
                datapath  = datapath,
                buffer_id = ofproto.OFP_NO_BUFFER,
                in_port   = in_port,
                actions   = [parser.OFPActionOutput(out_port)],
                data      = msg.data
            )


    # =======================================================================
    #  Background thread: periodic stats polling loop
    # =======================================================================
    def _monitor_loop(self):
        """
        Runs forever in a background green-thread.
        Every POLL_INTERVAL seconds:
          1. Send FlowStatsRequest to every known switch.
          2. Wait (the reply is handled in _flow_stats_reply_handler).
          3. After receiving all replies, call _print_flow_report().
        """
        self.logger.info("[Monitor] Stats polling thread started.")
        while True:
            hub.sleep(POLL_INTERVAL)
            for dpid, datapath in list(self.datapaths.items()):
                self._request_flow_stats(datapath)
            # Give a short pause for replies to arrive, then print report
            hub.sleep(2)
            self._print_flow_report()


    # =======================================================================
    #  Send FlowStatsRequest to one switch
    # =======================================================================
    def _request_flow_stats(self, datapath):
        """
        Ask a switch: "Tell me all the flow entries in your flow table."
        The switch will reply with an EventOFPFlowStatsReply event.

        OFPST_FLOW: request flow statistics (not aggregate, not port stats)
        table_id  : OFPTT_ALL = request stats from all tables
        out_port  : OFPP_ANY  = don't filter by output port
        """
        parser  = datapath.ofproto_parser
        ofproto = datapath.ofproto

        request = parser.OFPFlowStatsRequest(
            datapath  = datapath,
            flags     = 0,
            table_id  = ofproto.OFPTT_ALL,
            out_port  = ofproto.OFPP_ANY,
            out_group = ofproto.OFPG_ANY,
            cookie    = 0,
            cookie_mask = 0,
            match     = parser.OFPMatch()   # empty match = request all flows
        )
        datapath.send_msg(request)
        self.logger.debug(f"[Monitor] Stats request sent → dpid={datapath.id:#018x}")


    # =======================================================================
    #  EVENT: FlowStatsReply — switch sends back its flow table entries
    # =======================================================================
    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        """
        Called when a switch responds to our FlowStatsRequest.
        ev.msg.body = list of OFPFlowStats objects, one per flow entry.

        Each OFPFlowStats has:
          - priority       : rule priority
          - match          : what criteria this rule matches
          - instructions   : what to do (list of OFPInstruction)
          - packet_count   : how many packets have matched this rule
          - byte_count     : how many bytes have matched
          - duration_sec   : how long this rule has been installed (seconds)
          - idle_timeout   : configured idle timeout
          - hard_timeout   : configured hard timeout
          - table_id       : which flow table (usually 0)
        """
        dpid = ev.msg.datapath.id
        body = ev.msg.body

        # Store the raw stats for this switch (replace previous snapshot)
        self.flow_stats_store[dpid] = sorted(
            body,
            key=lambda f: (f.priority, f.duration_sec),
            reverse=True
        )
        self.logger.debug(
            f"[Monitor] Stats received: dpid={dpid:#018x}, "
            f"{len(body)} flow entries"
        )


    # =======================================================================
    #  Print the formatted Flow Table Report to terminal
    # =======================================================================
    def _print_flow_report(self):
        """
        Iterates over every known switch and every stored flow entry.
        Classifies each rule as ACTIVE or UNUSED.
        Prints a clear, readable report.

        CLASSIFICATION LOGIC:
          ACTIVE  → packet_count >= ACTIVE_THRESH
                    (the rule has matched at least one real packet)
          UNUSED  → packet_count < ACTIVE_THRESH
                    (the rule exists but no traffic has hit it yet,
                     OR it's the table-miss rule with 0 real matches)
        """
        if not self.flow_stats_store:
            self.logger.info("[Report] No stats yet. Waiting for switches...")
            return

        now = time.time()
        total_active = 0
        total_unused = 0

        print("\n" + "=" * 70)
        print(f"  FLOW TABLE REPORT  |  {time.strftime('%H:%M:%S')}")
        print("=" * 70)

        for dpid in sorted(self.flow_stats_store.keys()):
            entries = self.flow_stats_store[dpid]
            if not entries:
                continue

            print(f"\n  Switch S{dpid} (dpid={dpid:#018x})")
            print(f"  {'Pri':>4}  {'Match':<36}  {'Pkts':>8}  {'Bytes':>10}  "
                  f"{'Age(s)':>7}  {'Status':<8}")
            print("  " + "-" * 66)

            for stat in entries:
                pkt_count  = stat.packet_count
                byte_count = stat.byte_count
                duration   = stat.duration_sec
                priority   = stat.priority

                # Build a short human-readable match string
                match_str = self._format_match(stat.match)

                # Classify
                if pkt_count >= ACTIVE_THRESH:
                    status = "ACTIVE"
                    total_active += 1
                else:
                    status = "UNUSED"
                    total_unused += 1

                print(
                    f"  {priority:>4}  {match_str:<36}  "
                    f"{pkt_count:>8}  {byte_count:>10}  "
                    f"{duration:>7}  {status:<8}"
                )

        print("\n" + "-" * 70)
        print(
            f"  SUMMARY: {total_active} ACTIVE rules, "
            f"{total_unused} UNUSED rules, "
            f"{total_active + total_unused} total"
        )
        print("=" * 70 + "\n")


    # =======================================================================
    #  Helper: format an OFPMatch into a short readable string
    # =======================================================================
    def _format_match(self, match):
        """
        OFPMatch is a dictionary-like object.
        We pull out the fields we care about and format them compactly.
        """
        parts = []
        # in_port
        if 'in_port' in match:
            parts.append(f"port={match['in_port']}")
        # Ethernet src/dst
        if 'eth_src' in match:
            parts.append(f"src={match['eth_src'][-5:]}")   # last 5 chars of MAC
        if 'eth_dst' in match:
            parts.append(f"dst={match['eth_dst'][-5:]}")
        # IPv4 src/dst
        if 'ipv4_src' in match:
            parts.append(f"ip_src={match['ipv4_src']}")
        if 'ipv4_dst' in match:
            parts.append(f"ip_dst={match['ipv4_dst']}")

        return ", ".join(parts) if parts else "<table-miss>"


    # =======================================================================
    #  Helper: send a flow_mod message (install a rule into a switch)
    # =======================================================================
    def _send_flow_mod(self, datapath, priority, match, instructions,
                       idle_timeout=0, hard_timeout=0, buffer_id=None):
        """
        Constructs and sends an OFPFlowMod message.

        OFPFlowMod fields:
          command      : OFPFC_ADD = add a new rule
          idle_timeout : remove after N seconds of inactivity (0 = never)
          hard_timeout : remove after N seconds regardless   (0 = never)
          priority     : higher wins when multiple rules match
          buffer_id    : if set, apply rule to buffered packet immediately
          match        : criteria struct
          instructions : list of what-to-do structs
        """
        ofproto = datapath.ofproto
        parser  = datapath.ofproto_parser

        kwargs = dict(
            datapath     = datapath,
            command      = ofproto.OFPFC_ADD,
            idle_timeout = idle_timeout,
            hard_timeout = hard_timeout,
            priority     = priority,
            match        = match,
            instructions = instructions
        )
        if buffer_id is not None and buffer_id != ofproto.OFP_NO_BUFFER:
            kwargs['buffer_id'] = buffer_id

        mod = parser.OFPFlowMod(**kwargs)
        datapath.send_msg(mod)


    # =======================================================================
    #  Helper: send a packet_out (forward a specific packet)
    # =======================================================================
    def _send_packet_out(self, datapath, buffer_id, in_port, actions, data):
        """
        OFPPacketOut: tells the switch what to do with a specific packet.
        Used for the first packet that triggered packet_in, before a
        flow rule is installed (or for flooded packets that don't get rules).
        """
        parser  = datapath.ofproto_parser
        ofproto = datapath.ofproto

        out = parser.OFPPacketOut(
            datapath    = datapath,
            buffer_id   = buffer_id,
            in_port     = in_port,
            actions     = actions,
            data        = data
        )
        datapath.send_msg(out)
