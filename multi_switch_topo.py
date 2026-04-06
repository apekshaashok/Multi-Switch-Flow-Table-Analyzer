#!/usr/bin/env python3
"""
=============================================================================
  Multi-Switch Topology — Mininet Script
  Course   : Computer Networks (UE24CS252B)
=============================================================================

TOPOLOGY:
                   [Ryu Controller]
                         |
         ┌───────────────┼───────────────┐
        S1              S2              S3
       /  \            /  \            /  \
      H1   H2         H3   H4         H5   H6

  - 3 OpenFlow switches (s1, s2, s3) in a linear chain
  - 2 hosts per switch (6 hosts total)
  - S1 -- S2 -- S3 (inter-switch links)
  - Remote Ryu controller at 127.0.0.1:6633

HOW TO RUN:
  Terminal 1 (start Ryu controller first):
    ryu-manager flow_analyzer_controller.py --verbose

  Terminal 2 (start this topology):
    sudo python3 multi_switch_topo.py

  OR with bandwidth limits for iperf testing:
    sudo python3 multi_switch_topo.py --bw 10
=============================================================================
"""

import argparse
import time
from mininet.net   import Mininet
from mininet.node  import RemoteController, OVSKernelSwitch
from mininet.link  import TCLink
from mininet.topo  import Topo
from mininet.log   import setLogLevel, info
from mininet.cli   import CLI


# ===========================================================================
#  Custom Topology Class
# ===========================================================================
class MultiSwitchTopo(Topo):
    """
    Defines the network topology.
    Mininet builds the virtual network from this description.

    Topo.addSwitch()  — adds a virtual OVS switch
    Topo.addHost()    — adds a virtual host (Linux network namespace)
    Topo.addLink()    — creates a virtual Ethernet link between two nodes
    """

    def build(self, bw=None):
        """
        bw (int or None): optional bandwidth limit in Mbps for all links.
                          Used when running iperf throughput tests.
        """
        link_opts = {}
        if bw:
            link_opts = {'bw': bw, 'delay': '5ms', 'loss': 0}

        # --- Add 3 switches ------------------------------------------------
        # protocols=OpenFlow13: tell OVS to use OpenFlow 1.3
        s1 = self.addSwitch('s1', protocols='OpenFlow13')
        s2 = self.addSwitch('s2', protocols='OpenFlow13')
        s3 = self.addSwitch('s3', protocols='OpenFlow13')

        # --- Add 6 hosts (2 per switch) ------------------------------------
        # ip= assigns a static IP to each host's eth0 interface
        # defaultRoute= sets the default gateway (the switch's management IP;
        #               for our experiments we don't need routing so set to s1)
        h1 = self.addHost('h1', ip='10.0.0.1/24')
        h2 = self.addHost('h2', ip='10.0.0.2/24')
        h3 = self.addHost('h3', ip='10.0.0.3/24')
        h4 = self.addHost('h4', ip='10.0.0.4/24')
        h5 = self.addHost('h5', ip='10.0.0.5/24')
        h6 = self.addHost('h6', ip='10.0.0.6/24')

        # --- Connect hosts to their switches --------------------------------
        #   addLink(node_a, node_b, **opts)
        #   port1= / port2= lets us pin which port number is used
        #   (predictable ports make flow table reading easier)
        self.addLink(h1, s1, port1=1, port2=1, **link_opts)
        self.addLink(h2, s1, port1=1, port2=2, **link_opts)

        self.addLink(h3, s2, port1=1, port2=1, **link_opts)
        self.addLink(h4, s2, port1=1, port2=2, **link_opts)

        self.addLink(h5, s3, port1=1, port2=1, **link_opts)
        self.addLink(h6, s3, port1=1, port2=2, **link_opts)

        # --- Connect switches to each other (data plane) --------------------
        #   s1 port3 ↔ s2 port3  (inter-switch link 1)
        #   s2 port4 ↔ s3 port3  (inter-switch link 2)
        self.addLink(s1, s2, port1=3, port2=3, **link_opts)
        self.addLink(s2, s3, port1=4, port2=3, **link_opts)


# ===========================================================================
#  Main: build network and run interactive CLI
# ===========================================================================
def run(bw=None):
    setLogLevel('info')

    # Build the topology object
    topo = MultiSwitchTopo(bw=bw)

    # Create the Mininet network
    #   controller = RemoteController: Mininet will connect to our Ryu app
    #   switch     = OVSKernelSwitch : Open vSwitch (OpenFlow capable)
    #   link       = TCLink          : Links that support traffic control (bw, delay)
    #   autoSetMacs= True            : Assign clean sequential MAC addresses
    net = Mininet(
        topo       = topo,
        controller = None,          # We add it manually below
        switch     = OVSKernelSwitch,
        link       = TCLink,
        autoSetMacs= True
    )

    # Add remote controller (Ryu running on localhost, port 6633)
    c0 = net.addController(
        'c0',
        controller = RemoteController,
        ip         = '127.0.0.1',
        port       = 6633
    )

    # Start the network (brings up switches, hosts, links)
    net.start()

    info("\n" + "=" * 60 + "\n")
    info("  Multi-Switch Flow Table Analyzer Topology\n")
    info("  Hosts  : h1(10.0.0.1), h2(10.0.0.2), h3(10.0.0.3)\n")
    info("           h4(10.0.0.4), h5(10.0.0.5), h6(10.0.0.6)\n")
    info("  Switches: s1 -- s2 -- s3  (linear chain)\n")
    info("  Controller: 127.0.0.1:6633 (Ryu)\n")
    info("=" * 60 + "\n")

    # Wait a moment for OVS to connect to the Ryu controller
    info("  [*] Waiting 3s for controller connection...\n")
    time.sleep(3)

    # Quick connectivity test
    info("  [*] Running pingall to verify basic connectivity...\n")
    net.pingAll()

    info("\n  [*] Network ready. Entering Mininet CLI.\n")
    info("  Useful commands:\n")
    info("    pingall              - test all-pairs connectivity\n")
    info("    h1 ping h6           - ping from h1 to h6\n")
    info("    h1 iperf -s &        - start iperf server on h1\n")
    info("    h6 iperf -c 10.0.0.1 - run iperf client from h6 to h1\n")
    info("    sh ovs-ofctl dump-flows s1  - view s1 flow table directly\n")
    info("    exit                 - stop the network\n\n")

    # Drop into interactive Mininet CLI
    CLI(net)

    # Cleanup when CLI exits
    net.stop()
    info("  [*] Network stopped and cleaned up.\n")


# ===========================================================================
#  Entry point
# ===========================================================================
if __name__ == '__main__':
    parser = argparse.ArgumentParser(
        description='Multi-Switch SDN Topology for Flow Table Analysis'
    )
    parser.add_argument(
        '--bw', type=int, default=None,
        help='Optional link bandwidth in Mbps (e.g., --bw 10)'
    )
    args = parser.parse_args()
    run(bw=args.bw)
