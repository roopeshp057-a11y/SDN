#!/usr/bin/env python3
"""Ryu controller for dynamic traffic classification in an SDN network."""

from datetime import datetime

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib import hub
from ryu.lib.packet import arp
from ryu.lib.packet import ethernet
from ryu.lib.packet import ether_types
from ryu.lib.packet import icmp
from ryu.lib.packet import ipv4
from ryu.lib.packet import packet
from ryu.lib.packet import tcp
from ryu.lib.packet import udp
from ryu.ofproto import ofproto_v1_3


class TrafficClassificationController(app_manager.RyuApp):
    """OpenFlow 1.3 learning switch with traffic classification."""

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(TrafficClassificationController, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.flow_records = {}
        self.protocol_counts = {
            "TCP": 0,
            "UDP": 0,
            "ICMP": 0,
            "ARP": 0,
            "Others": 0,
        }
        self.total_packets = 0
        self.monitor_thread = hub.spawn(self._monitor)

    def _monitor(self):
        """Periodically display traffic distribution statistics."""
        while True:
            hub.sleep(10)
            self._print_statistics()

    def _print_statistics(self):
        """Print a formatted protocol distribution table."""
        total = self.total_packets
        print("\n" + "=" * 78)
        print("TRAFFIC CLASSIFICATION SUMMARY")
        print("=" * 78)
        print(f"{'Protocol':<15}{'Packet Count':<20}{'Percentage Share':<20}")
        print("-" * 78)

        for protocol in ("TCP", "UDP", "ICMP", "ARP", "Others"):
            count = self.protocol_counts[protocol]
            share = (count / total * 100.0) if total else 0.0
            print(f"{protocol:<15}{count:<20}{share:>7.2f}%")

        print("-" * 78)
        print(f"{'Total Packets':<15}{total:<20}")
        print(f"{'Flow Count':<15}{len(self.flow_records):<20}")
        print("=" * 78 + "\n")

    def add_flow(self, datapath, priority, match, actions, idle_timeout=60, hard_timeout=120):
        """Install a flow entry on the switch."""
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        instructions = [
            parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)
        ]
        flow_mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=instructions,
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout,
        )
        datapath.send_msg(flow_mod)
        self.logger.info("[INFO] Flow Installed")

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        """Install the table-miss flow when a switch connects."""
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        self.mac_to_port.setdefault(datapath.id, {})
        self.logger.info("[INFO] Switch connected: DPID=%s", datapath.id)

        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, priority=0, match=match, actions=actions, idle_timeout=0, hard_timeout=0)

    def _classify_protocol(self, pkt):
        """Return the traffic class and IP protocol number when available."""
        if pkt.get_protocol(arp.arp):
            return "ARP", None

        ipv4_pkt = pkt.get_protocol(ipv4.ipv4)
        if ipv4_pkt:
            if pkt.get_protocol(tcp.tcp):
                return "TCP", ipv4_pkt.proto
            if pkt.get_protocol(udp.udp):
                return "UDP", ipv4_pkt.proto
            if pkt.get_protocol(icmp.icmp):
                return "ICMP", ipv4_pkt.proto
            return "Others", ipv4_pkt.proto

        return "Others", None

    def _update_statistics(self, src, dst, protocol_name, dpid):
        """Update flow-level and protocol-level statistics."""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        flow_key = (src, dst, protocol_name, dpid)

        self.total_packets += 1
        self.protocol_counts[protocol_name] += 1

        if flow_key not in self.flow_records:
            self.flow_records[flow_key] = {
                "source_mac": src,
                "destination_mac": dst,
                "protocol_type": protocol_name,
                "packet_count": 1,
                "switch_dpid": dpid,
                "timestamp": timestamp,
            }
            self.logger.info("[INFO] New Flow Detected")
            print("NEW FLOW DETECTED")
        else:
            self.flow_records[flow_key]["packet_count"] += 1
            self.flow_records[flow_key]["timestamp"] = timestamp

        self.logger.info("[INFO] Statistics Updated")

    def _build_match(self, parser, in_port, src, dst, eth_type, ip_proto):
        """Create an OpenFlow match entry for the learned flow."""
        match_fields = {
            "in_port": in_port,
            "eth_src": src,
            "eth_dst": dst,
        }

        if eth_type is not None:
            match_fields["eth_type"] = eth_type

        if eth_type == ether_types.ETH_TYPE_IP and ip_proto is not None:
            match_fields["ip_proto"] = ip_proto

        return parser.OFPMatch(**match_fields)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        """Handle Packet-In events for learning, classification, and forwarding."""
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match["in_port"]
        dpid = datapath.id

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)

        if eth is None:
            return

        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        dst = eth.dst
        src = eth.src

        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port

        protocol_name, ip_proto = self._classify_protocol(pkt)
        self.logger.info("[INFO] Packet received: DPID=%s SRC=%s DST=%s IN_PORT=%s", dpid, src, dst, in_port)
        self.logger.info("[INFO] Protocol identified: %s", protocol_name)

        self._update_statistics(src, dst, protocol_name, dpid)

        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        if out_port != ofproto.OFPP_FLOOD:
            match = self._build_match(parser, in_port, src, dst, eth.ethertype, ip_proto)
            self.add_flow(
                datapath=datapath,
                priority=100,
                match=match,
                actions=actions,
                idle_timeout=60,
                hard_timeout=120,
            )

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        packet_out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=msg.buffer_id,
            in_port=in_port,
            actions=actions,
            data=data,
        )
        datapath.send_msg(packet_out)


if __name__ == "__main__":
    print("Run this controller with: ryu-manager traffic_classification_controller.py")
