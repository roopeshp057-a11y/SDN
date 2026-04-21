#!/usr/bin/env python3
"""Mininet topology for the Traffic Classification System project."""

from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import OVSKernelSwitch, RemoteController


def build_network():
    """Create and start the Mininet topology."""
    net = Mininet(
        controller=RemoteController,
        switch=OVSKernelSwitch,
        link=TCLink,
        autoSetMacs=True,
        autoStaticArp=False,
    )

    print("*** Adding remote controller")
    controller = net.addController(
        "c0",
        controller=RemoteController,
        ip="127.0.0.1",
        port=6653,
    )

    print("*** Adding switch")
    switch = net.addSwitch("s1", cls=OVSKernelSwitch, protocols="OpenFlow13")

    print("*** Adding hosts")
    hosts = [net.addHost(f"h{i}") for i in range(1, 5)]

    print("*** Creating links")
    for host in hosts:
        net.addLink(host, switch)

    print("*** Starting network")
    net.build()
    controller.start()
    switch.start([controller])

    print("*** Network is ready")
    print("*** Hosts available:", " ".join(host.name for host in hosts))
    print("*** Use 'pingall', 'iperf h1 h2', and 'iperf -u h1 h2' for testing")

    CLI(net)

    print("*** Stopping network")
    net.stop()


if __name__ == "__main__":
    setLogLevel("info")
    build_network()
