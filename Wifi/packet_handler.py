# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Legacy scapy-based packet sniffer.

This module is kept for backwards compatibility.
It provides a simple interactive packet handler using scapy.

Usage:
    from Wifi.packet_handler import interactive_sniffer
    interactive_sniffer()
"""

from __future__ import annotations

import argparse
import sys
import uuid
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from utils.logger import get_logger
from utils import run_task as rt
from utils.storage import private_directory, private_open, contained_path

RESULTS_PATH = str(rt.get_results_root() / "Wifi" / "captures")


def handle_arp(packet: object) -> None:
    print("Handling ARP packet")


def handle_ip(packet: object) -> None:
    print("Handling IP packet")


def handle_packet(packet: object) -> None:
    try:
        layer = packet.getlayer(1)
        name = layer.name
    except Exception:
        print("Unknown packet")
        return

    match name:
        case "ARP":
            handle_arp(packet)
        case "IP":
            handle_ip(packet)
        case _:
            print(f"No handler for layer: {name}")


def interactive_sniffer() -> rt.ProcessRecord | None:
    """Schedule capture through the same lifecycle as every other long task."""
    pkt_filter = input("Filter [empty all]: ").strip() or None
    directory = private_directory(rt.get_results_root() / "Wifi" / "captures")
    output = directory / f"packet_handler_{uuid.uuid4().hex[:12]}.cap"
    command = [sys.executable, str(Path(__file__).resolve()), "--capture", str(output)]
    if pkt_filter:
        command.extend(["--filter", pkt_filter])
    try:
        return rt.runBackground(command, directory)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Could not schedule capture: {type(exc).__name__}; check scapy and capture privileges.")
        return None


def _capture(output: Path, pkt_filter: str | None) -> None:
    from scapy.all import sniff, PcapWriter

    output = contained_path(output, rt.get_results_root())
    # Reserve as a private new file before Scapy opens it for streaming writes.
    with private_open(output):
        pass
    with PcapWriter(str(output), append=True, sync=True) as writer:
        sniff(filter=pkt_filter, prn=writer.write, timeout=300, store=False)
    get_logger().info("Capture finished at %s", output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Managed Netspion lab capture")
    parser.add_argument("--capture", type=Path)
    parser.add_argument("--filter")
    options = parser.parse_args()
    if options.capture:
        _capture(options.capture, options.filter)
    else:
        interactive_sniffer()
