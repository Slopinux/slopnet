#!/usr/bin/env python3
"""QEMU test of `slopnet dhcp` against a server that changes its mind.

Boots the slopnet lease image through run-qemu.sh. Its virtio card is connected to this
program, which is the whole network: the DHCP server and the routers, on raw Ethernet frames.
So it decides what is in each answer, and it sees every request. The guest runs the
commands that come over the serial console (tests/slopnet/guest-lease). Nothing leaves this
computer.

Environment: BUILD, KERNEL, PYTHON, INITRAMFS, TIMEOUT as for run-qemu.sh; RUN_QEMU, its path.
Exit status: 0 if every check passed and the machine switched itself off.
"""

from __future__ import annotations

import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

BUILD = Path(os.environ["BUILD"]).resolve()
LABEL = "QEMU boot (slopnet lease)"
MAC = bytes.fromhex("525400123456")
BROADCAST = b"\xff" * 6
DISCOVER, OFFER, REQUEST, ACK, NAK = 1, 2, 3, 5, 6
TYPES = {DISCOVER: "discover", REQUEST: "request"}
failures = 0
checks = 0

ip = socket.inet_aton
text = socket.inet_ntoa


def check(name: str, condition: object, detail: object = "") -> None:
    global failures, checks
    checks += 1
    if condition:
        print(f"slopnet-lease-test: PASS: {name}")
    else:
        failures += 1
        print(f"slopnet-lease-test: FAIL: {name}: {detail}", file=sys.stderr)


def checksum(data: bytes) -> int:
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


def ipv4(source: bytes, target: bytes, protocol: int, data: bytes) -> bytes:
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(data), 0, 0, 64, protocol, 0,
                       source, target)
    return head[:10] + struct.pack("!H", checksum(head)) + head[12:] + data


class Request:
    """A DHCP message of the client, with the time and the addresses of its IP packet."""

    def __init__(self, source: bytes, target: bytes, data: bytes) -> None:
        self.when = time.monotonic()
        self.source, self.target, self.data = text(source), text(target), data
        self.ciaddr = text(data[12:16])
        self.options: dict[int, bytes] = {}
        at = 240
        while at < len(data) and data[at] != 255:
            if data[at] == 0:
                at += 1
                continue
            self.options[data[at]] = data[at + 2:at + 2 + data[at + 1]]
            at += 2 + data[at + 1]
        self.type = self.options[53][0]

    def __repr__(self) -> str:
        wanted = text(self.options.get(50, bytes(4)))
        return (f"{TYPES.get(self.type, self.type)} {self.source}->{self.target} "
                f"ciaddr={self.ciaddr} requested={wanted}")


class Network:
    """The other end of the cable. The attributes say what the server answers."""

    def __init__(self, directory: Path) -> None:
        self.guest = str(directory / "guest")
        here = str(directory / "network")
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.sock.bind(here)
        self.sock.settimeout(0.2)
        self.options = (f"-netdev dgram,id=net,local.type=unix,local.path={self.guest},"
                        f"remote.type=unix,remote.path={here} "
                        f"-device virtio-net-pci,netdev=net,id=card,mac={MAC.hex(':')}")
        self.server = "192.168.7.1"
        self.address = "192.168.7.50"
        self.mask = "255.255.255.0"
        self.router: str | None = "192.168.7.1"
        self.dns: str | None = "192.168.7.1"
        # The renewal after 5 s is what most checks wait for.
        self.times = (20, 5, 15)
        self.answers = {DISCOVER: OFFER, REQUEST: ACK}
        self.requests: list[Request] = []
        self.pings: list[tuple[str, str]] = []
        self.running = True
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def mac_of(self, address: str) -> bytes:
        return b"\2\0" + ip(address)

    def send(self, source: str, target: bytes, kind: int, data: bytes) -> None:
        try:
            self.sock.sendto(target + self.mac_of(source) + struct.pack("!H", kind) + data,
                             self.guest)
        except OSError:
            pass  # the machine is gone

    def serve(self) -> None:
        while self.running:
            try:
                frame = self.sock.recv(65536)
            except socket.timeout:
                continue
            kind, data = frame[12:14], frame[14:]
            if kind == b"\x08\x06" and data[6:8] == b"\0\1":
                self.arp(data)
            elif kind == b"\x08\0":
                self.ipv4(frame[:6], data)

    def arp(self, data: bytes) -> None:
        """Every address but the guest's own and unused ones is here: x.x.x.1 and x.x.x.2."""
        wanted = text(data[24:28])
        if wanted.endswith((".1", ".2")):
            self.send(wanted, data[8:14], 0x806,
                      data[:6] + b"\0\2" + self.mac_of(wanted) + data[24:28] + data[8:18])

    def ipv4(self, to: bytes, data: bytes) -> None:
        source, target = data[12:16], data[16:20]
        body = data[(data[0] & 15) * 4:struct.unpack("!H", data[2:4])[0]]
        if data[9] == 1 and body[0] == 8:
            # A router answers for the whole world, and notes which one was asked.
            router = text(to[2:])
            self.pings.append((router, text(target)))
            answer = b"\0\0\0\0" + body[4:]
            answer = answer[:2] + struct.pack("!H", checksum(answer)) + answer[4:]
            self.send(router, MAC, 0x800, ipv4(target, source, 1, answer))
        elif data[9] == 17 and body[2:4] == struct.pack("!H", 67):
            request = Request(source, target, body[8:])
            self.requests.append(request)
            kind = self.answers.get(request.type)
            if kind is not None:
                self.reply(request, kind)

    def reply(self, request: Request, kind: int) -> None:
        options = [(53, bytes([kind])), (54, ip(self.server))]
        address = bytes(4)
        if kind != NAK:
            address = ip(self.address)
            options += [(code, struct.pack("!I", seconds))
                        for code, seconds in zip((51, 58, 59), self.times) if seconds]
            options += [(1, ip(self.mask))]
            options += [(code, ip(value)) for code, value in ((3, self.router), (6, self.dns))
                        if value is not None]
        data = (b"\2\1\6\0" + request.data[4:8] + b"\0\0\x80\0" + bytes(4) + address + bytes(8)
                + request.data[28:44] + bytes(192) + b"\x63\x82\x53\x63"
                + b"".join(bytes([code, len(value)]) + value for code, value in options)
                + b"\xff")
        # The checksum of UDP is optional over IPv4: 0 says that there is none.
        udp = struct.pack("!HHHH", 67, 68, 8 + len(data), 0) + data
        self.send(self.server, BROADCAST, 0x800, ipv4(ip(self.server), b"\xff" * 4, 17, udp))

    def close(self) -> None:
        self.running = False
        self.thread.join()
        self.sock.close()


class Guest:
    """The machine: its serial console, and what each unit wrote there."""

    def __init__(self, network: Network) -> None:
        env = dict(os.environ)
        env.update({
            "QEMU_NET": network.options,
            "LABEL": LABEL,
            "BANNER": "ready",
            "BANNER_PREFIX": "[selftest] ",
            "BANNER_WHOLE": "1",
            "EXPECT": "poweroff",
        })
        self.runner = subprocess.Popen(["sh", os.environ["RUN_QEMU"], "test"], env=env,
                                       stdin=subprocess.PIPE)
        self.started = time.monotonic()
        self.log: Path | None = None

    def lines(self, unit: str) -> list[str]:
        """What a unit has written so far. A line that is not finished does not count."""
        if self.log is None:
            found = list((BUILD / "logs").glob(f"qemu-test-*-{self.runner.pid}.log"))
            self.log = max(found, key=lambda path: path.stat().st_mtime, default=None)
            if self.log is None:
                return []
        whole = self.log.read_bytes().decode(errors="replace").rpartition("\n")[0]
        prefix = f"[{unit}] "
        return [line[len(prefix):] for line in whole.replace("\r", "").split("\n")
                if line.startswith(prefix)]

    def said(self) -> list[str]:
        """The messages of `slopnet dhcp`."""
        return [line.removeprefix("slopnet dhcp: eth0: ") for line in self.lines("dhcp")]

    def wait(self, condition, limit: float) -> bool:
        """Wait until condition() holds. An ended machine cannot change any more."""
        end = time.monotonic() + limit
        while not condition():
            if self.runner.poll() is not None or time.monotonic() > end:
                return bool(condition())
            time.sleep(0.05)
        return True

    def run(self, command: str) -> list[str]:
        """The lines that a command wrote to its output."""
        before = len(self.lines("selftest"))
        self.runner.stdin.write(command.encode() + b"\n")
        self.runner.stdin.flush()

        def ended() -> bool:
            return any(line.startswith("end ") for line in self.lines("selftest")[before:])
        if not self.wait(ended, 30):
            raise RuntimeError(f"no end of '{command}': {self.lines('selftest')[before:]}")
        return [line for line in self.lines("selftest")[before:] if not line.startswith("end ")]

    def addresses(self) -> list[str]:
        return [line.split()[2] for line in self.run("slopnet addr show eth0")
                if line.startswith("eth0 inet ")]

    def routers(self) -> list[str]:
        """The gateway of each IPv4 default route."""
        return [line.split()[2].removeprefix("via=") for line in self.run("slopnet route")
                if line.startswith("inet default ")]

    def nameservers(self) -> list[str]:
        return [line.split()[1] for line in self.run("cat /etc/resolv.conf")
                if line.startswith("nameserver ")]

    def state(self) -> tuple[list[str], list[str], list[str]]:
        return self.addresses(), self.routers(), self.nameservers()


def renewed(guest: Guest, network: Network, limit: float = 12) -> bool:
    """Wait for the next request to renew the lease and for what it changes."""
    before = len(network.requests)
    if not guest.wait(lambda: len(network.requests) > before, limit):
        return False
    time.sleep(1)
    return True


def test_renewal(guest: Guest, network: Network) -> None:
    """A renewed lease with another router, mask or name server."""
    guest.wait(lambda: "bound 192.168.7.50/24 via 192.168.7.1 lease 20" in guest.said(), 30)
    state = guest.state()
    check("the first lease is set",
          state == (["192.168.7.50/24"], ["192.168.7.1"], ["192.168.7.1"]), state)

    network.router = "192.168.7.2"
    renewed(guest, network)
    state = guest.state()
    check("a new router replaces the old one",
          state == (["192.168.7.50/24"], ["192.168.7.2"], ["192.168.7.1"]), state)
    check("the log names the new router",
          guest.said()[-1] == "bound 192.168.7.50/24 via 192.168.7.2 lease 20", guest.said())
    network.pings.clear()
    guest.run("slopnet ping -c 1 -W 2 8.8.8.8")
    check("the new router gets the packets", network.pings == [("192.168.7.2", "8.8.8.8")],
          network.pings)

    network.mask = "255.255.255.128"
    renewed(guest, network)
    state = guest.state()
    check("a new mask replaces the old one, and the route stays",
          state == (["192.168.7.50/25"], ["192.168.7.2"], ["192.168.7.1"]), state)
    network.mask = "255.255.0.0"
    network.dns = "192.168.7.2"
    renewed(guest, network)
    state = guest.state()
    check("a shorter mask and another name server replace the old ones",
          state == (["192.168.7.50/16"], ["192.168.7.2"], ["192.168.7.2"]), state)

    network.router = None
    renewed(guest, network)
    state = guest.state()
    check("without a router in the lease the old route goes",
          state == (["192.168.7.50/16"], [], ["192.168.7.2"]), state)
    check("the log names no router", guest.said()[-1] == "bound 192.168.7.50/16 lease 20",
          guest.said())

    # A router that the kernel refuses: the broadcast address. slopinit reads the errors and
    # the output of a unit from two pipes, so their order is not certain.
    network.router = "192.168.255.255"
    renewed(guest, network)
    said = guest.said()
    check("the log says that a route was refused, and does not claim it",
          guest.routers() == [] and "bound 192.168.7.50/16 lease 20" in said[-2:] and
          any("route add default via 192.168.255.255: " in line for line in said[-2:]), said)

    # Another default route is not ours to replace.
    network.router = None
    renewed(guest, network)
    guest.run("slopnet route add default via 192.168.7.2 dev eth0")
    network.router = "192.168.7.1"
    renewed(guest, network)
    said = guest.said()
    check("a default route of somebody else stays, and the log says so",
          guest.routers() == ["192.168.7.2"] and
          any("there is another default route" in line for line in said[-2:]) and
          "bound 192.168.7.50/16 lease 20" in said[-2:], said)
    guest.run("slopnet route del default via 192.168.7.2 dev eth0")

    # The end of a lease whose mask has changed, without any answer.
    renewed(guest, network)
    network.answers = {}
    check("the log says when the lease has ended",
          guest.wait(lambda: guest.said()[-1] == "lease of 192.168.7.50 ended; address removed",
                     30), guest.said())
    state = guest.state()
    check("at the end of the lease everything of it goes", state == ([], [], ["192.0.2.53"]),
          state)


def test_quiet(guest: Guest, network: Network) -> None:
    """Renewals that change nothing, and leases of a second."""
    network.answers = {DISCOVER: OFFER, REQUEST: ACK}
    network.times, network.mask = (20, 5, 15), "255.255.255.0"
    bound = "bound 192.168.7.50/24 via 192.168.7.1 lease 20"
    # The wait between two discovers may have grown to 64 s.
    guest.wait(lambda: guest.said()[-1] == bound, 70)
    before = len(guest.said())
    inode = guest.run("stat /etc/resolv.conf")
    renewed(guest, network)
    renewed(guest, network)
    check("a renewal that changes nothing says nothing", len(guest.said()) == before,
          guest.said()[before:])
    check("and does not write /etc/resolv.conf", guest.run("stat /etc/resolv.conf") == inode,
          inode)
    guest.run("slopnet route del default via 192.168.7.1 dev eth0")
    renewed(guest, network)
    check("but it sets a route again that somebody has deleted",
          guest.routers() == ["192.168.7.1"] and len(guest.said()) == before, guest.said())

    network.times = (1, 0, 0)
    renewed(guest, network)
    count, before = len(network.requests), len(guest.said())
    time.sleep(21)
    count = len(network.requests) - count
    check("a lease of 1 s is renewed every 5 s", 3 <= count <= 5, count)
    check("without a message or a write", len(guest.said()) == before and
          guest.run("stat /etc/resolv.conf") == inode, guest.said()[before:])
    check("and the address stays", guest.addresses() == ["192.168.7.50/24"], guest.addresses())


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="slopnet-") as directory:
        network = Network(Path(directory))
        guest = Guest(network)
        try:
            if not guest.wait(lambda: "ready" in guest.lines("selftest"), 120):
                raise RuntimeError("the guest is not ready")
            test_renewal(guest, network)
            test_quiet(guest, network)
            guest.runner.stdin.write(b"slopctl poweroff\n")
            guest.runner.stdin.flush()
        except (RuntimeError, OSError) as error:
            check("the test reached its end", False, error)
            guest.runner.stdin.close()
        status = guest.runner.wait()
        network.close()
    print(f"slopnet-lease-test: {checks - failures} of {checks} checks passed")
    return 1 if failures else status


if __name__ == "__main__":
    sys.exit(main())
