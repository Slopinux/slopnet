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

import json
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
        self.monitor = str(directory / "monitor")
        self.machine: socket.socket | None = None
        here = str(directory / "network")
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.sock.bind(here)
        self.sock.settimeout(0.2)
        self.options = (f"-netdev dgram,id=net,local.type=unix,local.path={self.guest},"
                        f"remote.type=unix,remote.path={here} "
                        f"-device virtio-net-pci,netdev=net,id=card,mac={MAC.hex(':')} "
                        f"-qmp unix:{self.monitor},server=on,wait=off")
        self.server = "192.168.7.1"
        self.address = "192.168.7.50"
        self.mask = "255.255.255.0"
        self.router: str | None = "192.168.7.1"
        self.dns: str | None = "192.168.7.1"
        # The renewal after 5 s is what most checks wait for.
        self.times = (20, 5, 15)
        self.answering = True
        # Whether it refuses an address that is not from here, or says nothing (RFC 2131 4.3.2).
        self.refusing = True
        self.requests: list[Request] = []
        self.pings: list[tuple[str, str]] = []
        self.running = True
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def plug(self, connected: bool) -> None:
        """Plug the cable into the card, or pull it out."""
        if self.machine is None:
            self.machine = socket.socket(socket.AF_UNIX)
            for _ in range(100):
                try:
                    self.machine.connect(self.monitor)
                    break
                except OSError:
                    time.sleep(0.1)
            self.command("qmp_capabilities")
        self.command("set_link", name="card", up=connected)

    def command(self, name: str, /, **arguments: object) -> None:
        self.machine.sendall(json.dumps({"execute": name, "arguments": arguments}).encode())
        answer = b""
        while b'"return"' not in answer:
            more = self.machine.recv(65536)
            if not more or b'"error"' in more:
                raise RuntimeError(f"QEMU refuses {name}: {more!r}")
            answer += more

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
            kind = self.answer_to(request)
            if self.answering and kind is not None:
                self.reply(request, kind)

    def answer_to(self, request: Request) -> int | None:
        # A router that checks where a packet can come from drops one from another network.
        if request.source not in ("0.0.0.0", self.address):
            return None
        if request.type == DISCOVER:
            return OFFER
        if 54 in request.options:
            return ACK if request.options[54] == ip(self.server) else None
        wanted = text(request.options[50]) if 50 in request.options else request.ciaddr
        return ACK if wanted == self.address else NAK if self.refusing else None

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
        if self.machine is not None:
            self.machine.close()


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


def move(network: Network, net: str) -> None:
    """Make it another network, 192.168.8 for example, with its own server and router."""
    network.server = network.router = network.dns = f"{net}.1"
    network.address = f"{net}.50"


def replug(guest: Guest, network: Network, net: str | None = None, out: float = 1.5) -> int:
    """Pull the cable out, plug it in again, maybe elsewhere. The number of requests so far."""
    network.plug(False)
    time.sleep(out)
    if net is not None:
        move(network, net)
    before = len(network.requests)
    network.plug(True)
    return before


def test_boot_without_cable(guest: Guest, network: Network) -> None:
    # Without a look at the link, requests would go nowhere after 0, 4 and 12 s.
    time.sleep(6)
    check("without a cable nothing is sent", network.requests == [], network.requests)
    plugged = time.monotonic()
    network.plug(True)
    guest.wait(lambda: network.requests, 10)
    check("with the cable the first request comes at once",
          network.requests and network.requests[0].when - plugged < 2 and
          network.requests[0].type == DISCOVER, network.requests)


def test_link(guest: Guest, network: Network) -> None:
    """The cable goes into another network, or into the same one again."""
    network.times = (86400, 0, 0)
    move(network, "192.168.7")
    network.mask = "255.255.255.0"
    # The lease before is one of 10 s, so a renewal takes 5 s at most.
    renewed(guest, network)
    time.sleep(4)
    state, said = guest.state(), len(guest.said())
    check("before: a lease of a day",
          state == (["192.168.7.50/24"], ["192.168.7.1"], ["192.168.7.1"]), state)

    before = replug(guest, network)
    time.sleep(7)
    asked = network.requests[before:]
    check("in the same network it asks once whether the lease still holds",
          len(asked) == 1 and asked[0].type == REQUEST and 54 not in asked[0].options and
          asked[0].options.get(50) == ip("192.168.7.50") and asked[0].ciaddr == "0.0.0.0" and
          (asked[0].source, asked[0].target) == ("0.0.0.0", "255.255.255.255"), asked)
    check("and nothing changes", guest.state() == state and len(guest.said()) == said,
          (guest.state(), guest.said()))

    # Another network whose server refuses the old address.
    plugged = replug(guest, network, "192.168.8")
    new = (["192.168.8.50/24"], ["192.168.8.1"], ["192.168.8.1"])
    check("in another network it has a new address within 3 s", guest.wait(
        lambda: guest.said()[-1] == "bound 192.168.8.50/24 via 192.168.8.1 lease 86400", 3),
        (guest.said(), network.requests[plugged:]))
    check("and nothing of the old lease", guest.state() == new, guest.state())
    check("the log says that the old lease ended",
          guest.said()[-2] == "lease of 192.168.7.50 ended; address removed", guest.said())

    # A server that says nothing about an address that it does not know.
    time.sleep(4)
    network.refusing = False
    before = replug(guest, network, "10.9.0")
    check("without an answer it starts anew after 4 s", guest.wait(
        lambda: guest.said()[-1] == "bound 10.9.0.50/24 via 10.9.0.1 lease 86400", 8),
        (guest.said(), network.requests[before:]))
    new = (["10.9.0.50/24"], ["10.9.0.1"], ["10.9.0.1"])
    check("and nothing of the lease before stays", guest.state() == new, guest.state())
    network.refusing = True

    # The DHCP server is away, but the rest of the network may work.
    time.sleep(4)
    network.answering = False
    before = replug(guest, network)
    time.sleep(10)
    check("without a server the address stays", guest.state() == new, guest.state())
    asked = network.requests[before:]
    check("while it looks for a server", [r.type for r in asked[:2]] == [REQUEST, DISCOVER] and
          all(r.source == "0.0.0.0" for r in asked), asked)

    # A bad contact.
    time.sleep(4)
    before = len(network.requests)
    began = time.monotonic()
    for _ in range(12):
        replug(guest, network, out=0.4)
        time.sleep(0.4)
    count, took = len(network.requests) - before, time.monotonic() - began
    check("a cable that comes and goes causes one request in 4 s at most",
          count <= took / 4 + 1, f"{count} in {took:.0f} s")

    # The same without a cable: `slopnet link set`. The kernel drops the route.
    guest.run("slopnet link set eth0 down; slopnet link set eth0 up")
    time.sleep(2)
    check("after link down and up the route is there, even without a server",
          guest.state() == new, guest.state())
    network.answering = True
    guest.run("slopnet link set eth0 down")
    before = len(network.requests)
    time.sleep(5)
    check("nothing is sent while the interface is down", len(network.requests) == before)
    guest.run("slopnet link set eth0 up")
    time.sleep(2)
    check("after a longer time too", guest.state() == new, guest.state())
    guest.wait(lambda: len(network.requests) > before, 5)
    check("the lease is confirmed", network.requests[-1].type == REQUEST, network.requests[-1])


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

    # The same if it leads to the router of the lease: whoever set it keeps it.
    renewed(guest, network)
    guest.run("slopnet route del default via 192.168.7.1 dev eth0")
    guest.run("slopnet route add default via 192.168.7.1 dev eth0")
    static = "inet default via=192.168.7.1 dev=eth0 proto=static scope=global"
    renewed(guest, network)
    network.router = None
    renewed(guest, network)
    check("a route of somebody else through the same router stays without one in the lease",
          static in guest.run("slopnet route"), guest.run("slopnet route"))
    network.router = "192.168.7.2"
    renewed(guest, network)
    check("and another router in the lease does not replace it",
          static in guest.run("slopnet route") and guest.routers() == ["192.168.7.1"],
          guest.run("slopnet route"))
    network.router = "192.168.7.1"
    renewed(guest, network)

    # The end of a lease whose mask has changed, without any answer.
    renewed(guest, network)
    network.answering = False
    check("the log says when the lease has ended",
          guest.wait(lambda: guest.said()[-1] == "lease of 192.168.7.50 ended; address removed",
                     30), guest.said())
    state = guest.state()
    # Without any address the kernel also drops the route of somebody else.
    check("at the end of the lease everything of it goes", state == ([], [], ["192.0.2.53"]),
          state)


def test_quiet(guest: Guest, network: Network) -> None:
    """Renewals that change nothing, and leases of a second."""
    network.answering = True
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

    # The server makes the lease shorter than the client can keep it.
    network.times = (1, 0, 0)
    count = len(network.requests)
    guest.wait(lambda: len(network.requests) > count, 12)
    time.sleep(0.9)
    check("a lease of 1 s is given up before it is over",
          guest.state() == ([], [], ["192.0.2.53"]), guest.state())
    said = guest.said()[before:]
    check("the log says why", len(said) == 2 and "lease of 192.168.7.50 ended; address removed" in said and
          any("a lease of only 1 s" in line for line in said), said)
    count, inode = len(network.requests), guest.run("stat /etc/resolv.conf")
    time.sleep(21)
    check("it is not asked for again and again", len(network.requests) - count <= 12,
          len(network.requests) - count)
    check("without a message, a write or an address", len(guest.said()) == before + 2 and
          guest.run("stat /etc/resolv.conf") == inode and guest.addresses() == [], guest.said()[before:])
    network.times = (10, 0, 0)
    bound = "bound 192.168.7.50/24 via 192.168.7.1 lease 10"
    check("a lease of 10 s is used", guest.wait(lambda: guest.said()[-1] == bound, 70), guest.said())
    renewed(guest, network)  # one second after the answer
    network.answering = False
    time.sleep(7)
    check("without an answer it holds", guest.addresses() == ["192.168.7.50/24"], guest.addresses())
    time.sleep(2.5)
    check("and it is over after 10 s", guest.state() == ([], [], ["192.0.2.53"]), guest.state())
    network.answering = True


def test_router_outside(guest: Guest, network: Network) -> None:
    """A router that is not in the subnet of the address, as some providers have it."""
    for mask, router, length in (("255.255.255.0", "10.1.1.1", 24),
                                 ("255.255.255.255", "10.9.0.1", 32)):
        network.mask, network.router = mask, router
        # A new start: with an address of the lease before, the kernel could accept the router.
        guest.run("slopctl restart dhcp")
        line = f"bound 10.9.0.50/{length} via {router} lease 86400"
        guest.wait(lambda: guest.said()[-1] == line, 6)
        check(f"the router {router} for 10.9.0.50/{length} is set",
              guest.said()[-1] == line and guest.routers() == [router] and
              guest.addresses() == [f"10.9.0.50/{length}"], (guest.said(), guest.state()))
        network.pings.clear()
        out = guest.run("slopnet ping -c 1 -W 2 8.8.8.8")
        check("and gets the packets", network.pings == [(router, "8.8.8.8")] and
              "8.8.8.8: 1 sent, 1 received" in out, (network.pings, out))
        network.pings.clear()
        out = guest.run(f"slopnet ping -c 1 -W 2 {router}")
        check("and answers itself", network.pings == [(router, router)] and
              f"{router}: 1 sent, 1 received" in out, (network.pings, out))


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="slopnet-") as directory:
        network = Network(Path(directory))
        guest = Guest(network)
        network.plug(False)
        try:
            if not guest.wait(lambda: "ready" in guest.lines("selftest"), 120):
                raise RuntimeError("the guest is not ready")
            test_boot_without_cable(guest, network)
            test_renewal(guest, network)
            test_quiet(guest, network)
            test_link(guest, network)
            test_router_outside(guest, network)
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
