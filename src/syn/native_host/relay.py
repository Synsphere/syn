"""Root-owned GossipSub relay with measured live transport observations."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import secrets
import signal
import socket
import stat
import threading
import time

from syn.mesh_gossipsub import GossipRelay, PROTOCOL_ID_V11
from syn.operator.custody import private_read
from syn_client.operator_protocol import SynProtocolError, canonical, exact, hex_bytes, parse, peer_uid, receive, send
from syn_client.relay_status import DOMAIN, PROFILE


def observe(relay):
    # The measured objects belong to the actual Trio network runtime. Static
    # config, listeners and an expected PeerID cannot satisfy this function.
    from libp2p.security.noise.io import NoiseTransportReadWriter
    from libp2p.stream_muxer.yamux.yamux import Yamux
    peers = []
    if not relay.active or relay.fault.is_set() or relay.stopped.is_set():
        raise SynProtocolError("Native GossipSub route is not live")
    for peer, nodes in relay.peers.items():
        live = []
        for stream in relay.pubsub._streams.get(peer, ()):
            mux = stream.muxed_conn
            if (isinstance(mux, Yamux) and not mux.is_closed and mux.peer_id == peer
                    and stream.get_protocol() == PROTOCOL_ID_V11
                    and not stream.is_closed and isinstance(mux.secured_conn.conn, NoiseTransportReadWriter)
                    and mux.secured_conn.get_remote_peer() == peer):
                address = stream.get_remote_address()
                if address is not None:
                    live.append(address)
        if not live:
            raise SynProtocolError("Selected peer has no actual Noise/Yamux GossipSub stream")
        peers.append({"peer_id": str(peer), "transport": "tcp/noise/yamux/gossipsub",
            "remote_address": list(live[0]), "hellos": [relay.hellos[node] for node in sorted(nodes)]})
    return sorted(peers, key=lambda entry: entry["peer_id"])


class StatusServer:
    def __init__(self, path, relay, configuration_sha256):
        if os.getuid() != 0 or not path.is_absolute() or path.resolve() != path:
            raise SynProtocolError("Native relay observation requires root and a canonical private endpoint")
        parent = path.parent.stat()
        if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o077 or path.exists() or path.is_symlink():
            raise SynProtocolError("Native relay observation endpoint is unsafe or already owned")
        self.path, self.relay, self.configuration_sha256 = path, relay, configuration_sha256
        self.boot_id = secrets.token_hex(16)
        self.stopped = threading.Event()
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(path))
        path.chmod(0o600)
        self.inode = path.stat().st_ino
        self.listener.listen(4)
        self.listener.settimeout(0.2)
        self.thread = threading.Thread(target=self.serve)

    def serve(self):
        import trio
        while not self.stopped.is_set():
            try:
                conn, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with conn:
                conn.settimeout(2)
                try:
                    if peer_uid(conn) != 0:
                        raise SynProtocolError("Relay observation caller is not the root controller")
                    request = exact(receive(conn), {"profile", "challenge", "configuration_sha256"}, "relay observation request")
                    if (request["profile"] != PROFILE or request["configuration_sha256"] != self.configuration_sha256
                            or hex_bytes(request["challenge"], 32, "relay challenge") == bytes(32)):
                        raise SynProtocolError("Relay observation request differs from its pinned configuration")
                    peers = trio.from_thread.run_sync(observe, self.relay, trio_token=self.relay.token)
                    body = {"profile": PROFILE, "challenge": request["challenge"], "pid": os.getpid(),
                        "boot_id": self.boot_id, "issued_at": int(time.time()), "configuration_sha256": self.configuration_sha256,
                        "group_hash": self.relay.group_hash, "local_peer_id": str(self.relay.identity), "active": True, "peers": peers}
                    send(conn, {"status": body, "public_key": self.relay.key_pair.public_key.to_bytes().hex(),
                        "signature": self.relay.key_pair.private_key.sign(DOMAIN + canonical(body)).hex()})
                except (OSError, ValueError, SynProtocolError, RuntimeError):
                    continue

    def close(self):
        self.stopped.set()
        self.listener.close()
        if self.thread.ident is not None:
            self.thread.join(3)
        if self.thread.is_alive():
            raise SynProtocolError("Native relay observation thread did not retire")
        if self.path.exists() and self.path.stat().st_ino == self.inode:
            self.path.unlink()


def main(argv=None):
    import argparse
    import trio
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--status-socket", type=Path, required=True)
    args = parser.parse_args(argv)
    raw = private_read(args.config)
    relay = GossipRelay(parse(raw))
    status = StatusServer(args.status_socket, relay, hashlib.sha256(raw).hexdigest())
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: relay.stopped.set())
    try:
        def ready():
            status.thread.start()
        trio.run(relay.run, ready)
    finally:
        status.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
