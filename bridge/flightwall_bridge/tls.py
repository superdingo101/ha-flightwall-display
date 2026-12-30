"""Hot-reload one root-managed TLS generation without touching message state."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import ssl
import stat

import flightwall_trust

ROOT_UID = 0


def _file(info, owner, mode):
    if not (stat.S_ISREG(info.st_mode) and info.st_uid == owner and
            info.st_gid == owner and info.st_nlink == 1 and
            stat.S_IMODE(info.st_mode) == mode and 0 < info.st_size <= 32768):
        raise ValueError("invalid service TLS file")


def _context(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx


def verified_metadata(server, trust, address):
    """Verify a real TLS handshake, IP SAN, chain and validity, without sockets."""
    si, so, ci, co = (ssl.MemoryBIO() for _ in range(4))
    s = server.wrap_bio(si, so, server_side=True)
    c = trust.wrap_bio(ci, co, server_hostname=address)
    pending = [c, s]
    for _ in range(20):
        for peer in pending[:]:
            try:
                peer.do_handshake()
            except ssl.SSLWantReadError:
                pass
            else:
                pending.remove(peer)
        si.write(co.read())
        ci.write(so.read())
        if not pending:
            return {
                "leaf_expires_at": ssl.cert_time_to_seconds(c.getpeercert()["notAfter"]),
                "ca_expires_at": ssl.cert_time_to_seconds(trust.get_ca_certs()[0]["notAfter"]),
                "leaf_sha256": hashlib.sha256(c.getpeercert(binary_form=True)).hexdigest(),
            }
    raise ValueError("TLS generation validation incomplete")


class ReloadableTLS:
    def __init__(self, directory: Path, ca: Path, address: str):
        self.directory = directory
        self.ca = ca
        self.address = address
        self.generation = None
        self.ca_data = None
        self.reload_ok = False
        self.active = None
        self.metadata = None
        self.refresh()
        if self.active is None:
            raise ValueError("initial TLS generation is invalid")
        # The listener retains its original context. Every new TLS handshake
        # selects the last independently validated context, including IP-only
        # clients for which the callback receives server_name=None.
        self.listener = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.listener.minimum_version = ssl.TLSVersion.TLSv1_2
        self.listener.sni_callback = self._select

    def refresh(self):
        try:
            fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                info = os.fstat(fd)
                if (info.st_uid != ROOT_UID or info.st_gid != ROOT_UID or
                        stat.S_IMODE(info.st_mode) != 0o755):
                    raise ValueError("invalid TLS generation directory")
                generation = (info.st_dev, info.st_ino, info.st_ctime_ns)
                ca_data = flightwall_trust.read_bundle(self.ca)
                if generation == self.generation and ca_data == self.ca_data and self.reload_ok:
                    return
                self.generation = generation
                _file(os.stat("cert.pem", dir_fd=fd, follow_symlinks=False), ROOT_UID, 0o444)
                _file(os.stat("key.pem", dir_fd=fd, follow_symlinks=False), os.getuid(), 0o600)
                # A pinned directory FD prevents an atomic exchange between
                # opening the certificate and the private key.
                base = Path(f"/proc/self/fd/{fd}")
                candidate = _context(base / "cert.pem", base / "key.pem")
                certs, roots = flightwall_trust.contexts(ca_data)
                matches = []
                fingerprints = [hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
                                for cert in certs]
                for fingerprint, trust in zip(fingerprints, roots):
                    try:
                        matches.append((fingerprint, verified_metadata(candidate, trust, self.address)))
                    except ssl.SSLError:
                        continue
                if len(matches) != 1:
                    raise ValueError("local TLS generation has no unique trusted CA")
                active_ca, metadata = matches[0]
                metadata['active_ca_sha256'] = active_ca
                metadata['trusted_ca_sha256'] = sorted(fingerprints)
                self.active, self.metadata, self.ca_data = candidate, metadata, ca_data
                self.reload_ok = True
            finally:
                os.close(fd)
        except (OSError, ValueError, KeyError):
            # Never replace the live context with an invalid generation.
            self.reload_ok = False

    def _select(self, connection, _name, _context):
        self.refresh()
        connection.context = self.active

    def status(self):
        return {**self.metadata, "reload_ok": self.reload_ok}

    def rotation_bundle(self):
        """Offer only the verified active overlap, never keys or stale trust."""
        if (not self.reload_ok or len(self.metadata.get("trusted_ca_sha256", [])) != 2
                or not isinstance(self.ca_data, bytes) or len(self.ca_data) > 8192):
            return None
        return self.ca_data.decode("ascii")


