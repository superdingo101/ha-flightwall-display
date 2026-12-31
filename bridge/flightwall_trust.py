"""Read a bounded, root-managed CA bundle for local control connections."""
from __future__ import annotations

import os
from pathlib import Path
import re
import ssl
import stat

ROOT_UID = 0
MAX_BYTES = 32768
_PEM = re.compile(r'-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----')


def read_bundle(path: Path):
    """Read one immutable snapshot; never follow links or trust writable files."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not (stat.S_ISREG(info.st_mode) and info.st_uid == ROOT_UID and
                info.st_gid == ROOT_UID and info.st_nlink == 1 and
                stat.S_IMODE(info.st_mode) == 0o444 and 0 < info.st_size <= MAX_BYTES):
            raise ValueError('invalid local CA file')
        data = os.read(fd, MAX_BYTES + 1)
        after = os.fstat(fd)
        if (len(data) != info.st_size or len(data) > MAX_BYTES or
                (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns) !=
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise ValueError('local CA changed during read')
        return data
    finally:
        os.close(fd)


def contexts(data: bytes):
    """Accept exactly one or two distinct, explicitly supplied CA roots."""
    text = data.decode('ascii')
    certs = _PEM.findall(text)
    if not 1 <= len(certs) <= 2 or _PEM.sub('', text).strip():
        raise ValueError('invalid local CA bundle')
    fingerprints = [ssl.PEM_cert_to_DER_cert(cert) for cert in certs]
    if len(set(fingerprints)) != len(certs):
        raise ValueError('duplicate local CA')
    result = []
    for cert in certs:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_verify_locations(cadata=cert)
        if len(ctx.get_ca_certs()) != 1:
            raise ValueError('local certificate is not a CA')
        result.append(ctx)
    return certs, result


def combined_context(data: bytes):
    certs, _ = contexts(data)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cadata='\n'.join(certs))
    if len(ctx.get_ca_certs()) != len(certs):
        raise ValueError('invalid local CA bundle')
    return ctx
