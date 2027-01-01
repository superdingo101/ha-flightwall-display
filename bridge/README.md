# FlightWall local bridge

The bridge is one component of the current three-service Compose deployment. For a supported v0.2.0 installation use the [Compose guide](../docs/compose-install.md), not the historical development entry points. The tested hardware is one stock FlightWall Mini, firmware 4.2.6 / app 5.2.0.

## Architecture

The device listener accepts bounded POST requests to `/v2/flights` only from the enrolled IPv4 peer and returns independently authored MessagePack message data or an empty response. The control listener uses a private bearer token and verified HTTPS outside loopback, exposes status and message/clear operations, and retains no persistent message history. One enrolled display and one current message are supported. The stock device channel is plaintext HTTP; IPv4 peer filtering is not cryptographic authentication. Do not expose either listener publicly.

The fixed, manually selected [No Logo slot mapping](../docs/compose-install.md#prepare-the-display) supports an optional 1–14-character heading and two 20-character message lines. Nonblank required text uses ASCII letters, digits and spaces; lowercase is normalized. An empty optional second line is encoded as a space to avoid the observed N/A placeholder. Expiry is monotonic; bounded first-poll delivery extends eligibility by at most two minutes, not a rendering guarantee. Clear and replacement cancel pending delivery.

The bridge itself neither forwards vendor requests nor modifies routing. The separate routing controller diverts only new matching connections for the enrolled device while a message is active; its short kernel lease expires on failure. When idle, new connections go to the native flight service. Existing connections and screen caching can delay recovery. The isolated certificate service owns the CA signing key; see [automatic CA rotation](../docs/automatic-ca-rotation.md). The bridge runs unprivileged and receives neither the signing key nor NET_ADMIN.

## Development verification

From the repository root, in a disposable Python 3.12 environment:

```sh
python -m pip install -r bridge/requirements-prototype.txt
PYTHONPATH=bridge python -m unittest discover -s bridge/tests -v
```

Tests use invented data and isolated networking. See [contributing](../CONTRIBUTING.md) for full CI, [acceptance evidence](../docs/development-status.md) for physical and isolated results, and [protocol observations](../docs/protocol-observations.md) for historical research. Never run old lab snapshots alongside the standard companion.
