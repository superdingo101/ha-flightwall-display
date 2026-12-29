# FlightWall local laboratory bridge (draft alpha)

This is a **local-only, temporary experiment for the owner's Mini 4.2.6**.
It is not yet a supported deployment, stock-flight relay, or public HACS release.
No request is forwarded to the vendor. There are no network modifications,
firmware changes, vendor credentials, captured aircraft records or opaque
metadata in this implementation.

## Architecture

The separate device listener answers POST /v2/flights only from the enrolled
IPv4 peer, with an independently authored MessagePack message or empty list.
The control listener accepts a private bearer token and exposes discovery, status,
and compare-and-set message/clear actions, with bounded requests, expiration,
and no persistent message history. Both listeners are explicitly bound; the
control listener requires TLS outside loopback. The device listener is HTTP
because the observed firmware polls HTTP. Do not expose either listener publicly.
IP peer filtering is not cryptographic device authentication: an isolated network
and independently expiring device-specific diversion are still required before
physical tests.

One configured display, one active message, a fixed HOME ASSISTANT heading,
and two text rows are supported in this prototype. The No Logo profile is:
row 1 Airline, row 2 Empty/Empty, row 3 Origin, row 4 Aircraft type, row 5 Empty/Empty.
The app declares 20-character full rows. The physical profile test used 16
characters per message line; a 20-character origin previously rendered, and
the aircraft-name 20-character limit still needs a physical test. Text is
restricted to uppercase ASCII letters, digits and spaces. An omitted line 2 is
encoded as a space to avoid the observed N/A placeholder.

A clear or expired message returns an empty response (the observed no-flight
clock), **not stock flight data**. Stopping the bridge alone does not restore
routing. If a future experiment uses diversion, its independent cleanup must
restore normal routing even if the bridge crashes. Do not run an always-on
diversion with this prototype.

## Automated verification

From repository root, use a disposable environment:

```sh
python -m pip install -r bridge/requirements-prototype.txt
PYTHONPATH=bridge python -m unittest discover -s bridge/tests -v
```

The tests use invented data and loopback networking only. See
[lab acceptance instructions](../docs/lab-acceptance.md) for the HA test setup
and remaining gates. See [protocol evidence](../docs/protocol-observations.md)
and [architecture tracker](https://github.com/superdingo101/ha-flightwall-display/issues/3).
