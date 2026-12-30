#!/usr/bin/env python3
"""Bounded, read-only inventory of an owner's local FlightWall setup API."""
import argparse
import hashlib
import http.client
import ipaddress
import json
import re
import ssl
import time

PRIVATE = tuple(ipaddress.ip_network(n) for n in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
DEFAULT_PATHS = ("/", "/.well-known/flightwall-info", "/status")
# Fixed names only: unknown keys might themselves contain personal data.
FIELDS = frozenset("""
api_key apiKey state status error model firmware firmware_version firmwareVersion
version device_id deviceId hostname mac mac_address macAddress setup provisioned
connected wifi ssid password pass ip ip_address ipAddress gateway default_gateway
defaultGateway dns dns_server dnsServer subnet netmask subnet_mask static_ip
staticIP proxy proxy_host proxyHost api_endpoint apiEndpoint server_url serverUrl
networks open security rssi channel id fp mdns configuration
""".split())
NETWORK_FIELDS = frozenset("""
gateway default_gateway defaultGateway dns dns_server dnsServer subnet netmask
subnet_mask static_ip staticIP proxy proxy_host proxyHost api_endpoint apiEndpoint
server_url serverUrl
""".split())
CONFIGURATION_FIELDS = FIELDS | frozenset("""
display_config request_config anchor_airports border_brightness_percent border_enable
brightness_percent clock additional_timezones show_date style clock_dst_enabled
clock_show_seconds clock_utc_offset_minutes date_format order show_weekday
flight_display_seconds flight_display_speed hide_max_flights_screen layout_overrides
area DEFAULT NO_LOGO slots footer1 footer2 heading3 footer2a footer2b heading2a
heading2b layout_template loading_template locale max_flights_behavior metric_display
alt_b_unit dist_unit trk_unit vel_unit vr_unit model sleep_time time_zone dst_rule
standard_utc_offset_minutes data_filters show_commercial_ac show_heli_ac show_light_ac
show_na_routes show_other_ac show_smalljet_ac radius_request latitude longitude
max_altitude min_altitude radius_km type tracked_flights created_at flight_number
show_metrics
""".split())
MAX_BODY = 65536

def private_ipv4(value):
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Expected a private IPv4 address") from exc
    if not any(ip in net for net in PRIVATE):
        raise argparse.ArgumentTypeError("Target must be an RFC1918 IPv4 address")
    return str(ip)


def fingerprint(value):
    normalized = value.replace(":", "").strip().lower()
    if not re.fullmatch(r"[a-f0-9]{64}", normalized):
        raise argparse.ArgumentTypeError("Expected a known SHA-256 certificate fingerprint")
    return normalized


def kind(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if isinstance(value, str):
        return "string"
    return "number"


def configuration_shape(value, depth=0):
    """Return only fixed schema labels and types; never copy values or list items."""
    if depth >= 8:
        return {"type": kind(value), "depth_limit": True}
    result = {"type": kind(value)}
    if isinstance(value, dict):
        result["fields"] = {k: configuration_shape(v, depth + 1)
                            for k, v in sorted(value.items())
                            if k in CONFIGURATION_FIELDS}
        result["unknown_fields"] = sum(k not in CONFIGURATION_FIELDS for k in value)
    elif isinstance(value, list):
        # Lists may contain user-specific objects or identifiers; count only.
        result["items"] = len(value)
    return result


def summarize(body):
    if len(body) > MAX_BODY:
        return {"format": "body too large"}
    try:
        value = json.loads(body)
    except (ValueError, UnicodeError, RecursionError):
        return {"format": "non-JSON"}
    result = {"format": "JSON", "root": kind(value)}
    if isinstance(value, dict):
        # No values are copied, not even error strings or Wi-Fi scan results.
        result["known_fields"] = {k: kind(v) for k, v in sorted(value.items())
                                  if k in FIELDS}
        result["unknown_fields"] = sum(k not in FIELDS for k in value)
        result["network_field_names"] = sorted(NETWORK_FIELDS.intersection(value))
        if isinstance(value.get("configuration"), dict):
            result["configuration_schema"] = configuration_shape(value["configuration"])
        if isinstance(value.get("networks"), list):
            result["network_count"] = len(value["networks"])
        if value.get("error") == "softap_only":
            result["setup_only"] = True
    return result


class PinMismatch(Exception):
    pass


def probe(target, expected_pin, path):
    if path not in (*DEFAULT_PATHS, "/list-wifi"):
        raise ValueError("Path not in the fixed read-only allowlist")
    # The device uses a self-signed certificate. Verify the exact known
    # certificate on this connection BEFORE transmitting an HTTP request.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    conn = http.client.HTTPSConnection(
        target, 443, timeout=30 if path == "/list-wifi" else 4, context=context
    )
    try:
        conn.connect()
        actual = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
        if actual != expected_pin:
            raise PinMismatch
        conn.request("GET", path, headers={"Accept": "application/json",
                                          "Connection": "close"})
        response = conn.getresponse()
        # Never follow redirects or print Location, headers, or raw body.
        result = {"http": response.status}
        if 300 <= response.status < 400:
            return {**result, "redirect_followed": False}
        return {**result, **summarize(response.read(MAX_BODY + 1))}
    finally:
        conn.close()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("ip", type=private_ipv4)
    p.add_argument("--fingerprint", required=True, type=fingerprint,
                   help="Previously verified SHA-256 device certificate fingerprint")
    p.add_argument("--scan-wifi", action="store_true",
                   help="Also request the stock Wi-Fi scan (no SSIDs printed)")
    args = p.parse_args()
    paths = (*DEFAULT_PATHS, "/list-wifi") if args.scan_wifi else DEFAULT_PATHS
    results = {}
    for path in paths:
        try:
            results[path] = probe(args.ip, args.fingerprint, path)
        except PinMismatch:
            print("STOP: device certificate does not match the known fingerprint.")
            return 2
        except (OSError, http.client.HTTPException):
            results[path] = {"transport": "unavailable"}
        time.sleep(0.5)
    print(json.dumps({"results": results, "request_method": "GET",
                      "configuration_changes": "NONE requested",
                      "response_values_printed": False}, indent=2))
    return 0 if any("http" in r for r in results.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
