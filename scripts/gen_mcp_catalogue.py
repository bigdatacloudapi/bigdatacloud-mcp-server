#!/usr/bin/env python3
"""Generate src/catalogue.generated.ts from endpoints.json.

The MCP tool list is the manifest. Regenerate after a manifest update;
do not edit the TypeScript output by hand.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "endpoints.json"
OUT = ROOT / "src" / "catalogue.generated.ts"

# Short tool summaries. Parameter text comes from the manifest.
SUMMARIES = {
    "asn-info": "Look up an autonomous system: name, organisation, registry, prefix counts and rank.",
    "country-by-ip": "Resolve the country for an IP address, including currency, calling code and region.",
    "country-info": "Look up a country by ISO code: name, currency, languages, calling code and region.",
    "hazard-report": "Assess an IP address for anonymisers, bogons, hosting, mail servers and anycast.",
    "ip-geolocation": "Geolocate an IP address: locality, coordinates, time zone and network.",
    "ip-geolocation-full": "Geolocate an IP address and include the confidence area and hazard report. confidenceArea may contain several polygons; a ring ends where a point repeats that ring's first point. hazardReport.isAnycast is a boolean or null.",
    "ip-geolocation-with-confidence": "Geolocate an IP address and include the confidence score and confidence area. confidenceArea may contain several polygons; a ring ends where a point repeats that ring's first point.",
    "network-by-ip": "Look up the network that announces an IP address, including carriers and the BGP prefix.",
    "timezone-by-ip": "Look up the time zone for an IP address, including the UTC offset and local time.",
    "timezone-info": "Look up a time zone by its IANA identifier.",
    "user-agent-info": "Parse a user-agent string into device, operating system and version fields.",
    "user-risk": "Summarise the risk level of an IP address for sign-up and checkout flows.",
    "asn-info-full": "Look up an autonomous system, including a capped list of peers and the service area. confidenceArea may contain several polygons; a ring ends where a point repeats that ring's first point.",
    "asn-info-receiving-from": "Page through the autonomous systems an ASN receives traffic from.",
    "asn-info-transit-to": "Page through the autonomous systems an ASN provides transit to.",
    "asn-rank-list": "Page through autonomous systems ranked by announced IPv4 address space.",
    "prefixes-list": "Page through active BGP prefixes, optionally for one ASN.",
    "address-space-stats-ipv4": "Read IPv4 address-space totals, bogons and the distribution by registry.",
    "network-by-cidr": "Look up the networks announced inside a CIDR range.",
    "tor-exit-nodes-list": "Page through Tor exit nodes with country and carrier details.",
    "email-verify": "Check an email address for syntax, a mail server, disposable domains and known spam domains.",
    "phone-number-validate": "Validate and format a phone number for a given country code.",
    "phone-number-validate-by-ip": "Validate a phone number, using an IP address to infer the country.",
    "reverse-geocode": "Reverse geocode a latitude and longitude to a locality, city and country.",
    "reverse-geocode-with-timezone": "Reverse geocode coordinates and include the time zone.",
    "timezone-by-location": "Look up the time zone at a latitude and longitude.",
}

PAGING = {"asn-info-receiving-from", "asn-info-transit-to"}
HAZARD = {"hazard-report", "ip-geolocation-full"}

# Checked tokens are stored as SHA-256 hex digests.
CHECKED_TOKEN = re.compile(r"\d+(?:\.\d+)*")
BANNED_DIGESTS = frozenset({
    "838c4c2573848f58e74332341a7ca6bc5cd86a8aec7d644137d53b4d597f10f5",
    "f1412386aa8db2579aff2636cb9511cacc5fd9880ecab60c048508fbe26ee4d9",
    "4fc492f8e0b42c2b1f908d57ebfe039bd8747150889fd13e6ee58c9db403667c",
    "2b031b477629df7d267fc2925e473a0887ffcb6c81a01aaa131a88814eb078ff",
})

def digest(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

def has_banned_token(text):
    for m in CHECKED_TOKEN.finditer(text):
        tok = m.group(0)
        groups = [g.span() for g in re.finditer(r"\d+", tok)]
        for i in range(len(groups)):
            for j in range(i, len(groups)):
                for end in range(groups[j][0] + 1, groups[j][1] + 1):
                    if digest(tok[groups[i][0]:end]) in BANNED_DIGESTS:
                        return True
    return False


def clean_description(text, param_name):
    """Keep the documented wording."""
    text = " ".join(text.split())
    if has_banned_token(text):
        raise SystemExit(f"banned example in {param_name} description")
    return text


SIZE_AT_LEAST_ONE = {"batchSize", "peersCap", "subnetsBatchSize", "depthLimit"}
OFFSET_AT_LEAST_ZERO = {"offset", "subnetsOffset"}


def format_default(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def sentence(text):
    text = text.strip()
    if text and text[-1] not in ".!?":
        text += "."
    return text


def param_description(endpoint_id, param):
    raw = param.get("description") or param["name"]
    text = sentence(clean_description(raw, f"{endpoint_id}.{param['name']}"))
    enum = param.get("enum") or None
    if enum:
        text += " Allowed values: " + ", ".join(enum) + "."
    # utcReference's documented text already says an omitted value means now.
    # Do not also say the server default is 0, which reads as 1970.
    if param.get("default") is not None and param["name"] != "utcReference":
        text += f" The server default is {format_default(param['default'])} when this parameter is omitted."
    limit = param.get("limit") or {}
    if "max" in limit and not re.search(
        rf"(?i)(?:maximum|hard limit|max)\D{{0,40}}{limit['max']}\b|\b{limit['max']}\b\D{{0,40}}(?:maximum|hard limit|max)",
        text,
    ):
        text += f" Maximum {limit['max']}."
    if param["name"] in SIZE_AT_LEAST_ONE and "Minimum 1" not in text:
        text += " Minimum 1."
    if param["name"] in OFFSET_AT_LEAST_ZERO and "Minimum 0" not in text:
        text += " Minimum 0."
    if endpoint_id in PAGING and param["name"] == "batchSize":
        text += " If you omit it, this tool sends 10."
    if endpoint_id in PAGING and param["name"] == "offset":
        text += " If you omit it, this tool sends 0."
    if param["name"] == "ip":
        text += " Omitting it uses the address of the machine running this MCP server, not the end user."
    return text


def build_param(endpoint_id, param):
    limit = param.get("limit") or {}
    kind = param["type"]
    if kind not in ("string", "integer", "number", "boolean"):
        raise SystemExit(f"unsupported type {kind} on {endpoint_id}.{param['name']}")
    out = {
        "name": param["name"],
        "type": kind,
        "required": bool(param["required"]),
        "description": param_description(endpoint_id, param),
    }
    if "max" in limit:
        out["max"] = limit["max"]
    if "min" in limit:
        out["min"] = limit["min"]
    if param["name"] in SIZE_AT_LEAST_ONE:
        out["min"] = max(1, out.get("min", 1))
    if param["name"] in OFFSET_AT_LEAST_ZERO:
        out["min"] = 0
    enum = param.get("enum") or None
    if enum:
        out["enumValues"] = list(enum)
    return out


def main():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    endpoints = manifest["restEndpoints"]
    if len(endpoints) != 26:
        raise SystemExit(f"expected 26 endpoints, found {len(endpoints)}")
    ids = [e["id"] for e in endpoints]
    if len(set(ids)) != len(ids):
        raise SystemExit("duplicate endpoint id")
    missing = [eid for eid in SUMMARIES if eid not in ids]
    extra = [eid for eid in ids if eid not in SUMMARIES]
    if missing or extra:
        raise SystemExit(f"summary map drift missing={missing} extra={extra}")
    if "address-space-stats-ipv4" not in ids:
        raise SystemExit("address-space-stats-ipv4 missing from manifest")

    payload = []
    for endpoint in endpoints:
        payload.append({
            "id": endpoint["id"],
            "path": endpoint["path"],
            "group": endpoint["group"],
            "canonicalMethod": endpoint["canonicalMethod"],
            "title": endpoint["title"],
            "summary": SUMMARIES[endpoint["id"]],
            "docsUrl": endpoint["docsUrl"],
            "params": [build_param(endpoint["id"], p) for p in endpoint["params"]],
            "requiredPaging": endpoint["id"] in PAGING,
            "includesHazardReport": endpoint["id"] in HAZARD,
        })

    body = json.dumps(payload, indent=2, ensure_ascii=False)
    if has_banned_token(body):
        raise SystemExit("banned example leaked into catalogue")
    rendered = (
        "// Generated by scripts/gen_mcp_catalogue.py from endpoints.json. Do not edit by hand.\n"
        "import type { CatalogueEndpoint } from \"./catalogue.ts\";\n\n"
        f"export const ENDPOINTS: CatalogueEndpoint[] = {body};\n"
    )
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(rendered, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)} ({len(payload)} endpoints)")


if __name__ == "__main__":
    sys.exit(main())
