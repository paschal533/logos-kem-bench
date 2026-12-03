"""Apply measured KEM sizes and times to the three Logos formats.

Reads the benchmark JSON; every size below comes from it. The format constants
are quoted from logos-co/logos-lips at 9a39508 (see career/logos-pqc-scoping.md).
  python -I -X utf8 apply.py results/kem-candidates-2026-12-03.json
"""
import json, sys

BLEND_MESSAGE = 19313      # blend-protocol.md, Message Structure
BLEND_LAYERS = 3           # message-formatting.md, Private Header (beta_max)
BLEND_READS_PER_ROUND = 124  # blend-protocol.md, Expected Traffic
MIX_PACKET, MIX_PAYLOAD = 4608, 3984   # mix.md 8.3
MIX_HOPS = 3               # logos-mixnet.md, Path Selection and Length
PEER_RECORD_MAX = 1024     # extensible-peer-records.md, Size constraints
CLASSICAL = 32             # the X25519 share already in each format

d = json.load(open(sys.argv[1], encoding="utf-8"))
rows = [c for c in d["candidates"] if c["name"].startswith("X25519") or c["name"].startswith("X-Wing")]
med = lambda c, k: c[k]["median"]
print("| Candidate | Added per layer or hop | Blend message | Sphinx payload left (3 hops) | Key to publish | Fits a 1,024 B peer record | Encap (us) | Decap (us) | Decap x124 per round (ms) |")
print("|---|---:|---:|---:|---:|:---:|---:|---:|---:|")
for c in rows:
    add_ct = c["ciphertextBytes"] - CLASSICAL
    add_pk = c["publicKeyBytes"] - CLASSICAL
    blend = BLEND_LAYERS * add_ct
    left = MIX_PAYLOAD - MIX_HOPS * add_ct
    print("| %s | %s B | +%s B (%+.1f%%) | %s | +%s B | %s | %.0f | %.0f | %.1f |" % (
        c["name"], f"{add_ct:,}", f"{blend:,}", 100 * blend / BLEND_MESSAGE,
        (f"{left:,} B" if left > 0 else "does not fit"), f"{add_pk:,}",
        "yes" if c["publicKeyBytes"] <= PEER_RECORD_MAX else "no",
        med(c, "encapUs"), med(c, "decapUs"), med(c, "decapUs") * BLEND_READS_PER_ROUND / 1000))
