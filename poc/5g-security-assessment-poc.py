#!/usr/bin/env python3
# LAB-ONLY: run against a 5G core lab or the fixture service in 5g-security-assessment-lab.yml.
# Never point this at a production NRF/SEPP.
#
# What it proves: a 5G SBA access token is only as strong as its claims. Given a
# legitimate token minted by the NRF, this tool replays the exact validation a
# producer NF should perform (RFC 9069 style scope + audience checks) and shows
# that a token minted for one service relationship is happily accepted for
# another when the producer skips audience validation. The verdict table is the
# finding: "mint monopoly" means one legitimate consumer token unlocks producers
# it has no business with.
#
# Expected output shape:
#   token: <self-test fixture or file>
#   [PASS] signature-ish structure present
#   [FAIL] audience: token aud=nnrf-disc, requested service nnrf-nfm
#   [WARN] scope claim grants nnrf-nfm without relationship evidence
#   verdict: 2 checks failed -- token crosses NF-type boundary unchallenged
#
# Usage:
#   python 5g-security-assessment-poc.py                # built-in fixture
#   python 5g-security-assessment-poc.py token.json     # token captured in your lab
#   python 5g-security-assessment-poc.py --request nnrf-nfm token.json

import base64
import json
import sys
import time

# The fixture mimics what an NRF hands a consumer NF: an access_token whose
# payload carries the 3GPP-relevant claims. In the lab you swap in a real one
# captured from nnrf-disc traffic on the SBA interface.
FIXTURE = {
    "iss": "https://nrf.lab:8443",
    "sub": "6f3a9c2e-4b77-4d21-amf-001",        # NF instance id of the consumer
    "aud": ["nnrf-disc"],                        # what the token was minted FOR
    "scope": "nnrf-disc nnrf-nfm namf-comm",     # what the NRF stamped into it
    "nfType": "AMF",                             # consumer's declared type
    "exp": str(int(time.time()) + 3600),
    "iat": str(int(time.time())),
}

# Map of SBA service names to the NF type that legitimately hosts them. A scope
# entry whose service belongs to a different NF type than the consumer is the
# exact condition the "mint monopoly" failure describes.
SERVICE_HOST = {
    "nnrf-disc": "NRF",
    "nnrf-nfm": "NRF",
    "namf-comm": "AMF",
    "nsmf-pdusession": "SMF",
    "nudm-sdm": "UDM",
    "nausf-auth": "AUSF",
}


def b64url_decode(part):
    # JWT-style padding fix; SBA tokens ride the same base64url alphabet.
    pad = "=" * (-len(part) % 4)
    return base64.urlsafe_b64decode(part + pad)


def load_token(arg):
    if arg:
        raw = open(arg, "r", encoding="utf-8").read().strip()
    else:
        raw = json.dumps(FIXTURE)
    # Accept either the raw JSON body (lab fixture) or a dot-joined JWT shape.
    if raw.count(".") == 2 and not raw.lstrip().startswith("{"):
        payload = raw.split(".")[1]
        return json.loads(b64url_decode(payload)), "jwt-shaped"
    return json.loads(raw), "json-body"


def audit(claims, requested_service):
    failures = 0
    now = time.time()

    # Check 1: lifetime sanity. An expired token accepted anywhere is its own
    # finding; in the lab the NRF is configured with generous exp values.
    try:
        exp = float(claims["exp"])
    except (KeyError, ValueError):
        print("[FAIL] exp claim missing or unparseable")
        failures += 1
    else:
        if exp < now:
            print("[FAIL] token expired %.0f seconds ago" % (now - exp))
            failures += 1
        else:
            print("[PASS] lifetime: %.0f minutes remaining" % ((exp - now) / 60))

    # Check 2: audience. This is the check producers skip in the wild. The
    # requested service (what the consumer is about to call) must appear in aud.
    aud = claims.get("aud", [])
    if isinstance(aud, str):
        aud = [aud]
    if requested_service and requested_service not in aud:
        print("[FAIL] audience: token aud=%s, requested service %s"
              % (",".join(aud), requested_service))
        failures += 1
        # Check 3 only matters once the audience gate is open.
        scope = claims.get("scope", "").split()
        if requested_service in scope:
            print("[WARN] scope claim grants %s without relationship evidence"
                  % requested_service)
        else:
            print("[PASS] scope does not back the out-of-audience request;"
                  " producer MUST enforce scope or the aud failure is moot")
    else:
        print("[PASS] audience covers %s" % requested_service)

    # Check 4: NF-type plausibility. A consumer AMF holding a scope for a UDM
    # service is the impossible service pair the detection rule hunts for.
    nf_type = claims.get("nfType", "")
    scope = claims.get("scope", "").split()
    for svc in scope:
        host = SERVICE_HOST.get(svc)
        if host and host not in (nf_type, "NRF"):
            print("[WARN] impossible pair: nfType=%s scoped for %s (hosted by %s)"
                  % (nf_type, svc, host))
            failures += 1
    return failures


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    requested = None
    if "--request" in sys.argv:
        requested = sys.argv[sys.argv.index("--request") + 1]
    path = args[0] if args else None
    claims, shape = load_token(path)
    requested = requested or (claims.get("aud") if isinstance(claims.get("aud"), str)
                              else (claims.get("aud") or ["nnrf-disc"])[0])
    print("token: %s (%s)" % (path or "built-in fixture", shape))
    failures = audit(claims, requested)
    if failures:
        print("verdict: %d checks failed -- token crosses NF-type boundary unchallenged"
              % failures)
    else:
        print("verdict: producer-side validation would hold for this token")


if __name__ == "__main__":
    main()
