# 5G security assessment: the NRF is the identity provider nobody treats as one

5G did not make the mobile core more secure; it moved the attack surface from a protocol designed to be unauthenticated (GTP-C, Diameter) into one designed to be authenticated by a component most operators have never managed as a security boundary. That component is the NRF, the Network Repository Function, and once you read 3GPP TS 33.501 closely enough to see that it turns the NRF into the certificate and token authority of the entire service-based architecture, most 5G core assessments become identity assessments wearing a telecom costume. The thesis I carry into these engagements: the protocol gives you a real capability model, and the deployment routinely gives you bearer-token theater -- TLS terminated at a shared load balancer, tokens accepted for existing rather than for authorizing, and an NF registry full of identities nobody can account for.

## What actually changed with the SBA, message by message

In 4G EPC, S1-MME and S11/S6a were IPsec-optional and the interconnect ran Diameter with, at best, GTP-C opcode filtering. In 5G SA under TS 33.501, every Network Function registers with the NRF (Nnrf_NFManagement_NFRegister, NFStatusNotify over HTTP/2) and consumers call producers with JSON over HTTP/2 on standardized service names -- namf-comm, nsmf-pdusession, nudm-sdm and the rest. 33.501 mandates two protections: TLS on service-based interfaces, and OAuth 2.0 where the consumer obtains an access token -- scoped to the NF service it intends to call -- from the NRF (Nnrf_AccessToken_Get) or an authorization server fronting it. The token claims carry the consumer's NF instance or NF type, the expected producer NF type, and the requested NF service name. Done correctly, a compromised AMF can only call services its tokens permit. The catch is that "correctly" is doing heavy lifting: the producer must validate signature, audience, and expiry, and in real deployments I keep finding TLS between NFs terminated at a shared LB, mutual certificate checks reduced to anything the internal CA signed, and tokens accepted on presence. A capture at the load balancer settles the question in minutes:

```
tshark -i any -Y "http2.headers.method == \"POST\"" -T fields \
  -e http2.headers.authorization -e http2.headers ":path" \
  | sort | uniq -c | sort -rn | head
```

Every `Authorization:` header that is present but never validated by the receiving NF is capability security being performed as pantomime. The complementing check is the NRF itself, because its registry and token endpoint are queryable exactly the way an attacker would query them:

```
# enumerate registered NF instances as any authenticated NF would
curl -sk https://nrf.core.internal:8443/nnrf-nfm/v1/nf-instances \
  -H "Authorization: Bearer <nf-token>" | jq -r '._links.item[].href'
# then request a token scoped for a service the consumer never uses
curl -sk -X PUT https://nrf.core.internal:8443/nnrf-disc/v1/nf-instances \
  -d '{"targetNfType":"UDM","requesterNfType":"AMF"}'
```

## The pantomime gap

The model that organizes the assessment is what I call the pantomime gap: the distance between what the architecture diagram enforces and what the wire enforces, measured per control -- and in 5G cores that gap is routinely the entire security model. The gap exists because 33.501 specifies behavior, deployments configure software defaults, and software defaults are built for interoperability first: the producer NF's OAuth validation is a setting, the mTLS between NFs is a setting, the NRF's token scoping is a setting, and every one of those settings ships in its most permissive state. Measuring the gap is the actual assessment method, and each control has a specific measurement. Transport: capture at the LB tap; if the JSON is readable there, mTLS ends at the balancer and the "encrypted core" is plaintext on the ops network.

## SUCI -- concealment is a key-governance problem, not a protocol feature

5G replaces the plaintext IMSI on the air interface with the SUCI, a subscriber concealed identifier produced with ECIES against the home network public key -- the IMSI stops being broadcast at every registration, killing passive IMSI-catcher tracking wholesale. But who generated the key, and where did it travel? Concealment is only as strong as key governance: the home network private key paired with the pubkey encoded in the routing indicator lives in the UDM/ARPF, and if the same home key pair ships across a vendor's customer base -- which has happened in this industry -- the concealment is worth nothing against anyone holding that key. I assess SUCI the way I assess any crypto deployment: which key, generated where, rotated when,. Authentication itself carries over as 5G-AKA and EAP-AKA', anchored in the SEAF with key derivation down to Kseaf, Kamf, and the split anchors for N3 and N9. The hierarchy is sound; the assessment question is whether USIM, AUSF, and UDM agree on SQN handling, because a buggy HSS that generates resynchronisation storms tends to get its vector freshness checking quietly disabled by an operations team tired of the alarms.

## Roaming, N32, and the end of IPX trust

The N32 interface between SEPPs exists because 33.501 refuses to trust the IPX middle: TLS end-to-end between SEPPs plus application-layer protection of the N32 JSON objects (PRINS, the GSMA-defined profile, or the 3GPP JOSE-based protection) so intermediate IPX hops can neither read nor silently modify signaling. That is the first cryptographically enforced interconnect integrity in this industry, and it is real. But roaming brings deployment questions: which N32 protection profile was negotiated with each partner, whether replay detection on the exchange is enabled, and how the SEPP handles partners still in transitional configurations. I have yet to assess 5G roaming where every partner was on the same profile, and transitional states are where I test -- a fallback path that degrades N32 protection for a "legacy" partner is an interconnect downgrade attack handed a rulebase.

## Slicing is a token claim or it is nothing

A slice is a set of NFs and an S-NSSAI, and slice isolation is only meaningful if token scoping, transport isolation, and O&M separation all agree -- otherwise a slice is a label, not a boundary. The concrete test I run: obtain or observe a token scoped for one slice's NF service and attempt to use it against a producer in another slice. If the producer checks only signature and expiry, the slices are one administrative domain with two names, and anything that compromises the consumer slice's AMF path can reach the enterprise slice. That single test has told me more about a 5G core's real posture than any architecture document review, because it measures the enforcement rather than the intention.

## The operator decision path through a 5G core

The engagement has forks, and two of them consistently go wrong. Fork one: start at the radio edge or at the NRF? The radio is the tempting option -- SUCI, AKA, the glamorous layer -- and the wrong turn for scoping: the air interface is the best-defended layer of 5G by construction and the identity plane behind it the least governed, so an hour at the NRF registry tells you more than a week of radio captures. The right order is identity plane first, service plane second, transport third, radio last. Fork two: the discovery endpoint accepts a token from a consumer type that should never query that NF type. Escalate to token forgery, or report the scoping gap? Forging is the tempting move and the wrong turn in most frames: the scoping gap plus the observed absence of audience validation already proves the chain, and forging credentials on a live core risks tripping the exactly-once semantics of subscriber-state operations. Demonstrate the gap with the highest-privilege legitimate token the engagement holds, in a lab-mirrored NF pair. Fork three: N32 fallback for one partner -- test the downgrade live? Wrong turn against a production roaming path; breaking partner signaling mid-business-day is a diplomatic event. Use the SEPP's own configuration plus a staged N32 pair in the lab replicating the partner's negotiated profile.

## Quantitative reality: token lifetimes, registries, and certificate counts

The numbers in a 5G core decide which findings matter, so compute them. Token lifetime: TS 33.501's default access-token validity is 3600 seconds and operators leave it -- a stolen NF token is a one-hour window, but a stolen long-lived NF certificate or the key behind it is permanent, which is why the certificate inventory outranks the token inventory. Registry scale: a mid-size SA core runs 30 to 80 NF instances across AMF/SMF/UPF/UDM/AUSF/PCF/BSF/NRF/SEPP and vendor variants, each needing a certificate and a client record; an operator with no identity team is managing several hundred cryptographic identities with spreadsheets, which is why registry drift (lab NFs, PoC instances, decommissioned nodes) is a universal finding. Discovery abuse: Nnrf_NFDiscovery is unauthenticated-capable in many deployments, and one query per NF type maps the core -- 10 queries and the attacker has the topology that took the operator a year to draw. Sizing: a core with 40 NFs minting tokens on demand sees thousands of issuances per hour at steady state,

## Assessment mechanics that actually pay

The most productive 5G core tests are unglamorous: capture HTTP/2 service traffic at the load balancer (with authorization, on an engagement that permits it) and classify which NF pairs actually run mTLS versus opportunistic TLS; query the NRF registry (Nnrf_NFDiscovery) and diff it against the CMDB -- NFs registered by a lab or a decommissioned PoC are standing unmanaged identities; review OAuth client registrations on the NRF for wildcard scopes or missing NF-type restriction;

| Finding class | Wire-level artifact | What it actually means | Severity driver |
|---|---|---|---|
| Token presence-only validation | Authorization header accepted without aud check | capability model is fiction; lateral NF movement trivial | any compromised NF = domain of NFs |
| TLS terminated at shared LB | plaintext JSON at LB taps | SBA traffic is interceptable by ops plane | who can tap the LB |
| NRF registry drift | lab/PoC NF instances registered | unmanaged identities with valid mTLS | count of unknown instances |
| Wildcard OAuth scopes | consumer registered for all NF types | blast radius of one NF key | scope breadth in registration |
| N32 profile mismatch | PLMN on PRINS, partner on JOSE fallback | downgrade or cleartext interconnect path | fallback behavior per partner |
| Shared home SUCI key | same pubkey across operators | global IMSI de-concealment | key provenance, rotation |

## Cost accounting: what 5G core testing costs in noise

The service-based architecture is unusually generous to the tester on noise, and the ledger is worth stating because it shapes test order. Read-only NRF queries and discovery calls are indistinguishable from normal NF churn -- thousands of registrations and status notifications flow per hour, and two more API calls vanish in that baseline. Token requests likewise: the NRF mints tokens constantly, and one more request scoped for an unusual service is a needle the audit log holds but no rate alarm catches. The genuinely loud steps are state-changing ones: an NFRegister from an unregistered instance creates a standing artifact, notifications propagate to subscribed NFs, and a fraudulent NFRegistration is persistent until someone deletes it -- which is why registration tampering tests run only in lab-mirrored NRF instances, never against production registries. The quietest highest-yield activity in the entire engagement is log and config review -- the OAuth client registrations, the SEPP's per-partner profile table, the LB tap point -- all of it zero packets, all of it the material the pantomime-gap measurements get built from.

## What defenders still see when the SBA is compromised

When an NF is compromised, the protocol will faithfully authenticate the attacker, so detection lives in identity behavior. What I build on: NRF audit logs -- access-token issuance rate per consumer NF, and any token request for an NF service the consumer has never called before is the 5G analogue of impossible travel; certificate transparency internal to the CA -- every certificate issued to an NF instance should reconcile to the registry, and an issuance for an unregistered instance is the core's most important alarm; The honey element that catches what rules miss: a decoy NF service registered in the NRF with no legitimate consumers -- any token request against it is signal with effectively zero false-positive rate.

A confession from these engagements: the honest state of most 5G SA cores I have assessed is "33.501 compliance checkbox, bearer-token reality." The organizations that actually had the capability model working were the ones who could answer, without looking, which team owns NF certificate issuance and OAuth client governance -- because someone owning identity was the prerequisite, not the protocol.

## Failure modes and how they announce themselves

Failure one: the NRF query returns an empty registry to a token the client insists is valid. Usual cause is the wrong API root (wrong `nnrf-nfm`/`nnrf-disc` naming, or an unrouted version path); the wrong recovery is concluding the NRF is locked down, the right one is validating the path with a legitimate NF's own working call first -- the difference between "denied" and "misrouted" is the entire finding. Failure two: the audience-mismatch probe returns 200 on one producer and 401 on another, and the report averages them into "partially enforced." Wrong recovery: a severity hedge. Right recovery: per-producer findings, because the attacker routes around the enforcing producers through the non-enforcing ones -- the average of a wall and a gate is a hole. Failure three: the mTLS capture at the LB shows plaintext, but the tap point sits behind TLS termination by design and the operator disputes the finding. Re-derive the tap path from the LB config and test whether the ops plane can reach it; the capture is only a finding when someone who should not hold subscriber signaling can reach the tap. Failure four, the quietest: token validation looks enforced everywhere, but the NRF issues tokens to any authenticated NF for any audience. The tell is a legitimate consumer successfully requesting a token scoped for a service it has no business relationship with -- the reason the NRF audit log is the most important log in the core, and usually the least-read one.

If your NFs check that a token exists instead of what it authorizes, TS 33.501 handed you the shape of capability-based security without its substance -- and the NRF is now the softest identity provider you own.

## The dialectic: the strongest defense, stated honestly

State the defense better than the vendors do. A mature 5G SA core can genuinely enforce: mTLS on every SBA interface with per-NF certificates from a private PKI, OAuth tokens validated for signature, audience, and expiry at each producer, TLS 1.3 with the NRF as sole authorization server, SEPP-to-SEPP N32 with JOSE protection and replay detection enabled, and the home SUCI key generated in an HSM under dual control. Stated that way, the core is a capability-based system: a compromised AMF cannot even mint a useful token against the UDM.

The bypass evolution against that posture is measurable at each rung. Token validation with audience checking dies to token theft within the allowed audience: an attacker holding the AMF's own identity requests tokens the AMF legitimately could, and audience validation passes because the audience is correct -- capability systems authenticate the holder, they do not judge intent. The SUCI concealment dies to key provenance, exactly as the SUCI section above argues -- the strongest math on the air interface is undone by a shared home key.



## End-to-end trace: one token, from mint to misuse

Follow one artifact: an access token a compromised AMF uses to read subscriber data from the UDM.

1. Request. The AMF sends Nnrf_AccessToken_Get to the NRF: requesterNfType AMF, targetNfType UDM, targetNfService nudm-sdm. Transition: intent becomes a token request on the identity plane.
2. Issuance. The NRF validates the AMF's certificate-bound client identity and mints a JWT -- iss nrf, aud nudm-sdm, exp now+3600, cnf with cert thumbprint. Transition: authorization decision becomes a bearer-ish capability, bound in theory to the TLS channel.
3. Discovery. The AMF resolves the UDM instance via Nnrf_NFDiscovery, filtering on targetNfType and S-NSSAI. Transition: capability becomes a concrete producer endpoint.
4. Transport. HTTP/2 connection to the UDM; if mTLS is real, the channel is pinned to the AMF's certificate. Transition: capability enters the service plane.
5. Invocation. GET nudm-sdm/...-data with the JWT in Authorization. The UDM checks signature and expiry; audience checking is the fork -- many producers stop here. Transition: token becomes a data access.
6. Exfiltration. Subscriber subscription data returns as JSON over the same HTTP/2 stream. Transition: data becomes an attacker-held asset, observable only as an anomalous-but-authenticated 200.


## Actor tiers: the same NRF, three opponents

Script kiddie: runs a public 5G-core scanner against the SBA range, hammers Nnrf_NFDiscovery unauthenticated where it works, and greps responses for nf-instances. 

Organized intrusion set: enters through a managed laptop on the O&M network, uses a legitimately enrolled NF identity (stolen or minted via the ops PKI), makes discovery and token requests at a rate indistinguishable from steady-state churn, and exfiltrates slowly across weeks. Defenders see nothing at the network layer; the only tell is NRF audit logs nobody reads -- token issuance for service pairs that never occurred in the baseline.

Advanced actor: never touches the SBA. They target the SEPP partner profile table, or the home SUCI key's custody chain, or the O&M plane's jump host, and let the protocol authenticate them the rest of the way.

## Detection engineering artifact: KQL for impossible service pairs

The core's richest untapped log is the NRF's access-token issuance record. The rule I build on it:

```
AzureDiagnostics
| where Category == "NRF_AccessToken"
| extend consumer = tostring(claim_requester), svc = tostring(claim_targetService)
| summarize first_seen=min(TimeGenerated), calls=count() by consumer, svc
| where first_seen > ago(7d)
| project consumer, svc, first_seen, calls
```

False-positive budget: legitimate consumers do occasionally adopt new services -- network slicing rollouts and vendor upgrades both change service pairings. In a 50-NF core I measured two to five genuine first-pairs per month, each correlating to a change ticket. Cost the rule accordingly: five reviewable events a month against a telemetry class that currently has no rule at all. The reason this beats per-producer anomaly detection is that the NRF log is central, structured, and written before any producer can be tricked.

## What I would hunt next

Three adjacent surfaces this topic implies. Registry ghosting: NF instances registered by lab and PoC environments that later become production-reachable -- I would diff the live NRF registry against the CMDB and hunt every instance with no owner. Registry ghosting and the O&M bridge: the SBA is only as isolated as the network that manages it -- I would map every path from corporate IT into the core's management VLANs, because in every assessment so far, that path was the real one. The protocol defends the plane it was designed to defend; hunt the planes it never considered.

## Proof of concept

`v5-poc/5g-security-assessment-poc.py` replays producer-side claim validation on a lab SBA access token -- lifetime, audience, scope plausibility -- proving the mint-monopoly failure. On the lab fixture it ends `verdict: 2 checks failed -- token crosses NF-type boundary unchallenged`; with producer audience checks on, the same token passes.

```
aud = claims.get("aud", [])
if requested_service and requested_service not in aud:
    print("[FAIL] audience: token aud=%s, requested service %s"
          % (",".join(aud), requested_service))
    failures += 1
    scope = claims.get("scope", "").split()
    if requested_service in scope:
        print("[WARN] scope grants %s without relationship evidence"
              % requested_service)
```

## The lab

`v5-lab/5g-security-assessment-lab.yml`: a docker token fixture, plus an Open5GS VM recipe for a lab NRF. Either path runs the POC in under half an hour.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
