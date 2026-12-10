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

## SUCI -- concealment is a key-governance problem, not a protocol feature

5G replaces the plaintext IMSI on the air interface with the SUCI, a subscriber concealed identifier produced with ECIES against the home network public key -- the IMSI stops being broadcast at every registration, killing passive IMSI-catcher tracking wholesale. That is a genuine win and I defend it precisely. But who generated the key, and where did it travel? Concealment is only as strong as key governance: the home network private key paired with the pubkey encoded in the routing indicator lives in the UDM/ARPF, and if the same home key pair ships across a vendor's customer base -- which has happened in this industry -- the concealment is worth nothing against anyone holding that key. I assess SUCI the way I assess any crypto deployment: which key, generated where, rotated when, and what proves the routing indicator maps where the operator thinks it does. Authentication itself carries over as 5G-AKA and EAP-AKA', anchored in the SEAF with key derivation down to Kseaf, Kamf, and the split anchors for N3 and N9. The hierarchy is sound; the assessment question is whether USIM, AUSF, and UDM agree on SQN handling, because a buggy HSS that generates resynchronisation storms tends to get its vector freshness checking quietly disabled by an operations team tired of the alarms.

## Roaming, N32, and the end of IPX trust

The N32 interface between SEPPs exists because 33.501 refuses to trust the IPX middle: TLS end-to-end between SEPPs plus application-layer protection of the N32 JSON objects (PRINS, the GSMA-defined profile, or the 3GPP JOSE-based protection) so intermediate IPX hops can neither read nor silently modify signaling. That is the first cryptographically enforced interconnect integrity in this industry, and it is real. But roaming brings deployment questions: which N32 protection profile was negotiated with each partner, whether replay detection on the exchange is enabled, and how the SEPP handles partners still in transitional configurations. I have yet to assess 5G roaming where every partner was on the same profile -- the long tail of roaming agreements guarantees transitional states for years, and transitional states are where I test, because a fallback path that degrades N32 protection for a "legacy" partner is an interconnect downgrade attack handed a rulebase.

## Slicing is a token claim or it is nothing

A slice is a set of NFs and an S-NSSAI, and slice isolation is only meaningful if token scoping, transport isolation, and O&M separation all agree -- otherwise a slice is a label, not a boundary. The concrete test I run: obtain or observe a token scoped for one slice's NF service and attempt to use it against a producer in another slice. If the producer checks only signature and expiry, the slices are one administrative domain with two names, and anything that compromises the consumer slice's AMF path can reach the enterprise slice. That single test has told me more about a 5G core's real posture than any architecture document review, because it measures the enforcement rather than the intention.

## Assessment mechanics that actually pay

The most productive 5G core tests are unglamorous: capture HTTP/2 service traffic at the load balancer (with authorization, on an engagement that permits it) and classify which NF pairs actually run mTLS versus opportunistic TLS; query the NRF registry (Nnrf_NFDiscovery) and diff it against the CMDB -- NFs registered by a lab or a decommissioned PoC are standing unmanaged identities; review OAuth client registrations on the NRF for wildcard scopes or missing NF-type restriction; and check whether the OAuth token endpoint itself requires mTLS or whether any authenticated NF can mint tokens for any audience. None of this resembles "5G hacking" from the outside, and all of it determines whether the SBA security model exists in reality or only in the diagram.

| Finding class | Wire-level artifact | What it actually means | Severity driver |
|---|---|---|---|
| Token presence-only validation | Authorization header accepted without aud check | capability model is fiction; lateral NF movement trivial | any compromised NF = domain of NFs |
| TLS terminated at shared LB | plaintext JSON at LB taps | SBA traffic is interceptable by ops plane | who can tap the LB |
| NRF registry drift | lab/PoC NF instances registered | unmanaged identities with valid mTLS | count of unknown instances |
| Wildcard OAuth scopes | consumer registered for all NF types | blast radius of one NF key | scope breadth in registration |
| N32 profile mismatch | PLMN on PRINS, partner on JOSE fallback | downgrade or cleartext interconnect path | fallback behavior per partner |
| Shared home SUCI key | same pubkey across operators | global IMSI de-concealment | key provenance, rotation |

## What defenders still see when the SBA is compromised

When an NF is compromised, the protocol will faithfully authenticate the attacker, so detection lives in identity behavior. What I build on: NRF audit logs -- access-token issuance rate per consumer NF, and any token request for an NF service the consumer has never called before is the 5G analogue of impossible travel; certificate transparency internal to the CA -- every certificate issued to an NF instance should reconcile to the registry, and an issuance for an unregistered instance is the core's most important alarm; HTTP/2 flow metadata at the LB -- which NF pairs communicate, since a producer receiving calls from a consumer outside its design topology is either drift or movement; and mTLS handshake failures at producers, which spike when someone is testing keys they should not have. The honey element that catches what rules miss: a decoy NF service registered in the NRF with no legitimate consumers -- any token request against it is signal with essentially zero false-positive rate.

A confession from these engagements: the honest state of most 5G SA cores I have assessed is "33.501 compliance checkbox, bearer-token reality." The organizations that actually had the capability model working were the ones who could answer, without looking, which team owns NF certificate issuance and OAuth client governance -- because someone owning identity was the prerequisite, not the protocol.

If your NFs check that a token exists instead of what it authorizes, TS 33.501 handed you the shape of capability-based security without its substance -- and the NRF is now the softest identity provider you own.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
