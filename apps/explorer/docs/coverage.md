# Explorer coverage

The hosted Explorer supports anonymous and explicitly approved private_key_jwt federation reads. Browser only also supports explicitly approved static header or form credentials for advertised methods. A directory result or an HTTP health check is informational. For a trust decision, choose an independently pinned anchor and validate the signed evidence.

| Specification supported by OidFed | What a deployer can test |
|---|---|
| OpenID Federation 1.1 | Entity identity, self-signature and pin, chosen superior's statement, discovered and supplied chains, effective metadata, policy, Trust Marks, resolver output and historical key publication |
| OpenID Federation 1.0 | The combined federation and OIDC trust workflows, using the same tools as the two 1.1 specifications |
| OpenID Federation for OpenID Connect 1.1 | RP, OP and OAuth effective role metadata, common pinned anchor and advertised registration methods |
| Extended Subordinate Listing draft 03 | Immediate subordinate IDs, type and Trust Mark filters, audit timestamps, update windows, selected claims and opaque continuation |
| Subordinate Events draft 01 | Signed events for a subject, verified with the validated authority's Federation Entity Keys |
| Entity Collection draft 01 | Advertised collection or independent browser endpoint, anchor selection, search, claim and language selectors, entity type and Trust Mark filters, informational results and opaque continuation |
| Wallet Architectures draft 06 | Organizational role metadata, issuer identifier binding, verifier provider and authorization server references, effective keys, policy, Trust Mark evaluations and offline checks of Wallet and Key Attestations, instance proofs, captured attestation status, signed verifier and DC API requests, and SD-JWT VC / JWT VC issuer-key binding |

## Deployment walkthrough

1. In Settings, open **Pin public Federation Entity Keys**, enter the independently obtained public JWKS and add the Trust Anchor Entity ID. Fetch its Entity ID in Entity Inspector and check the pin result.
2. Open a directory advertised by that authority. Follow a participant to its Entity Configuration and resolve its chain. To validate a captured chain without fetching anything, supply the JWT array and any required intermediate configurations in **Validate a supplied chain**.
3. In **Subordinate evidence**, check the authority's statement about that participant. Select signed event history where the authority advertises the extension.
4. For an OIDC deployment, enter the RP and OP in **Compare RP and OP trust**. For a wallet deployment, inspect each participant and follow its advertised provider or Authorization Server references under the same pin.

[Remaining Explorer capabilities](TODO.md) · [OidFed specification versions and implementation scope](../../../README.md)

Health distinguishes a verified operation from an HTTP response, a restricted endpoint, a check that needs input, and a failed check. Supply a subordinate ID to test Fetch or Subordinate Events. Trust Mark status needs a real mark and a separate status check.

The resolver can send one request per anchor or repeat the anchor parameter in one request. With a configured pin, it also validates the exact chain in the response and compares effective metadata. Metadata Diff keeps a successful result when the other anchor fails.

Settings can enable ML-DSA-44, ML-DSA-65 and ML-DSA-87 for Entity Configurations and Subordinate Statements. Verification requires support in the runtime performing the check. The public relay independently verifies endpoint advertisements.
