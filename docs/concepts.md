# OpenID Federation in one minute

Suppose a campus library wants to sign students in through a university. The library already trusts the federation's anchor and has its public keys. It can use those keys to check what the federation says about the university before trusting its sign-in endpoint.

```text
Trust Anchor
  └─ signs a statement about an Intermediate
       └─ signs a statement about a Leaf (the university sign-in service)
```

| Term | What it means for your application |
|---|---|
| Entity Identifier | The HTTPS URL that identifies a participant. The SDK's `entityId()` validates the identifier and gives it a distinct TypeScript type. |
| Entity Configuration (EC) | A participant’s self-signed statement containing its identifier, public federation keys, and declared metadata. |
| Subordinate Statement | A superior's signed statement about a direct subordinate, including the keys it recognizes for that participant. |
| Trust Anchor | The entity at which your application chooses to end a trust path. Configure its identifier and public keys from an independent trusted source. |
| Intermediate and Leaf | An Intermediate issues statements about subordinates and has a superior. A Leaf participates without issuing subordinate statements. |
| Trust Chain | Signed statements linking the participant to one of your configured anchors. Validate the signatures, identities, constraints, and expiry before using the result. |
| Metadata policy and effective metadata | Superiors can constrain or supply metadata. The result for a validated path is the effective metadata your application uses. |
| Trust Mark | A signed assertion that an entity meets specified criteria. Check its issuer and the requirements of your trust framework. |

## Reading the examples

In the academic sign-in example, Umeå operates the OpenID Provider (OP) and LIGO Wiki is the Relying Party (RP). In the driving licence example, Maya receives a credential and presents it to a verifier. [Meet the participants](examples/README.md).

Check `result.ok` before reading `result.value` from discovery. Lower-level chain validation exposes `valid`; schema safe-parsing exposes `success`. Each describes a different operation. [Learn OpenID Federation](https://learn.oidfed.com) explores the protocol in more depth.
