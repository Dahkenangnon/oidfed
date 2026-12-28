# Federation examples

The guides use an academic sign-in and a driving licence presentation to show how participants establish trust. The identifiers below are reserved for the examples.

The academic example in [Appendix A](https://openid.net/specs/openid-federation-1_0.html#appendix-A) follows a researcher signing in through Umeå University's OP to access the LIGO Wiki:

```text
edugain.example (Trust Anchor)
├── swamid.example (Intermediate)
│   └── umu.example (Intermediate)
│       └── op.umu.example (OpenID Provider Leaf)
└── incommon.example (Intermediate)
    └── wiki.ligo.example (Relying Party Leaf)
```

The diagram uses the runnable identifiers for the Appendix A participants. The branches show federation relationships, not browser redirects. Both participants can establish paths to eduGAIN even though their immediate Superiors differ. SWAMID and InCommon can also act as Trust Anchors for their own federations; the diagram shows their intermediate position under eduGAIN.

These guides connect that model to `TrustAnchor`, `Intermediate`, and `Leaf`, and to the OIDC and Wallet role APIs. The [Wallet overview](../features/16.wallet.md) uses a separate driving licence example based on the Wallet specification's architecture. Runnable examples use the reserved addresses listed below.

Use the [software crypto helper](software-crypto.ts) for local keys or the [custom crypto example](custom-crypto.ts) to adapt a signer. To run sign-in across processes, follow the [local federation demo](../../examples/federation/README.md), including its certificate and hostname setup.

## Shared scenarios

The guides use two examples. The academic federation comes from Federation Appendix A. The driving licence federation illustrates the Wallet profile.

<details>
<summary>Meet the academic federation from Appendix A</summary>

**eduGAIN** is the selected **Trust Anchor**. **SWAMID** and **InCommon** are its Intermediates in this example. SWAMID enrolls **Umeå University**, which enrolls its OP; InCommon enrolls the **LIGO Wiki**, which acts as the RP. **Maya** is the researcher signing in at her university to use the wiki.

This follows the illustrative topology in [Federation Appendix A](https://openid.net/specs/openid-federation-1_0.html#appendix-A). The runnable examples use reserved `.example` addresses, not production services. The additional **Research Portal** and **Research API** are supplementary examples for roles beyond that topology. [Example identifiers](#example-entity-identifiers) keep those actors distinct.

</details>

<details>
<summary>Meet the driving licence participants</summary>

The example **Driving Licence Federation** operates a **Trust Anchor**. The **Licensing Authority** issues **Maya**'s driving licence. The **Wallet Provider** supplies her wallet solution and attests her wallet instance. The **Car Rental Company** requests a presentation and verifies it before making a rental decision.

An **Accreditation Authority** owns an example approved-verifier Trust Mark type. A **Verifier Auditor** can issue that mark under its delegation and the anchor's policy. The rental company holds the mark. These organizational roles are separate from Maya and her wallet instance.

This is an illustrative application of [Wallet Draft 06's model](https://openid.net/specs/openid-federation-wallet-1_0-06.html#section-4). The names, accreditation policy, and `.example` addresses describe this documentation's example, not a prescribed licence scheme. [Example identifiers](#example-entity-identifiers) are listed below.

</details>

## Example Entity Identifiers

The academic example uses these reserved addresses for the participants in Appendix A.

| Participant | Example identifier | Role |
|---|---|---|
| **eduGAIN** | `https://edugain.example` | Selected academic Trust Anchor |
| **SWAMID** | `https://swamid.example` | Intermediate under eduGAIN |
| **Umeå University** | `https://umu.example` | Intermediate under SWAMID |
| **Umeå University OP** | `https://op.umu.example` | OP Leaf under the university |
| **InCommon** | `https://incommon.example` | Intermediate under eduGAIN |
| **LIGO Wiki** | `https://wiki.ligo.example` | RP Leaf under InCommon |
| **Research Portal** | `https://portal.example` | Supplementary RP example under InCommon |
| **Research API** | `https://research-api.example` | Supplementary OAuth resource example |
| **Driving Licence Federation** | `https://licence-federation.example` | Example Wallet federation Trust Anchor |
| **Licensing Authority** | `https://licensing-authority.example` | Credential Issuer |
| **Licence Authorization Service** | `https://auth.licensing-authority.example` | Authorization server, when separate |
| **Wallet Provider** | `https://wallet-provider.example` | Wallet Provider organization |
| **Car Rental Company** | `https://car-rental.example` | Credential Verifier and accreditation holder |
| **Accreditation Authority** | `https://accreditation.example` | Example Trust Mark Owner |
| **Verifier Auditor** | `https://auditor.example` | Delegated Trust Mark Issuer |

**Maya** is the example end user. Her wallet instance has its own key and Wallet Attestation; it is distinct from the Wallet Provider's federation entity. Replace or locally route the reserved URLs when running a network example. Extra `.example` addresses in isolated snippets illustrate alternative configurations and do not change these two topologies.

## Using the examples

Start with the public host and role APIs: `TrustAnchor` and `Intermediate` from `@oidfed/authority`, `Leaf` from `@oidfed/leaf`, and the protocol roles from `@oidfed/oidc` and `@oidfed/wallet`. The guides show where to configure dependencies and which operation exercises them.

Core supplies shared contracts, verification profiles and storage adapters. Direct core operations are used where the task needs a remote endpoint client, standalone publication, or another capability without a matching host or role operation. Those cases are explained beside their examples.

See [Reading the examples](../concepts.md#reading-the-examples) for the discovery, validation and parsing result conventions.

The [API reference](https://oidfed.com/docs/api) lists public APIs and their contracts.

[Next: 1. Federation participants](../features/1.federation-participants.md)
