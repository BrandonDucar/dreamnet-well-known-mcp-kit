# DreamNet Trademark & Attestation Seal Policy

This repository's source code is licensed under an OSI-approved open-source license (`LICENSE`). **That code license grants copyright (and, where applicable under Apache-2.0, patent) permissions only—it does NOT grant any trademark, service mark, endorsement, or attestation authority.**

## 1. Protected Marks & Attestation Seals

The following names, marks, badges, and seal identifiers are reserved trademarks/attestation marks of **Brandon Ducar (Sole Proprietor)** (`https://dreamnet.ink`):

- `DreamNet` and the DreamNet wordmark/logos
- `DreamNet Verified` and `dreamnet-verified`
- `God's Eye TV`
- `SUPER_THREAD_FISH_JURY` (official hosted arbitration seal)

## 2. Separation of Open-Source Code from Insured / Verified Seals

To prevent third-party forks or modified builds from forging insured or regulated seals:

1. **Forks and Derivative Works May Use the Code, Not the Seal:** You may fork, modify, and redistribute this repository under the terms of `LICENSE`, provided you remove or refrain from asserting `"DreamNet Verified"`, `"dreamnet-verified"`, or any DreamNet-insured / carrier-underwritten attestation status.
2. **Cryptographic Key Pinning:** Official DreamNet attestations, insurer evidence packs, and discovery badges are bound to DreamNet's official pinned Ed25519 SPKI public keys. Outputs signed with any other key are self-signed or third-party signed and **MUST NOT** be presented as `"DreamNet Verified"`.
3. **Fail-Closed Defaults:** Forks that alter `authority_granted: false` defaults, remove dual-judge/role-separation checks, or weaken pre-publish hygiene fences **MUST** display their own distinct `organization_name`, `provider`, and `key_id` and must not imply DreamNet endorsement.
4. **Permitted Factual Reference:** You may truthfully state that your software is "compatible with" or "built using open-source code from DreamNet" (`https://dreamnet.ink`), provided such statement does not imply official sponsorship, verification, or underwriting coverage.
