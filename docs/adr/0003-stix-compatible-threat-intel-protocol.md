# ADR 0003: STIX 2.1 Compatible Threat Intelligence Schema

- **Status:** Accepted
- **Date:** 2026-12-16

## Context

Sharing scam indicators in an incompatible custom format isolates OpenScamDefense from existing SOC, CERT, and open-source tools like MISP and TAXII servers. Conversely, naive sharing risks leaking private victim conversations or poisoning threat feeds.

## Decision

1. Define `ThreatIndicatorRecord` (`osd-intel/v1`) in `protocol/schema.py` with provenance, timestamps, expiration, verification status, cryptographic signature metadata, and revocation/correction links.
2. Enforce strict anti-PII validation rejecting email addresses, phone numbers, SSNs, card numbers, and private message bodies.
3. Implement `export_stix_bundle()` (`protocol/stix_export.py`) producing valid STIX 2.1 `bundle` JSON containing standard `indicator` objects.

## Consequences

- Seamless interoperability with STIX 2.1 / TAXII 2.1 / MISP tooling in Milestone 4 without sacrificing privacy protections.
