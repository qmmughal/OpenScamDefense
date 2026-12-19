# Country Pack Contribution Guide

Each regional pack lives under `rules/countries/<iso_code>.json` and must follow `rules/countries/schema.json`.

## Required Fields
- `country_code`, `country_name`, `languages`
- `official_domains` (verified government/regulator/central-bank domains — also used as anti-poisoning guards by `OpenScamIntel`)
- `payment_systems`, `local_brands`
- `reporting_resources` (name, contact, official HTTPS URL)
- `localized_warnings` (plain-language warning strings keyed by language/script tag)
- `scam_rules` (ReDoS-safe regexes validated by `validate_regex_safety`)
- `benign_test_cases` (legitimate messages that must remain `LOW` risk)

## Verify Locally
```bash
python -m unittest tests/test_country_packs.py -v
```
