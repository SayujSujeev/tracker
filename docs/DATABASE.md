# Database schema

SQLAlchemy models in `app/models.py` are the source of truth. `init_db()` creates the tables on SQLite or PostgreSQL. Timestamps are stored as naive UTC.

## Identity and audit

| Table | Purpose | Important columns |
| --- | --- | --- |
| `users` | Platform accounts | `email` unique, `password_hash`, `role` (`admin`, `analyst`, `viewer`, `executive`), `is_active` |
| `api_keys` | Machine access | `prefix`, `key_hash` (SHA-256 with the server secret), `role`, `is_active`, `last_used_at` |
| `audit_logs` | Who did what | `actor`, `action`, `resource`, `detail`, `ip`, `created_at` |

Passwords use PBKDF2-HMAC-SHA256. API keys and passwords are never stored in clear text. The one-time files under `data/` are created only when a secret is generated.

## Collection

| Table | Purpose | Important columns |
| --- | --- | --- |
| `feeds` | RSS and advisory sources | `name`, `url`, `category`, `enabled`, `last_status`, `last_error` |
| `articles` | Collected reporting | `url` unique, `source`, `author`, `published_at`, `content`, `summary`, `content_hash`, `countries_text`, `industries_text`, `risk_score`, `risk_level`, `demo` |
| `brands` | Monitored Alshaya brands | `name`, `slug`, `sector`, `official_domains`, `keywords`, `email_domains`, `case_sensitive`, `active`, `discovered` |
| `brand_mentions` | Article-to-brand evidence | `article_id`, `brand_id`, `confidence`, `snippet`. Unique on article + brand |
| `threat_actors` | Tracked groups | `name`, `aliases`, `sophistication` 1-5, `industries`, `malware`, `last_seen` |
| `actor_techniques` | ATT&CK labels | `actor_id`, `technique_id`, `tactic`, `name`. Unique on actor + technique |
| `article_actors` | Article-to-actor link | Unique on article + actor |

`countries_text` and `industries_text` use the form `|UAE|Kuwait|` so filters work on both SQLite and PostgreSQL.

## Indicators and vulnerabilities

| Table | Purpose | Important columns |
| --- | --- | --- |
| `iocs` | Deduplicated indicators | Unique (`ioc_type`, `normalized`). `first_seen`, `last_seen`, `severity`, `risk_level`, `exportable`, `demo` |
| `ioc_sightings` | Every observation | `ioc_id`, `article_id`, `source`, `seen_at`, `context`, `country`. Unique on indicator + article + source |
| `enrichments` | Provider cache | Unique (`ioc_id`, `provider`). `payload`, `fetched_at`, `expires_at` |
| `cves` | NVD and CISA KEV | `cve_id` unique, `cvss`, `kev`, `ransomware_use`, `exploited`, `mitigation`, `references`, `risk_score` |
| `cve_mentions` | Article-to-CVE link | Unique on article + CVE id |

Indicator types: `ipv4`, `ipv6`, `domain`, `url`, `email`, `md5`, `sha1`, `sha256`, `sha512`, `cve`, `yara`, `malware_family`, `threat_actor`.

Only routable network indicators and file hashes are marked exportable. Documentation addresses, reserved domains, and sample rows stay out of blocklists.

## Exposure, impersonation, incidents, operations

| Table | Purpose | Important columns |
| --- | --- | --- |
| `darkweb_mentions` | Exposure alerts | `external_id` unique, `mention_type`, `victim`, `country`, `exposure_count`, `email_domain`, `verified` (always false for claims), `demo` |
| `impersonations` | Lookalike domains and app-title watches | `value` unique, `kind`, `classification`, `confidence`, `reason`, `resolves` |
| `incidents` | Brand-linked cases | `dedup_key` unique, `severity`, `brand_id`, `article_id`, `actor_name`, `opened_at` |
| `risk_assessments` | Latest explained score | Unique (`subject_type`, `subject_key`). `score`, `level`, `explanation` |
| `job_runs` | Scheduler history | `name`, `status`, `started_at`, `finished_at`, `detail` |
| `provider_health` | Provider status without key values | `provider`, `configured`, `status`, `http_status`, `last_success_at` |
| `collection_cursors` | Incremental collection markers | `name`, `value` |
| `intel_sources` | Disclosure sources, disabled by default | `name`, `kind`, `enabled`, `last_status` |
| `applications` | Endpoint software inventory | `normalized_name`, `normalized_vendor`, `tier`, `total_endpoints`, `cpe_vendor`, `cpe_product` |
| `application_aliases` | Raw names and must-watch aliases | unique on application + alias |
| `application_raw_rows` | Mapping back to inventory rows | endpoints and versions per raw name |
| `application_cves` | CVE matches | `match_type`, `confidence`, `is_kev`, `version_unverified` |
| `application_articles` | News linked to an application | unique on application + article |
| `application_iocs` | Indicators linked to an application | unique on application + indicator |
| `import_reports` | Latest inventory import summary | `rows_read`, `merged`, `report` |

`darkweb_mentions.excerpt` is passed through redaction before insert. Onion URLs are dropped. Password and combo-list text is replaced. `email_domain` stores a corporate domain, not a mailbox.

## Risk bands

Scores are integers from 0 to 100.

| Band | Range |
| --- | --- |
| informational | 0-9 |
| low | 10-29 |
| medium | 30-54 |
| high | 55-79 |
| critical | 80-100 |

The factor list stored in `explanation` is the calculation. The points in that list are the points that were added.
