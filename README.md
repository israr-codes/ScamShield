# ScamShield

ScamShield's React/Vite scanner uses the FastAPI threat-intelligence service in
[`python-api/`](./python-api/). The existing Express service in [`backend/`](./backend/)
is retained and is not used by the updated frontend proxy.

The scanner page sends one URL at a time to URLhaus, ThreatFox, AlienVault OTX,
and AbuseIPDB. The active URL scan does not call Google Safe Browsing or
VirusTotal. The API does not persist scan content or download page content.
It expands redirects using HEAD and a bounded one-byte-range GET fallback,
validating and pinning each public destination before connecting.
URLhaus checks the final URL; ThreatFox and AlienVault OTX check its hostname.
AbuseIPDB is supporting IP-reputation evidence only: when configured, the API
resolves the hostname to one public IP and labels that result as IP-level, not
a direct URL detection. The scanner makes only bounded redirect-check requests;
it does not crawl or download page content.

## Setup

Requirements: Python 3.10+ and Node.js for the frontend.

### Configure and run FastAPI

In PowerShell:

```powershell
cd python-api
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Set the following values in `python-api/.env` using keys from the providers:

- `URLHAUS_AUTH_KEY`
- `THREATFOX_AUTH_KEY`
- `OTX_API_KEY`
- `ABUSEIPDB_API_KEY`

Keep `.env` private; it is ignored by git. API keys are read only by FastAPI and
are never returned to the frontend. With missing credentials, the corresponding
provider is reported as unavailable; it is not treated as clean.
Settings are loaded when the API starts; restart FastAPI after changing `.env`.

ThreatFox Community API calls are disabled until you set
`THREATFOX_TERMS_CONFIRMED=true`. Confirm this only after checking that your
intended deployment and provider plan permit the use. Optional verdict
thresholds are `SCAMSHIELD_SUSPICIOUS_SCORE_THRESHOLD` (default `30`) and
`SCAMSHIELD_MALICIOUS_SCORE_THRESHOLD` (default `80`); the suspicious threshold
must remain lower than the malicious threshold.

Start the API:

```powershell
python -m uvicorn app.main:app --host 127.0.0.1 --port 8081 --reload
```

### Run the frontend

In another terminal:

```powershell
cd frontend
npm install
npm run dev
```

Vite proxies `/api` requests to the local FastAPI server on port 8081.

## API and Swagger

FastAPI's interactive Swagger UI is available at `http://127.0.0.1:8081/docs`.
The OpenAPI JSON is at `/openapi.json`.

| Method | Path | JSON request |
| --- | --- | --- |
| `POST` | `/api/scan` | `{"url":"https://example.com/path"}` |
| `POST` | `/api/scan/url` | Legacy provider-result response |
| `GET` | `/api/health` | — |

Try a request with Swagger UI or PowerShell:

```powershell
Invoke-RestMethod -Uri http://127.0.0.1:8081/api/scan `
  -Method Post -ContentType 'application/json' `
  -Body '{"url":"https://example.com/path"}'
```

The URL scanner endpoint returns `submittedUrl`, `finalUrl`, `redirected`,
``resolvedIp` (the public IPv4 used for the final connection, or `null` when no
public IPv4 is available), `verdict` (`Safe`, `Suspicious`, `Malicious`, or
`Inconclusive`), `riskScore`, `sources`, and `scanTimestamp`. Sources include
redirect status, local heuristic findings, the four configured providers, the
scoring explanation, and provider errors. AbuseIPDB is capped as supporting IP
evidence; it cannot confirm a URL as malicious, including when the URL uses a
raw IP address.

A `Safe` verdict requires all four providers to return no known match,
completed redirect analysis, and no local heuristic findings. It is not a
safety guarantee. The suspicious and malicious thresholds are configurable as
described above. Only high-confidence URLhaus or ThreatFox matches can support
a `Malicious` verdict; OTX pulse associations, AbuseIPDB IP reputation, and
heuristics are supporting evidence. Missing or unavailable provider results
never count as clean. The scoring method, thresholds, evidence, and component
contributions are included in `sources.riskAnalysis`.

The legacy scan routes return `submitted_indicator`, `risk_score`,
`risk_classification`, individual `providers`, deduplicated `evidence`,
`scan_timestamp`, `api_errors`, `unavailable_services`, `recommendations`, and
the deterministic scoring explanation. Provider statuses are `detected`,
`no_match`, `not_applicable`, or `unavailable`. `GET /api/health` reports API
process health only; it does not verify provider credentials or connectivity.

The legacy `/api/scan/url`, `/api/scan/domain`, and `/api/scan/ip` routes remain
for compatibility and return `MALICIOUS`, `SUSPICIOUS`, `NO_KNOWN_THREATS`, or
`INCONCLUSIVE`. The legacy URL route also uses only URLhaus, ThreatFox,
AlienVault OTX, and AbuseIPDB. Domain and IP routes are outside the current URL
scanner workflow. `NO_KNOWN_THREATS` and `Safe` are not safety guarantees.

The URL score is an explainable evidence score, not a probability. Duplicate
findings for the same normalized indicator use the strongest signal; distinct
additional indicators contribute 25% of their points. OTX pulse associations
are informational, AbuseIPDB findings are capped at 20 points and kept
informational for URL scans, and local heuristics are capped at 30. A five-point
uncertainty floor is not a threat finding. Redirects add five points and
network-safety blocks add 20. The configured suspicious threshold defaults to
30. A malicious verdict requires a confirmed URLhaus or ThreatFox finding and
a score meeting the configured malicious threshold, which defaults to 80.
Safe requires complete redirect analysis, all four providers returning no
known match, and no heuristic findings.

Private/reserved IPs, local hostnames, embedded URL credentials, malformed
URLs, and unsupported schemes are rejected. Redirect expansion blocks
non-public DNS answers, pins each connection to its validated public IP to
prevent rebinding, restricts requests to standard HTTP(S) ports, follows at
most five hops, and does not read response bodies. DNS resolution is also used
when AbuseIPDB is configured, to select a public address for supporting
IP-reputation evidence. ScamShield does not crawl submitted websites.

## Rate limits and provider terms

The default scan quota is a global `4/minute` and `500/day` per FastAPI process.
The in-memory quota resets on process restart and is not shared across workers
or hosts; use shared quota storage before scaling. There are no automatic
retries after provider errors or `429` responses. Do not increase limits unless
the provider plan authorizes it.

Use each API only under its current terms and plan. In particular, URLhaus and
ThreatFox Community API usage is subject to abuse.ch fair-use terms; ThreatFox
may require a commercial subscription for commercial or for-profit use. Review
the [URLhaus API documentation](https://urlhaus-api.abuse.ch/),
[ThreatFox API and terms](https://threatfox.abuse.ch/api/),
[AlienVault OTX API](https://otx.alienvault.com/api),
[AbuseIPDB API documentation](https://docs.abuseipdb.com/) before deployment.
Indicators are transmitted to providers for lookup; do not submit data unless
you have permission to share it.

## Tests

```powershell
cd python-api
python -m pytest
cd ..\frontend
npm run build
npm run lint
```

Python tests use mocked HTTPX responses and safe deterministic fixtures; they do
not require API keys or send test indicators to external threat providers. They
validate provider parsing, errors, URL normalization, heuristic edge cases,
DNS public-address filtering, redirect safety, duplicate evidence merging,
configurable thresholds, and conservative scoring outcomes. Live provider
integration and deployment security testing still require valid credentials
and must be completed before production use.
