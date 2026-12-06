import { useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  Clock3,
  ExternalLink,
  Globe2,
  Info,
  LoaderCircle,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import { scanUrl } from "../services/scannerApi.js";

const URL_PLACEHOLDER = "https://example.com";

const verdictStyles = {
  Malicious: {
    color: "red",
    description: "Strong threat-intelligence evidence matched this URL.",
  },
  Suspicious: {
    color: "amber",
    description: "Threat signals or URL characteristics warrant caution.",
  },
  Safe: {
    color: "green",
    description: "Available checks returned no known threats; this is not a safety guarantee.",
  },
  Inconclusive: {
    color: "slate",
    description: "Available evidence is insufficient to classify this URL.",
  },
};

const providerLabels = {
  urlhaus: "URLhaus",
  threatfox: "ThreatFox",
  alienvault_otx: "AlienVault OTX",
  abuseipdb: "AbuseIPDB · supporting IP reputation",
};

function badgeColor(color) {
  if (color === "red") return "border-red-400/20 bg-red-400/10 text-red-300";
  if (color === "amber") return "border-amber-400/20 bg-amber-400/10 text-amber-300";
  if (color === "green") return "border-emerald-400/20 bg-emerald-400/10 text-emerald-300";
  return "border-white/10 bg-white/5 text-gray-300";
}

function providerStatus(result) {
  if (result.status === "pending" || result.scanStatus === "pending") return "Analysis pending";
  if (result.status === "unavailable") return "Unavailable";
  if (result.status === "not_applicable") return "Not applicable";
  if (result.threatMatch === true) return "Threat match";
  if (result.status === "detected") {
    const severities = (result.findings ?? []).map((finding) => finding.severity);
    if (severities.includes("malicious")) return "Threat match";
    if (severities.includes("suspicious")) return "Suspicious signal";
    if (severities.includes("informational")) return "Informational signal";
    return "Provider finding";
  }
  if (result.status === "no_match") return "No known match";
  if (result.status === "completed" || result.scanStatus === "completed") return "Analysis complete";
  return "Unknown response";
}

function ProviderCard({ title, result = {}, children }) {
  const statusText = providerStatus(result);
  const positive = statusText === "Threat match";
  const pending = statusText === "Analysis pending";
  const suspicious = statusText === "Suspicious signal";

  return (
    <article className="rounded-xl border border-white/[0.07] bg-[#080D18]/60 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="text-sm font-semibold text-gray-200">{title}</h4>
        <span
          className={`rounded-full border px-2.5 py-1 text-[10px] font-semibold ${
            positive
              ? "border-red-400/20 bg-red-400/10 text-red-300"
              : pending || suspicious
                ? "border-amber-400/20 bg-amber-400/10 text-amber-300"
                : "border-white/10 bg-white/5 text-gray-400"
          }`}
        >
          {statusText}
        </span>
      </div>
      {result.error?.message && (
        <p className="mt-2 text-xs leading-5 text-amber-100/70">{result.error.message}</p>
      )}
      {children}
      {(result.findings ?? []).map((finding, index) => (
        <p
          key={`${finding.category ?? "finding"}-${finding.indicator ?? index}`}
          className="mt-2 break-all text-xs leading-5 text-gray-400"
        >
          {finding.description}
        </p>
      ))}
    </article>
  );
}

export function ScanResult({ scan }) {
  const sources = scan.sources ?? {};
  const verdict = verdictStyles[scan.verdict] ? scan.verdict : "Inconclusive";
  const style = verdictStyles[verdict];
  const otx = sources.alienvault_otx ?? sources.otx ?? {};
  const otxKey = sources.alienvault_otx ? "alienvault_otx" : "otx";
  const providerKeys = [
    "urlhaus",
    "threatfox",
    otxKey,
    "abuseipdb",
  ];
  const providerResults = providerKeys
    .map((key) => sources[key])
    .filter((provider) => provider && provider.status !== "not_applicable");
  const responded = providerResults.filter((provider) => provider.available === true).length;
  const redirect = sources.redirects ?? {};
  const errors = sources.errors ?? [];
  const riskAnalysis = sources.riskAnalysis ?? {};
  const heuristics = sources.heuristics ?? {};
  const scoreComponents = riskAnalysis.components ?? {};
  const isPositive = verdict === "Malicious" || verdict === "Suspicious";

  return (
    <section
      aria-live="polite"
      className={`mt-5 overflow-hidden rounded-2xl border bg-[#111827] shadow-[0_20px_60px_rgba(0,0,0,0.2)] ${
        style.color === "red"
          ? "border-red-400/20"
          : style.color === "amber"
            ? "border-amber-400/20"
            : style.color === "green"
              ? "border-emerald-400/20"
              : "border-white/10"
      }`}
    >
      <div className="p-5 sm:p-6">
        <div>
          <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-gray-200">
            <AlertTriangle className="text-amber-300" size={16} />
            Suspicious URL characteristics
          </h3>
          {heuristics.findings?.length > 0 ? (
            <ul className="space-y-2.5 text-sm leading-5 text-gray-400">
              {heuristics.findings.map((finding) => (
                <li key={`${finding.url}-${finding.category}`} className="flex gap-2.5">
                  <span className="mt-2 size-1.5 shrink-0 rounded-full bg-amber-400" />
                  <span>
                    {finding.explanation}
                    <span className="ml-1 text-xs text-gray-500">
                      +{finding.points} · {finding.severity}
                    </span>
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-gray-400">No suspicious URL pattern was identified.</p>
          )}
        </div>
      </div>

      <div className="flex flex-col gap-5 border-b border-white/[0.07] p-5 sm:flex-row sm:items-center sm:justify-between sm:p-6">
        <div className="flex min-w-0 items-center gap-4">
          <div className={`grid size-12 shrink-0 place-items-center rounded-xl border ${badgeColor(style.color)}`}>
            {isPositive ? <ShieldAlert size={25} /> : <ShieldCheck size={25} />}
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-lg font-bold">{verdict}</h2>
              <span className="rounded-full border border-white/10 bg-white/[0.04] px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider text-gray-400">
                URL reputation · no crawl
              </span>
            </div>
            <p className="mt-1 break-all text-sm text-gray-400">{scan.submittedUrl}</p>
            <p className="mt-2 text-xs text-gray-500">{style.description}</p>
          </div>
        </div>
        <div className="flex items-center gap-4 self-start sm:self-auto">
          <div className="text-right">
            <p className="text-xs text-gray-500">Risk score</p>
            <p className="font-semibold text-gray-200">{scan.riskScore} / 100</p>
          </div>
          <div className={`grid size-14 place-items-center rounded-full border-4 text-lg font-bold ${badgeColor(style.color)}`}>
            {scan.riskScore}
          </div>
        </div>
      </div>

      <div className="space-y-6 p-5 sm:p-6">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          <div className="rounded-xl border border-white/[0.07] bg-[#080D18]/60 p-4">
            <p className="text-xs font-medium uppercase tracking-wide text-gray-500">Submitted URL</p>
            <p className="mt-2 break-all text-sm text-gray-300">{scan.submittedUrl}</p>
          </div>
          <div className="rounded-xl border border-white/[0.07] bg-[#080D18]/60 p-4">
            <p className="flex items-center gap-2 text-xs font-medium uppercase tracking-wide text-gray-500">
              <ExternalLink size={13} />
              {redirect.status === "complete" ? "Final URL" : "Last known destination"}
            </p>
            <p className="mt-2 break-all text-sm text-gray-300">{scan.finalUrl}</p>
            {redirect.redirected && (
              <p className="mt-2 text-xs text-amber-200/80">
                Redirected through {redirect.hops ?? 0} hop(s). Verify the destination before continuing.
              </p>
            )}
            {redirect.error?.message && (
              <p className="mt-2 text-xs leading-5 text-amber-100/70">
                Redirect check: {redirect.error.message}
              </p>
            )}
          </div>
          <div className="rounded-xl border border-white/[0.07] bg-[#080D18]/60 p-4">
            <p className="text-xs font-medium uppercase tracking-wide text-gray-500">Resolved IPv4</p>
            <p className="mt-2 break-all text-sm text-gray-300">
              {scan.resolvedIp || "Unavailable"}
            </p>
            <p className="mt-2 text-xs leading-5 text-gray-500">
              Used for supporting IP reputation only; it is not direct URL evidence.
            </p>
          </div>
        </div>

        {errors.length > 0 && (
          <div className="rounded-xl border border-amber-400/15 bg-amber-400/[0.05] p-4">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-amber-100/90">
              <AlertTriangle size={16} className="text-amber-300" />
              Checks needing attention
            </h3>
            <ul className="mt-2 space-y-1.5 text-xs leading-5 text-gray-400">
              {errors.map((error, index) => (
                <li key={`${error.source}-${error.code}-${index}`}>
                  <span className="font-medium text-gray-300">{error.source}:</span> {error.message}
                </li>
              ))}
            </ul>
          </div>
        )}

        <div>
          <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-gray-200">
            <Globe2 className="text-[#16D9A5]" size={16} />
            Threat intelligence
            <span className="ml-auto text-xs font-normal text-gray-500">
              {responded} of {providerResults.length} applicable sources responded
            </span>
          </h3>
          <div className="grid gap-3 md:grid-cols-2">
            {["urlhaus", "threatfox", "alienvault_otx", "abuseipdb"].map((key) => {
              const result = key === "alienvault_otx" ? otx : (sources[key] ?? {});
              const details = result.details ?? {};
              const simpleDetails = Object.entries(details).filter(
                ([detailKey]) => !["pulses", "threat_tags"].includes(detailKey),
              );
              return (
                <ProviderCard key={key} title={providerLabels[key]} result={result}>
                  {simpleDetails.length > 0 && (
                    <p className="mt-2 break-all text-xs text-gray-500">
                      {simpleDetails
                        .map(([detailKey, value]) => `${detailKey.replaceAll("_", " ")}: ${value ?? "—"}`)
                        .join(" · ")}
                    </p>
                  )}
                  {key === "alienvault_otx" && details.threat_tags?.length > 0 && (
                    <p className="mt-2 break-all text-xs text-gray-400">
                      Threat tags: {details.threat_tags.join(", ")}
                    </p>
                  )}
                  {key === "alienvault_otx" && details.pulses?.length > 0 && (
                    <ul className="mt-2 space-y-1.5 text-xs text-gray-400">
                      {details.pulses.map((pulse, index) => (
                        <li key={`${pulse.name ?? "pulse"}-${index}`}>
                          {pulse.name || "Unnamed pulse"}
                          {pulse.author_name ? ` · ${pulse.author_name}` : ""}
                          {pulse.modified ? ` · ${pulse.modified}` : ""}
                        </li>
                      ))}
                    </ul>
                  )}
                </ProviderCard>
              );
            })}
          </div>
        </div>

        <div>
          <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-gray-200">
            <Info className="text-[#16D9A5]" size={16} />
            Reasons for the risk score
          </h3>
          <p className="mb-3 text-xs leading-5 text-gray-500">
            Provider evidence {scoreComponents.providerEvidence ?? 0} + local patterns{" "}
            {scoreComponents.heuristics ?? 0} + redirect signals {scoreComponents.redirects ?? 0} +
            {" "}corroboration {scoreComponents.corroboration ?? 0}.
          </p>
          <ul className="space-y-2.5 text-sm leading-5 text-gray-400">
            {(riskAnalysis.reasons ?? []).map((reason) => (
              <li key={reason} className="flex gap-2.5">
                <span className="mt-2 size-1.5 shrink-0 rounded-full bg-gray-500" />
                {reason}
              </li>
            ))}
          </ul>
          {riskAnalysis.explanation && (
            <details className="mt-3 rounded-xl border border-white/[0.07] bg-white/[0.02] px-4 py-3">
              <summary className="cursor-pointer text-xs font-medium text-gray-400 hover:text-gray-200">
                Scoring method: {riskAnalysis.method}
              </summary>
              <p className="mt-3 text-xs leading-5 text-gray-500">{riskAnalysis.explanation}</p>
            </details>
          )}
        </div>

        <p className="rounded-xl border border-white/[0.07] bg-white/[0.02] p-3.5 text-xs leading-5 text-gray-500">
          A “Safe” result means the available reputation checks returned no known match; it is not proof that a URL is safe. Redirect checks use HEAD requests and, when needed, a one-byte-range GET without downloading page content.
        </p>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.07] bg-white/[0.02] px-5 py-3.5 text-xs text-gray-500 sm:px-6">
        <span className="inline-flex items-center gap-1.5">
          <Clock3 size={14} />
          Scanned at: {new Date(scan.scanTimestamp).toLocaleString()}
        </span>
        <span>Reputation results are time-sensitive and not a safety guarantee.</span>
      </div>
    </section>
  );
}

function Scanner() {
  const navigate = useNavigate();
  const [content, setContent] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState("");

  function updateContent(value) {
    setContent(value);
    setError("");
  }

  async function analyzeContent(event) {
    event.preventDefault();
    if (!content.trim() || isLoading) return;

    setError("");
    setIsLoading(true);
    try {
      const scanResult = await scanUrl(content.trim());
      navigate("/results", { state: { scanResult } });
    } catch (scanError) {
      setError(scanError instanceof Error ? scanError.message : "The scan could not be completed.");
    } finally {
      setIsLoading(false);
    }
  }

  return (
    <div className="relative min-h-screen overflow-hidden bg-[#080D18] text-[#F8FAFC]">
      <div className="pointer-events-none absolute inset-x-0 top-0 h-[460px] bg-[radial-gradient(ellipse_at_top,rgba(22,217,165,0.10),transparent_65%)]" />
      <header className="relative border-b border-white/10">
        <nav className="mx-auto flex max-w-7xl items-center justify-between px-5 py-5 sm:px-8">
          <Link to="/" className="flex items-center gap-2.5" aria-label="ScamShield home">
            <span className="grid size-10 place-items-center rounded-xl border border-emerald-400/20 bg-emerald-400/10">
              <ShieldCheck className="text-[#16D9A5]" size={23} />
            </span>
            <span className="text-xl font-bold tracking-tight sm:text-2xl">
              Scam<span className="text-[#16D9A5]">Shield</span>
            </span>
          </Link>
          <Link
            to="/"
            className="inline-flex items-center gap-2 rounded-lg px-3 py-2 text-sm font-medium text-gray-300 transition hover:bg-white/5 hover:text-white"
          >
            <ArrowLeft size={17} />
            <span>Back to Home</span>
          </Link>
        </nav>
      </header>

      <main className="relative mx-auto max-w-5xl px-5 pb-20 pt-12 sm:px-8 sm:pt-16">
        <section className="mb-9 text-center">
          <div className="mx-auto mb-5 grid size-14 place-items-center rounded-2xl border border-emerald-400/20 bg-emerald-400/10 shadow-[0_0_40px_rgba(22,217,165,0.08)]">
            <ScanSearch className="text-[#16D9A5]" size={28} />
          </div>
          <div className="mb-3 inline-flex items-center gap-2 rounded-full border border-white/10 bg-white/[0.03] px-3 py-1 text-xs font-medium text-gray-400">
            <span className="size-1.5 rounded-full bg-[#16D9A5]" />
            SCAMSHIELD THREAT INTELLIGENCE
          </div>
          <h1 className="text-3xl font-bold tracking-tight sm:text-4xl">Security Scanner</h1>
          <p className="mx-auto mt-3 max-w-xl text-sm leading-6 text-gray-400 sm:text-base">
            Check a URL with four threat-intelligence providers and cautious local URL analysis.
          </p>
        </section>

        <div className="mx-auto max-w-3xl">
          <form
            onSubmit={analyzeContent}
            className="rounded-2xl border border-white/10 bg-[#111827]/90 p-5 shadow-[0_24px_80px_rgba(0,0,0,0.28)] sm:p-8"
          >
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <label htmlFor="scan-url" className="text-sm font-semibold text-gray-200">
                URL to check
              </label>
              <span className="inline-flex items-center gap-1.5 text-xs text-gray-500">
                <ShieldCheck size={13} className="text-[#16D9A5]" aria-hidden="true" />
                No page content is downloaded
              </span>
            </div>
            <div className="flex items-center gap-3 rounded-xl border border-white/10 bg-[#080D18] px-4 transition focus-within:border-emerald-400/60 focus-within:ring-2 focus-within:ring-emerald-400/10">
              <Globe2 className="shrink-0 text-gray-500" size={18} />
              <input
                id="scan-url"
                type="url"
                required
                value={content}
                onChange={(event) => updateContent(event.target.value)}
                placeholder={URL_PLACEHOLDER}
                disabled={isLoading}
                autoComplete="url"
                className="h-14 min-w-0 flex-1 bg-transparent text-sm text-white outline-none placeholder:text-gray-600 disabled:opacity-60"
              />
            </div>
            <p className="mt-2 text-xs text-gray-500">
              Enter an absolute HTTP or HTTPS URL. Redirect destinations are checked before any outbound request.
            </p>
            <button
              type="submit"
              disabled={!content.trim() || isLoading}
              className="mt-6 flex w-full items-center justify-center gap-2.5 rounded-xl bg-[#16D9A5] px-5 py-3.5 text-sm font-bold text-[#062319] shadow-[0_8px_24px_rgba(22,217,165,0.15)] transition hover:bg-[#47e7bb] disabled:cursor-not-allowed disabled:bg-emerald-400/30 disabled:text-gray-400 disabled:shadow-none"
            >
              {isLoading ? (
                <>
                  <LoaderCircle className="animate-spin" size={18} />
                  Checking redirects and threat sources…
                </>
              ) : (
                <>
                  <ScanSearch size={18} />
                  Scan URL
                </>
              )}
            </button>
            {isLoading && (
              <p role="status" className="mt-3 text-center text-xs text-gray-500">
                Resolving safe redirect destinations and querying configured providers.
              </p>
            )}
            <p className="mt-4 flex items-start gap-2 text-xs leading-5 text-gray-500">
              <Info className="mt-0.5 shrink-0 text-gray-600" size={14} />
              Missing providers and pending analyses are shown separately; neither is treated as clean.
            </p>
            {error && (
              <p role="alert" className="mt-4 rounded-xl border border-red-400/20 bg-red-400/[0.07] px-4 py-3 text-sm text-red-200">
                {error}
              </p>
            )}
          </form>

        </div>
      </main>
    </div>
  );
}

export default Scanner;
