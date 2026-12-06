import { ArrowLeft, Info, ShieldCheck } from "lucide-react";
import { Link, useLocation } from "react-router-dom";
import { ScanResult } from "./Scanner.jsx";

function Results() {
  const location = useLocation();
  const scanResult = location.state?.scanResult;
  const hasScanResult = (
    scanResult
    && typeof scanResult.submittedUrl === "string"
    && typeof scanResult.finalUrl === "string"
    && typeof scanResult.riskScore === "number"
    && typeof scanResult.verdict === "string"
    && scanResult.sources
    && typeof scanResult.sources === "object"
  );

  return (
    <div className="relative min-h-screen overflow-hidden bg-[#080D18] text-[#F8FAFC]">
      <div className="pointer-events-none absolute inset-x-0 top-0 h-[460px] bg-[radial-gradient(ellipse_at_top,rgba(22,217,165,0.10),transparent_65%)]" />
      <header className="relative border-b border-white/10">
        <nav className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-5 py-5 sm:px-8">
          <Link to="/" className="flex items-center gap-2.5" aria-label="ScamShield home">
            <span className="grid size-10 place-items-center rounded-xl border border-emerald-400/20 bg-emerald-400/10">
              <ShieldCheck className="text-[#16D9A5]" size={23} />
            </span>
            <span className="text-xl font-bold tracking-tight sm:text-2xl">
              Scam<span className="text-[#16D9A5]">Shield</span>
            </span>
          </Link>
          {hasScanResult && (
            <Link
              to="/scanner"
              className="inline-flex items-center gap-2 rounded-lg border border-white/10 px-3 py-2 text-sm font-medium text-gray-300 transition hover:bg-white/5 hover:text-white"
            >
              <ArrowLeft size={16} />
              <span>Back to Scanner</span>
            </Link>
          )}
        </nav>
      </header>

      <main className="relative mx-auto max-w-5xl px-5 pb-20 pt-10 sm:px-8 sm:pt-14">
        {!hasScanResult ? (
          <section className="mx-auto max-w-xl rounded-2xl border border-white/10 bg-[#111827]/90 p-7 text-center shadow-[0_24px_80px_rgba(0,0,0,0.28)] sm:p-10">
            <div className="mx-auto mb-5 grid size-14 place-items-center rounded-2xl border border-amber-400/20 bg-amber-400/10">
              <Info className="text-amber-300" size={27} />
            </div>
            <h1 className="text-2xl font-bold">No scan results available</h1>
            <p className="mt-3 text-sm leading-6 text-gray-400">
              Results are only available after a URL scan. Return to the scanner to submit a URL.
            </p>
            <Link
              to="/scanner"
              className="mt-7 inline-flex items-center justify-center gap-2 rounded-xl bg-[#16D9A5] px-6 py-3 font-semibold text-[#062319] transition hover:bg-[#47e7bb]"
            >
              <ArrowLeft size={17} />
              Back to Scanner
            </Link>
          </section>
        ) : (
          <>
            <div className="mb-6 flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
              <div>
                <p className="mb-2 text-xs font-semibold tracking-[0.18em] text-[#16D9A5]">
                  SCAMSHIELD SECURITY REPORT
                </p>
                <h1 className="text-3xl font-bold tracking-tight sm:text-4xl">URL scan results</h1>
                <p className="mt-2 text-sm text-gray-400">
                  Provider findings and risk analysis for the submitted URL.
                </p>
              </div>
              <Link
                to="/scanner"
                replace
                className="inline-flex items-center justify-center rounded-xl bg-[#16D9A5] px-5 py-3 text-sm font-bold text-[#062319] transition hover:bg-[#47e7bb]"
              >
                Scan Another URL
              </Link>
            </div>
            <ScanResult scan={scanResult} />
          </>
        )}
      </main>
    </div>
  );
}

export default Results;
