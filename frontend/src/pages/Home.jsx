import {
  ArrowRight,
  LockKeyhole,
  Menu,
  ScanSearch,
  ShieldCheck,
} from "lucide-react";
import { Link } from "react-router-dom";

function Home() {
  return (
    <div className="min-h-screen bg-[#080D18] text-white">
      <nav className="flex items-center justify-between border-b border-white/10 px-6 py-6 md:px-16">
        <Link to="/" className="flex items-center gap-2" aria-label="ScamShield home">
          <ShieldCheck className="text-emerald-400" size={32} />
          <span className="text-2xl font-bold tracking-tight">
            Scam<span className="text-emerald-400">Shield</span>
          </span>
        </Link>

        <div className="hidden items-center gap-8 text-gray-400 md:flex">
          <a href="#home" className="transition hover:text-white">Home</a>
          <a href="#features" className="transition hover:text-white">Features</a>
          <Link to="/scanner" className="transition hover:text-white">Scanner</Link>
          <a href="#about" className="transition hover:text-white">About</a>
        </div>

        <div className="flex items-center gap-3">
          <Link to="/scanner" className="hidden px-5 py-2 text-gray-300 transition hover:text-white sm:block">
            Login
          </Link>
          <Link
            to="/scanner"
            className="rounded-lg bg-emerald-400 px-5 py-2.5 font-semibold text-black transition hover:bg-emerald-300"
          >
            Get Started
          </Link>
          <Menu className="text-white md:hidden" aria-hidden="true" />
        </div>
      </nav>

      <main id="home" className="px-6 py-24 text-center md:px-16">
        <div className="mx-auto mb-8 flex w-fit items-center gap-2 rounded-full border border-emerald-400/20 bg-emerald-400/10 px-4 py-2 text-sm text-emerald-400">
          <LockKeyhole size={16} />
          Your Digital Safety Starts Here
        </div>

        <h1 className="mx-auto max-w-4xl text-5xl font-bold leading-tight md:text-7xl">
          Don&apos;t Trust.
          <span className="block text-emerald-400">Verify First.</span>
        </h1>

        <p className="mx-auto mt-7 max-w-2xl text-lg leading-8 text-gray-400">
          Protect yourself from online scams, phishing links, fraudulent messages
          and suspicious websites. Stay one step ahead of cyber threats.
        </p>

        <div className="mt-10 flex flex-col justify-center gap-4 sm:flex-row">
          <Link
            to="/scanner"
            className="flex items-center justify-center gap-2 rounded-xl bg-emerald-400 px-7 py-4 font-semibold text-black transition hover:bg-emerald-300"
          >
            Start Scanning
            <ArrowRight size={19} />
          </Link>
          <a
            href="#features"
            className="rounded-xl border border-white/15 px-7 py-4 font-semibold text-white transition hover:bg-white/5"
          >
            Explore Features
          </a>
        </div>

        <section
          id="scanner"
          className="mx-auto mt-24 max-w-3xl rounded-2xl border border-white/10 bg-[#111827] p-7 text-left shadow-2xl"
        >
          <div className="mb-5 flex items-center gap-3">
            <ScanSearch className="text-emerald-400" size={25} />
            <h2 className="text-xl font-semibold">Security Scanner</h2>
          </div>
          <p className="mb-5 text-sm text-gray-400">
            Analyze a suspicious URL, message, or email with our scanner.
          </p>
          <Link
            to="/scanner"
            className="inline-flex items-center gap-2 rounded-xl bg-emerald-400 px-6 py-3 font-semibold text-black transition hover:bg-emerald-300"
          >
            Open Scanner <ArrowRight size={18} />
          </Link>
          <p className="mt-4 text-xs text-gray-500">
            Results depend on available providers. An inconclusive scan is not proof that a link is safe.
          </p>
        </section>
      </main>

      <section id="features" className="px-6 py-20 md:px-16">
        <h2 className="text-center text-3xl font-bold">Your Protection Toolkit</h2>
        <div className="mt-12 grid gap-6 md:grid-cols-3">
          {[
            {
              title: "URL Protection",
              description: "Identify suspicious links and potentially dangerous websites.",
              icon: ScanSearch,
            },
            {
              title: "Message Analysis",
              description: "Check suspicious SMS and WhatsApp messages.",
              icon: ShieldCheck,
            },
            {
              title: "Digital Security",
              description: "Understand online threats and learn how to stay protected.",
              icon: LockKeyhole,
            },
          ].map((feature) => {
            const Icon = feature.icon;
            return (
              <div
                key={feature.title}
                className="rounded-2xl border border-white/10 bg-[#111827] p-7 transition hover:border-emerald-400/40"
              >
                <Icon className="mb-5 text-emerald-400" size={32} />
                <h3 className="mb-3 text-xl font-semibold">{feature.title}</h3>
                <p className="leading-7 text-gray-400">{feature.description}</p>
              </div>
            );
          })}
        </div>
      </section>

      <footer
        id="about"
        className="border-t border-white/10 px-6 py-8 text-center text-sm text-gray-500"
      >
        © 2026 ScamShield. Stay Safe. Stay Protected.
      </footer>
    </div>
  );
}

export default Home;
