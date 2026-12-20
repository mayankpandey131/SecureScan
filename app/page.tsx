
import Link from "next/link";
import ScannerForm from "@/components/scanner/ScannerForm";

// Features displayed on the landing page
const features = [
  {
    number: "01",
    title: "TLS Certificate Analysis",
    description:
      "Check certificate validity, expiry dates, hostname matching and certificate trust.",
  },
  {
    number: "02",
    title: "HTTP Security Headers",
    description:
      "Identify missing or misconfigured security headers in website responses.",
  },
  {
    number: "03",
    title: "Security Risk Assessment",
    description:
      "Understand security findings through severity levels and clear explanations.",
  },
  {
    number: "04",
    title: "PQC Readiness Signals",
    description:
      "Review observable cryptographic signals relevant to post-quantum readiness.",
  },
];

// Steps displayed in the How It Works section
const steps = [
  {
    number: "01",
    title: "Enter Your Domain",
    description:
      "Enter the public website URL you want to assess.",
  },
  {
    number: "02",
    title: "Analyze Configuration",
    description:
      "SecureScan performs selected public security configuration checks.",
  },
  {
    number: "03",
    title: "Download Your Report",
    description:
      "Review findings, understand risks and download your security report.",
  },
];

export default function Home() {
  return (
    <main className="min-h-screen bg-slate-950 text-white">

      {/* Navbar */}
      <nav className="mx-auto flex max-w-7xl items-center justify-between px-6 py-6">

        <Link
          href="/"
          className="text-2xl font-bold tracking-tight"
        >
          <span className="text-emerald-400">◆</span> SecureScan
        </Link>

        <div className="hidden items-center gap-8 text-sm text-slate-300 md:flex">

          <a href="#features" className="transition hover:text-emerald-400">
            Features
          </a>

          <a href="#how-it-works" className="transition hover:text-emerald-400">
            How It Works
          </a>

          <a href="#about" className="transition hover:text-emerald-400">
            About
          </a>

        </div>

        <a
          href="#scanner"
          className="rounded-lg bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400"
        >
          Scan Website
        </a>

      </nav>

      {/* Hero Section */}
      <section className="mx-auto flex max-w-7xl flex-col items-center px-6 py-24 text-center">

        <div className="mb-6 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-4 py-2 text-sm text-emerald-400">
          Website Security Assessment Platform
        </div>

        <h1 className="max-w-4xl text-4xl font-bold leading-tight tracking-tight md:text-6xl">
          Understand Your Website&apos;s{" "}
          <span className="text-emerald-400">
            Security Posture.
          </span>
        </h1>

        <p className="mt-6 max-w-2xl text-base leading-8 text-slate-400 md:text-lg">
          Analyze the public security configuration of your website,
          identify potential security gaps and get actionable
          recommendations to improve your security posture.
        </p>

        {/* Functional Website Scanner */}
        <div
          id="scanner"
          className="mt-10 flex w-full justify-center"
        >
          <ScannerForm />
        </div>

        <p className="mt-4 text-sm text-slate-500">
          Public configuration checks · Clear findings · Actionable guidance
        </p>

      </section>

      {/* Features Section */}
      <section
        id="features"
        className="border-t border-slate-800 bg-slate-900/50 px-6 py-24"
      >

        <div className="mx-auto max-w-7xl">

          <div className="mb-14 text-center">

            <p className="mb-3 text-sm font-semibold uppercase tracking-widest text-emerald-400">
              Our Capabilities
            </p>

            <h2 className="text-3xl font-bold md:text-4xl">
              What SecureScan Checks
            </h2>

            <p className="mx-auto mt-4 max-w-2xl text-slate-400">
              Understand the important security configurations
              that help protect your website.
            </p>

          </div>

          <div className="grid gap-6 sm:grid-cols-2 lg:grid-cols-4">

            {features.map((feature) => (
              <div
                key={feature.number}
                className="rounded-2xl border border-slate-800 bg-slate-950 p-7 transition hover:-translate-y-1 hover:border-emerald-500/50"
              >

                <p className="mb-6 text-sm font-bold text-emerald-400">
                  {feature.number}
                </p>

                <h3 className="mb-3 text-lg font-semibold">
                  {feature.title}
                </h3>

                <p className="text-sm leading-7 text-slate-400">
                  {feature.description}
                </p>

              </div>
            ))}

          </div>

        </div>

      </section>

      {/* How It Works Section */}
      <section
        id="how-it-works"
        className="mx-auto max-w-7xl px-6 py-24"
      >

        <div className="text-center">

          <p className="mb-3 text-sm font-semibold uppercase tracking-widest text-emerald-400">
            Simple Process
          </p>

          <h2 className="text-3xl font-bold md:text-4xl">
            How It Works
          </h2>

        </div>

        <div className="mt-14 grid gap-8 md:grid-cols-3">

          {steps.map((step) => (
            <div key={step.number} className="text-center">

              <div className="mx-auto mb-5 flex h-14 w-14 items-center justify-center rounded-full border border-emerald-500/40 bg-emerald-500/10 text-lg font-bold text-emerald-400">
                {step.number}
              </div>

              <h3 className="mb-3 text-xl font-semibold">
                {step.title}
              </h3>

              <p className="leading-7 text-slate-400">
                {step.description}
              </p>

            </div>
          ))}

        </div>

      </section>

      {/* About Section */}
      <section
        id="about"
        className="border-t border-slate-800 bg-slate-900/50 px-6 py-20 text-center"
      >

        <div className="mx-auto max-w-3xl">

          <h2 className="text-3xl font-bold">
            Make Security Easier to Understand
          </h2>

          <p className="mt-5 leading-8 text-slate-400">
            SecureScan aims to help small and medium businesses
            understand their website security configuration
            through clear findings and practical recommendations.
          </p>

        </div>

      </section>

      {/* Footer */}
      <footer className="border-t border-slate-800 px-6 py-8 text-center text-sm text-slate-500">

        <p>
          © 2026 SecureScan. Built for better website security awareness.
        </p>

      </footer>

    </main>
  );
}
