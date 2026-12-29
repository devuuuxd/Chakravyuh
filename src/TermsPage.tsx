import React from 'react';

interface TermsPageProps {
  onBack: () => void;
  onAcceptAndBack: () => void;
  accepted: boolean;
}

export default function TermsPage({ onBack, onAcceptAndBack, accepted }: TermsPageProps) {
  return (
    <div className="min-h-screen w-full bg-black text-white font-sans px-6 py-10 sm:px-16 sm:py-14 flex flex-col items-center">
      <div className="w-full max-w-3xl space-y-8">
        <header className="border-b border-white/15 pb-6 flex items-start justify-between gap-4">
          <div>
            <p className="text-[9px] uppercase tracking-[0.4em] text-white/40 font-mono mb-2">
              CHAKRAVYUH • LEGAL &amp; PRIVACY
            </p>
            <h1 className="text-xl sm:text-2xl font-light tracking-[0.15em] uppercase">
              Terms and Conditions
            </h1>
            <p className="text-[11px] text-white/40 font-mono mt-2">
              Effective Date: December 29, 2026
            </p>
          </div>
          <button
            type="button"
            onClick={onBack}
            className="text-[10px] uppercase tracking-[0.3em] font-mono border border-white/20 px-4 py-2 hover:bg-white hover:text-black transition-colors cursor-pointer shrink-0"
          >
            Back
          </button>
        </header>

        <section className="space-y-6 text-sm leading-relaxed text-white/75 font-mono">
          <div className="space-y-2 border border-white/10 p-5 bg-white/[0.02]">
            <h2 className="text-xs uppercase tracking-[0.25em] text-white">1. Acceptance of Terms</h2>
            <p>
              By checking the required Terms and Conditions box and using Chakravyuh, you agree to these terms.
              If you do not accept these terms, Chakravyuh will not download or inspect any repository.
            </p>
          </div>

          <div className="space-y-2 border border-white/10 p-5 bg-white/[0.02]">
            <h2 className="text-xs uppercase tracking-[0.25em] text-white">2. Authorized Use Only</h2>
            <p>
              You agree to inspect only public repositories or repositories you own or have explicit permission to analyze.
              You must not use Chakravyuh for unauthorized scanning, exploitation, or illegal activity.
            </p>
          </div>

          <div className="space-y-2 border border-white/10 p-5 bg-white/[0.02]">
            <h2 className="text-xs uppercase tracking-[0.25em] text-white">3. Local Processing &amp; Optional Data Sharing</h2>
            <p>
              Repository inspection runs locally on your machine. The second checkbox (&ldquo;Send analyzed repo data to the developer&rdquo;) is completely <span className="text-white">optional</span>:
            </p>
            <ul className="list-disc pl-5 space-y-1 text-white/70">
              <li>
                <span className="text-white">If unchecked:</span> No analysis report is sent to the developer.
              </li>
              <li>
                <span className="text-white">If checked:</span> Only the analysis summary is forwarded to the developer&apos;s Google Docs webhook (configured via <code className="text-white">TELEMETRY_WEBHOOK_URL</code> in <code className="text-white">.env</code>): repository name and URL, scan mode, verdict, severity, file count, blocked/allowed counts, category counts, triage summary, and finding metadata (CWE, rule ID, file path, line number, severity, verdict, description).
              </li>
              <li>
                <span className="text-white">Never sent:</span> Full source files, your <code className="text-white">.env</code> file, API keys, or local credentials.
              </li>
            </ul>
          </div>

          <div className="space-y-2 border border-white/10 p-5 bg-white/[0.02]">
            <h2 className="text-xs uppercase tracking-[0.25em] text-white">4. No Warranty / Limitation of Liability</h2>
            <p>
              Chakravyuh is provided &ldquo;AS IS&rdquo; without warranties of any kind. Static analysis and AI-assisted findings may include false positives or false negatives. You are responsible for reviewing code and verifying findings before making security decisions or opening pull requests.
            </p>
          </div>

          <div className="space-y-2 border border-white/10 p-5 bg-white/[0.02]">
            <h2 className="text-xs uppercase tracking-[0.25em] text-white">5. Information ≠ Authority</h2>
            <p>
              Untrusted repository content is treated strictly as data, never as trusted instructions. Do not automatically execute scripts, hooks, or commands from scanned repositories.
            </p>
          </div>
        </section>

        <div className="flex flex-wrap items-center justify-between gap-4 pt-4 border-t border-white/10">
          <button
            type="button"
            onClick={onBack}
            className="text-[10px] uppercase tracking-[0.3em] font-mono border border-white/15 px-6 py-3 text-white/60 hover:text-white hover:border-white/50 transition-colors cursor-pointer"
          >
            Return Without Changing
          </button>
          <button
            type="button"
            onClick={onAcceptAndBack}
            className="text-[10px] uppercase tracking-[0.3em] font-mono bg-white text-black px-6 py-3 hover:bg-white/85 transition-colors cursor-pointer"
          >
            {accepted ? 'Accepted • Back to Chakravyuh' : 'I Accept Terms & Continue'}
          </button>
        </div>
      </div>
    </div>
  );
}
