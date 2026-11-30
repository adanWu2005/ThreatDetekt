import { useState, type FormEvent } from "react";
import { Brand } from "../components/Brand";
import { ApiError, createDemoSession } from "../lib/api";
import { useAuth } from "./AuthProvider";
import { Turnstile } from "./Turnstile";

// Optional public demo access, baked in at build time (all empty/false when not configured).
// 1) a fixed read-only account whose credentials are shown on the page, and/or
// 2) a button that asks the server for a fresh, temporary, read-only account per visitor.
const DEMO_EMAIL = __DEMO_EMAIL__;
const DEMO_PASSWORD = __DEMO_PASSWORD__;
const HAS_SHARED_DEMO = DEMO_EMAIL !== "" && DEMO_PASSWORD !== "";
const CAN_GENERATE = __DEMO_GENERATE__;
const TURNSTILE_SITE_KEY = __TURNSTILE_SITE_KEY__;

const STEPS = [
  { title: "Collect", text: "Live threat feeds, plus honeypot, Docker and web-server events." },
  { title: "Investigate", text: "An AI agent checks each indicator and records every tool call." },
  { title: "Decide", text: "It can only propose containment. A person approves or rejects it." },
];

export function Login() {
  const { signIn } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [demoError, setDemoError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [captcha, setCaptcha] = useState<string | null>(null);
  const [captchaRun, setCaptchaRun] = useState(0); // remount the widget: a Turnstile token is single-use

  const attempt = async (e: string, p: string) => {
    setBusy(true);
    setError(null);
    setError(await signIn(e, p));
    setBusy(false);
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void attempt(email.trim(), password);
  };

  const generate = async () => {
    setBusy(true);
    setDemoError(null);
    try {
      const session = await createDemoSession(captcha);
      const failure = await signIn(session.email, session.password);
      if (failure !== null) setDemoError(failure);
    } catch (e) {
      setDemoError(e instanceof ApiError ? e.message : "We couldn't create a demo login. Please try again.");
    } finally {
      setCaptcha(null);
      setCaptchaRun((n) => n + 1);
      setBusy(false);
    }
  };

  const needsCaptcha = TURNSTILE_SITE_KEY !== "";
  const hasDemo = HAS_SHARED_DEMO || CAN_GENERATE;

  return (
    <main className="grid min-h-screen lg:grid-cols-2">
      <section aria-label="About ThreatDetekt"
               className="flex flex-col justify-center border-b border-white/[0.09] bg-ink-900 px-4 py-8 sm:px-10 lg:border-b-0 lg:border-r lg:px-16">
        <div className="mx-auto w-full max-w-md">
          <Brand size="lg" />
          <h1 className="mt-6 text-3xl font-medium leading-tight text-slate-100 lg:text-4xl">
            Incident response, with a person making the final call
          </h1>
          <ol className="mt-6 space-y-4 lg:mt-10">
            {STEPS.map((s, i) => (
              <li key={s.title} className="flex gap-3">
                <span aria-hidden="true" className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-ink-700 font-mono text-xs text-accent-300">{i + 1}</span>
                <p className="text-sm text-slate-300"><span className="font-medium text-slate-100">{s.title}. </span>{s.text}</p>
              </li>
            ))}
          </ol>
        </div>
      </section>

      <section aria-label="Sign in" className="flex flex-col justify-center px-4 py-8 sm:px-10">
        <div className="mx-auto w-full max-w-sm space-y-6">
          {/* Visitors without an account come first: for them this is the main way in. */}
          {hasDemo && (
            <section className="card space-y-4 p-5" aria-label="Demo access">
              <div>
                <h2 className="card-title">Try the live demo</h2>
                <p className="mt-1 text-sm text-slate-400">
                  A read-only account. It shows real threat data and cannot change anything.
                </p>
              </div>
              {HAS_SHARED_DEMO && (
                <>
                  <dl className="space-y-1 text-sm text-slate-200">
                    <div className="flex gap-2"><dt className="w-20 text-slate-400">Email</dt><dd className="break-all">{DEMO_EMAIL}</dd></div>
                    <div className="flex gap-2"><dt className="w-20 text-slate-400">Password</dt><dd className="break-all">{DEMO_PASSWORD}</dd></div>
                  </dl>
                  <button type="button" disabled={busy} onClick={() => void attempt(DEMO_EMAIL, DEMO_PASSWORD)}
                          className="btn-outline-accent w-full">
                    Sign in with the demo account
                  </button>
                </>
              )}
              {CAN_GENERATE && (
                <>
                  {needsCaptcha && <Turnstile key={captchaRun} siteKey={TURNSTILE_SITE_KEY} onToken={setCaptcha} />}
                  <button type="button" disabled={busy || (needsCaptcha && captcha === null)} onClick={() => void generate()}
                          className="btn-primary w-full">
                    {busy ? "Please wait…" : "Generate a demo login"}
                  </button>
                  <p className="text-xs text-slate-400">
                    Creates a temporary account just for you. It is deleted automatically after a day.
                  </p>
                  {demoError !== null && <p role="alert" className="text-sm text-sev-critical">{demoError}</p>}
                </>
              )}
            </section>
          )}

          <form onSubmit={submit} className="space-y-4">
            <h2 className="card-title">Sign in to your account</h2>
            <label className="block text-sm">
              <span className="text-slate-300">Email</span>
              <input type="email" autoComplete="username" required value={email}
                     onChange={(e) => setEmail(e.target.value)} className="field" />
            </label>
            <label className="block text-sm">
              <span className="text-slate-300">Password</span>
              <input type="password" autoComplete="current-password" required value={password}
                     onChange={(e) => setPassword(e.target.value)} className="field" />
            </label>
            {error !== null && <p role="alert" className="text-sm text-sev-critical">{error}</p>}
            <button type="submit" disabled={busy} className={`w-full ${hasDemo ? "btn" : "btn-primary"}`}>
              {busy ? "Please wait…" : "Sign in"}
            </button>
          </form>
        </div>
      </section>
    </main>
  );
}
