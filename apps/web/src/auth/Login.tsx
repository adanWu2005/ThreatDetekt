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

  return (
    <main className="flex min-h-screen flex-col items-center justify-center gap-4 p-6">
      <form onSubmit={submit} className="card w-full max-w-sm space-y-6 p-8">
        <div className="space-y-3">
          <h1><Brand /></h1>
          <p className="text-sm text-slate-400">Sign in to your account to continue.</p>
        </div>
        <label className="block text-sm">
          <span className="text-slate-400">Email</span>
          <input
            type="email"
            autoComplete="username"
            required
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className="field"
          />
        </label>
        <label className="block text-sm">
          <span className="text-slate-400">Password</span>
          <input
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="field"
          />
        </label>
        {error !== null && <p role="alert" className="text-sm text-sev-critical">{error}</p>}
        <button
          type="submit"
          disabled={busy}
          className="btn-primary w-full !py-2.5 text-sm"
        >
          {busy ? "Signing in…" : "Sign in"}
        </button>
      </form>
      {(HAS_SHARED_DEMO || CAN_GENERATE) && (
        <section className="card w-full max-w-sm space-y-4 p-6 text-sm" aria-label="Demo access">
          <h2 className="card-title">Just looking around?</h2>
          <p className="text-slate-400">
            Try the live demo with a read-only account. It shows real, current threat data and cannot change anything.
          </p>
          {HAS_SHARED_DEMO && (
            <>
              <dl className="space-y-1 text-slate-300">
                <div className="flex gap-2"><dt className="w-20 text-slate-400">Email</dt><dd className="break-all">{DEMO_EMAIL}</dd></div>
                <div className="flex gap-2"><dt className="w-20 text-slate-400">Password</dt><dd className="break-all">{DEMO_PASSWORD}</dd></div>
              </dl>
              <button
                type="button"
                disabled={busy}
                onClick={() => void attempt(DEMO_EMAIL, DEMO_PASSWORD)}
                className="btn btn-outline-accent w-full !py-2.5 text-sm"
              >
                Sign in with the demo account
              </button>
            </>
          )}
          {CAN_GENERATE && (
            <>
              {needsCaptcha && <Turnstile key={captchaRun} siteKey={TURNSTILE_SITE_KEY} onToken={setCaptcha} />}
              <button
                type="button"
                disabled={busy || (needsCaptcha && captcha === null)}
                onClick={() => void generate()}
                className="btn btn-outline-accent w-full !py-2.5 text-sm"
              >
                {busy ? "Creating your demo login…" : "Generate a demo login"}
              </button>
              <p className="text-xs text-slate-400">
                Creates a temporary account just for you. It is deleted automatically after a day.
              </p>
              {demoError !== null && <p role="alert" className="text-sm text-sev-critical">{demoError}</p>}
            </>
          )}
        </section>
      )}
    </main>
  );
}
