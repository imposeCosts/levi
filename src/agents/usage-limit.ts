/**
 * The usage-limit notices agent CLIs return as if they were the answer.
 *
 * The `claude` CLI reports a spent subscription as a *successful* result event
 * whose whole text is a notice — "You've hit your 5-hour limit · resets
 * 5:40pm (Africa/Johannesburg)" — with no tokens. A caller that only looks for
 * errors reads the notice as the agent's answer and records the work as done
 * or not fixable. Backends throw this as an error instead, so the router
 * classifies it as a rate limit and falls back to another backend.
 *
 * Short text only: the same words inside a longer answer are just an answer.
 */
const NOTICE =
  /you(?:'|\u2019)(?:ve hit\b.{0,60}\blimit\b|re out of\b.{0,60}\b(?:usage|credits)\b)|(?:usage|session|weekly|5-hour|opus|sonnet|spend)[\s-]*limit\b.{0,20}\b(?:reached|exceeded)|server is temporarily limiting requests/i;

/** The text when it is nothing but a usage-limit notice, otherwise null. */
export function limitNotice(text: string): string | null {
  const t = text.trim();
  return t.length > 0 && t.length <= 300 && NOTICE.test(t) ? t : null;
}
