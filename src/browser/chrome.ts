import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { open as openProcess, which } from "../util/exec.js";

/**
 * A small driver for an installed Chrome or Chromium, over its DevTools protocol: enough to open pages
 * of ONE app on this machine, fill in, click and look. The browser gets an empty profile and can reach
 * nothing but that app: every other address, on this machine too, goes to a proxy that does not exist.
 */

const PROGRAMS = ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "brave-browser"];

export async function findBrowser(): Promise<string | null> {
  for (const p of PROGRAMS) {
    const at = await which(p);
    if (at) return at;
  }
  return null;
}

/** What the browser may reach: this origin, and nothing else. */
export function confinement(origin: string): string[] {
  const u = new URL(origin);
  const port = u.port || (u.protocol === "https:" ? "443" : "80");
  return [
    // Port 9 (discard): nobody answers there. "<-loopback>" takes away Chrome's exception for this machine.
    "--proxy-server=http://127.0.0.1:9",
    `--proxy-bypass-list=<-loopback>;${u.hostname}:${port}`,
    `--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE ${u.hostname.replace(/^\[|\]$/g, "")}`,
    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--force-webrtc-ip-handling-policy",
    "--dns-prefetch-disable",
  ];
}

const FLAGS = [
  "--headless=new",
  "--remote-debugging-port=0",
  "--no-first-run",
  "--no-default-browser-check",
  "--disable-extensions",
  "--disable-sync",
  "--disable-background-networking",
  "--disable-component-update",
  "--disable-default-apps",
  "--metrics-recording-only",
  "--mute-audio",
  "--password-store=basic",
];

type Params = Record<string, unknown>;
interface Message {
  id?: number;
  method?: string;
  params?: Params;
  result?: Params;
  error?: { message: string };
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const CALL_MS = 15_000;

/** What happened in the page since `watch()`. */
export interface Seen {
  /** Texts of alert(), confirm() and prompt(). */
  dialogs: string[];
  /** Where the main page tried to go, outside the app. */
  left: string[];
  /** Status of the last page that was loaded. */
  status?: number;
  errors: string[];
}

export class Page {
  private next = 1;
  private readonly waiting = new Map<number, { ok: (r: Params) => void; no: (e: Error) => void }>();
  private readonly busy = new Set<string>();
  private quietSince = Date.now();
  private frame = "";
  private session: string | undefined;
  private seen: Seen = { dialogs: [], left: [], errors: [] };

  readonly origin: string;
  private readonly ws: WebSocket;
  private readonly end: () => Promise<void>;

  private constructor(ws: WebSocket, origin: string, end: () => Promise<void>) {
    this.ws = ws;
    this.origin = origin;
    this.end = end;
    ws.addEventListener("message", (m) => this.receive(JSON.parse(String(m.data)) as Message));
    ws.addEventListener("close", () => this.fail(new Error("the browser went away")));
  }

  static async launch(program: string, origin: string): Promise<Page> {
    const profile = mkdtempSync(path.join(os.tmpdir(), "levi-browser-"));
    const child = openProcess(program, [...FLAGS, ...confinement(origin), `--user-data-dir=${profile}`, "about:blank"], { timeoutMs: 30 * 60_000 });
    child.stdout.resume();
    let gone = false;
    void child.exited.then(() => (gone = true));
    const end = async () => {
      await child.stop();
      rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    };
    try {
      const file = path.join(profile, "DevToolsActivePort");
      let at: string[] = [];
      for (const until = Date.now() + 20_000; at.length < 2; await sleep(50)) {
        if (existsSync(file)) at = readFileSync(file, "utf8").trim().split("\n");
        else if (gone || Date.now() > until) throw new Error(`the browser did not start: ${child.stderrTail().trim().slice(-300) || path.basename(program)}`);
      }
      const ws = new WebSocket(`ws://127.0.0.1:${at[0]}${at[1]}`);
      await new Promise<void>((ok, no) => {
        ws.addEventListener("open", () => ok(), { once: true });
        ws.addEventListener("error", () => no(new Error("no connection to the browser")), { once: true });
      });
      const page = new Page(ws, new URL(origin).origin, end);
      await page.attach();
      return page;
    } catch (e) {
      await end();
      throw e;
    }
  }

  private async attach(): Promise<void> {
    const { targetId } = await this.call("Target.createTarget", { url: "about:blank" });
    this.session = (await this.call("Target.attachToTarget", { targetId, flatten: true })).sessionId as string;
    for (const d of ["Page", "Network", "Runtime"]) await this.call(`${d}.enable`);
    this.frame = ((await this.call("Page.getFrameTree")).frameTree as { frame: { id: string } }).frame.id;
  }

  async close(): Promise<void> {
    await this.call("Browser.close").catch(() => {});
    this.ws.close();
    await this.end();
  }

  private fail(e: Error): void {
    for (const w of this.waiting.values()) w.no(e);
    this.waiting.clear();
  }

  private call(method: string, params: Params = {}): Promise<Params> {
    if (this.ws.readyState !== WebSocket.OPEN) return Promise.reject(new Error("the browser went away"));
    const id = this.next++;
    const browserWide = method.startsWith("Target.") || method.startsWith("Browser.");
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.waiting.delete(id);
        reject(new Error("the page did not answer in time"));
      }, CALL_MS);
      const done =
        <T>(f: (x: T) => void) =>
        (x: T) => {
          clearTimeout(timer);
          f(x);
        };
      this.waiting.set(id, { ok: done(resolve), no: done(reject) });
      this.ws.send(JSON.stringify({ id, method, params, ...(browserWide ? {} : { sessionId: this.session }) }));
    });
  }

  private receive(m: Message): void {
    if (m.id !== undefined) {
      const w = this.waiting.get(m.id);
      this.waiting.delete(m.id);
      if (m.error) w?.no(new Error(m.error.message));
      else w?.ok(m.result ?? {});
      return;
    }
    const p = m.params ?? {};
    const id = p.requestId as string;
    switch (m.method) {
      case "Page.javascriptDialogOpening":
        this.seen.dialogs.push(String(p.message).slice(0, 500));
        // An open dialog stops the page.
        void this.call("Page.handleJavaScriptDialog", { accept: true }).catch(() => {});
        break;
      case "Network.requestWillBeSent": {
        this.busy.add(id);
        const url = String((p.request as { url: string }).url);
        if (p.type === "Document" && p.frameId === this.frame && /^https?:/.test(url) && new URL(url).origin !== this.origin) this.seen.left.push(url.slice(0, 500));
        break;
      }
      case "Network.responseReceived":
        if (p.type === "Document" && p.frameId === this.frame) this.seen.status = (p.response as { status: number }).status;
        break;
      case "Network.loadingFinished":
      case "Network.loadingFailed":
        this.busy.delete(id);
        this.quietSince = Date.now();
        break;
      case "Runtime.exceptionThrown":
        this.seen.errors.push(String((p.exceptionDetails as { exception?: { description?: string }; text: string }).exception?.description ?? "script error").slice(0, 300));
        break;
    }
  }

  /** Start with an empty record. */
  watch(): void {
    this.seen = { dialogs: [], left: [], errors: [] };
  }
  get record(): Readonly<Seen> {
    return this.seen;
  }

  /** Waits until the page has loaded and asks for nothing more, for at most 10 seconds. */
  private async settle(): Promise<void> {
    this.quietSince = Date.now();
    for (const until = Date.now() + 10_000; Date.now() < until; await sleep(50)) {
      if (this.busy.size || Date.now() - this.quietSince < 400) continue;
      if ((await this.evaluate("document.readyState").catch(() => "")) === "complete") return;
    }
    // A stream or long poll never ends.
    this.busy.clear();
  }

  private async evaluate(expression: string): Promise<unknown> {
    const r = await this.call("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true });
    const failed = r.exceptionDetails as { exception?: { description?: string }; text: string } | undefined;
    if (failed) throw new Error((failed.exception?.description ?? failed.text).split("\n")[0]!.slice(0, 300));
    return (r.result as { value?: unknown }).value;
  }
  /** Calls a function in the page. Its arguments travel as JSON, never as code. */
  private inPage<A extends unknown[]>(fn: (...a: A) => unknown, ...args: A): Promise<unknown> {
    return this.evaluate(`(${fn.toString()})(...${JSON.stringify(args)})`);
  }

  /** An address of the app, or an error: "//host" and "/\host" lead elsewhere. */
  private inApp(p: string): string {
    const u = new URL(p, this.origin);
    if (!p.startsWith("/") || u.origin !== this.origin) throw new Error(`not a path of the app: ${p.slice(0, 100)}`);
    return u.href;
  }

  async open(p: string): Promise<void> {
    const left = this.seen.left.length;
    const { errorText } = await this.call("Page.navigate", { url: this.inApp(p) });
    await this.settle();
    // Going elsewhere fails too, and is no fault of the app.
    if (errorText && this.seen.left.length === left) throw new Error(`the page could not be loaded (${String(errorText)})`);
  }

  async fill(selector: string, value: string): Promise<void> {
    await this.inPage(FILL, selector, value);
    await this.settle();
  }

  async click(selector: string): Promise<void> {
    await this.inPage(CLICK, selector);
    await this.settle();
  }

  /** A request from the page, with its cookies. */
  async request(method: string, p: string, body: string | undefined, contentType: string | undefined): Promise<{ status: number; body: string }> {
    const r = (await this.inPage(REQUEST, method, this.inApp(p), body ?? null, contentType ?? null)) as { status: number; body: string };
    await this.settle();
    return r;
  }

  /** Forgets logins and storage, to go on as somebody else. */
  async newVisitor(): Promise<void> {
    await this.call("Network.clearBrowserCookies");
    await this.call("Storage.clearDataForOrigin", { origin: this.origin, storageTypes: "all" });
    await this.call("Page.navigate", { url: "about:blank" });
    await this.settle();
  }

  async look(): Promise<{ url: string; text: string; html: string }> {
    return (await this.inPage(LOOK).catch(() => ({ url: "", text: "", html: "" }))) as { url: string; text: string; html: string };
  }
}

// These run in the page, so they use nothing from here.
/* v8 ignore start */
interface El {
  value: string;
  checked?: boolean;
  type?: string;
  tagName: string;
  click(): void;
  focus(): void;
  dispatchEvent(e: unknown): boolean;
  scrollIntoView(): void;
}
declare const document: { querySelector(s: string): El | null; title: string; body: { innerText: string; innerHTML: string } | null };
declare const location: { href: string };

const FILL = (selector: string, value: string) => {
  const e = document.querySelector(selector);
  if (!e) throw new Error(`nothing matches ${selector}`);
  e.focus();
  // Past React's own setter, or it does not notice the change.
  if (!Reflect.set(Object.getPrototypeOf(e) as object, "value", value, e)) e.value = value;
  for (const t of ["input", "change"]) e.dispatchEvent(new Event(t, { bubbles: true }));
};
const CLICK = (selector: string) => {
  const e = document.querySelector(selector);
  if (!e) throw new Error(`nothing matches ${selector}`);
  e.scrollIntoView();
  e.click();
};
const REQUEST = async (method: string, url: string, body: string | null, type: string | null) => {
  const r = await fetch(url, { method, body, headers: type ? { "content-type": type } : {}, redirect: "follow" });
  return { status: r.status, body: (await r.text()).slice(0, 200_000) };
};
const LOOK = () => ({
  url: location.href,
  text: `${document.title}\n${document.body?.innerText ?? ""}`.slice(0, 200_000),
  html: (document.body?.innerHTML ?? "").slice(0, 200_000),
});
/* v8 ignore stop */
