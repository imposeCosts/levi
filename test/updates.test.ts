import { mkdirSync, readlinkSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { doctor } from "../src/commands/doctor.js";
import { setup } from "../src/commands/setup.js";
import { userConfigFile } from "../src/config/user.js";
import { daysSinceUpdate, markUpdated, remindToUpdate } from "../src/setup/reminder.js";
import { binDir, toolsHome } from "../src/setup/tools.js";
import { sha } from "./registry-world.js";
import { answers, asked, capture, commit, git, isolate, places, programs, ran, repo, setTty, stubFetch, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
vi.mock("@inquirer/prompts", async () => (await import("./support.js")).fakePrompts());

const DAY = 86_400_000;
let io: ReturnType<typeof capture>;
beforeEach(() => {
  isolate();
  io = capture();
  programs.clear();
  places.clear();
  ran.length = answers.length = asked.length = 0;
});

describe("the reminder", () => {
  let updates = 0;
  const update = async () => {
    updates++;
    markUpdated();
    return 0;
  };
  beforeEach(() => {
    updates = 0;
    programs.set("opengrep", () => "");
  });

  it("asks at a terminal, and again only after the interval", async () => {
    setTty(true);
    answers.push(false);
    await remindToUpdate(update, { ask: true });
    expect(asked).toEqual(["Update them now?"]);
    expect(io.err()).toContain("last updated with levi: never");
    await remindToUpdate(update, { ask: true });
    expect(asked).toHaveLength(1);
    answers.push(true);
    await remindToUpdate(update, { ask: true, now: Date.now() + 8 * DAY });
    expect(updates).toBe(1);
    expect(daysSinceUpdate()).toBe(0);
  });

  it("without somebody to ask, says it once and goes on", async () => {
    await remindToUpdate(update, { ask: true });
    await remindToUpdate(update, { ask: true });
    expect(io.err().match(/run `levi update`/g)).toHaveLength(1);
    expect(updates).toBe(0);
  });

  it("goes on when the update fails", async () => {
    setTty(true);
    answers.push(true);
    await remindToUpdate(() => Promise.reject(new Error("offline")), { ask: true });
    expect(io.err()).toContain("the update failed: offline; going on");
  });

  it("is silent in CI, when switched off, and with nothing installed", async () => {
    process.env.CI = "1";
    await remindToUpdate(update, { ask: true });
    delete process.env.CI;
    programs.clear();
    await remindToUpdate(update, { ask: true });
    programs.set("opengrep", () => "");
    mkdirSync(path.dirname(userConfigFile()), { recursive: true });
    writeFileSync(userConfigFile(), "updates: { remindDays: 0 }\n");
    await remindToUpdate(update, { ask: true });
    expect(io.err()).toBe("");
  });
});

describe("levi update", () => {
  const og = `opengrep_${process.platform === "darwin" ? "osx" : "linux"}_${process.arch === "x64" ? "x86" : process.platform === "darwin" ? "arm64" : "aarch64"}`;
  const script = Buffer.from("#!/bin/sh\necho 1\n");
  const release = (tag: string, at: string) => ({
    tag_name: tag,
    draft: false,
    prerelease: false,
    published_at: at,
    assets: [{ name: og, browser_download_url: `https://dl.example/${og}`, size: 9, digest: `sha256:${sha(script)}` }],
  });
  const serve = (...more: Array<[RegExp, unknown]>) =>
    stubFetch([
      ...more,
      [/opengrep\/releases/, [release("v2", "2020-02-01T00:00:00Z"), release("v1", "2020-01-01T00:00:00Z")]],
      [/api\.github\.com/, []],
      [new RegExp(`${og}$`), () => new Response(new Uint8Array(script))],
    ]);
  const installed = (v: string) => {
    write(toolsHome(), { [`opengrep/${v}/opengrep`]: "#!/bin/sh\n" });
    mkdirSync(binDir(), { recursive: true });
    symlinkSync(path.join(toolsHome(), "opengrep", v, "opengrep"), path.join(binDir(), "opengrep"));
  };
  const run = () => setup(tmp(), { update: true, yes: true });

  it("replaces what levi installed when there is something newer, and leaves the rest", async () => {
    installed("v1");
    places.set("opengrep", path.join(binDir(), "opengrep"));
    serve();
    expect(await run()).toBe(0);
    expect(readlinkSync(path.join(binDir(), "opengrep"))).toContain("/v2/");
    expect(daysSinceUpdate()).toBe(0);
    expect(io.err()).toContain("not installed: gitleaks");
    expect(await run()).toBe(0);
    expect(io.err()).toContain("up to date (v2)");
  });

  it("does not touch what was installed in another way", async () => {
    programs.set("opengrep", () => "");
    serve();
    expect(await run()).toBe(0);
    expect(io.err()).toMatch(/not installed by levi \(\/usr\/bin\/opengrep\): update it the way you installed it, to v2/);
    programs.set("opengrep", () => "opengrep 2");
    expect(await run()).toBe(0);
    expect(io.err()).toContain("up to date (v2)");
  });

  it("updates GuardDog with uv: past the cooldown, without building anything", async () => {
    programs.set("guarddog", () => "3.1.0");
    programs.set("uv", () => "");
    const files = (at: string) => [{ upload_time_iso_8601: at }];
    serve([/pypi\.org/, { releases: { "3.1.0": files("2020-01-01T00:00:00Z"), "3.2.0": files("2020-02-01T00:00:00Z"), "3.3.0": files(new Date().toISOString()) } }]);
    expect(await run()).toBe(0);
    const uv = ran.find((r) => r.cmd === "uv")!.args;
    expect(uv).toEqual(expect.arrayContaining(["guarddog==3.2.0", "--no-build", "--exclude-newer"]));
    programs.set("uv", () => ({ exitCode: 1, stderr: "no network" }));
    expect(await run()).toBe(1);
    expect(io.err()).toContain("uv could not install it: no network");
  });

  it("pulls rule folders of your own settings, without their hooks", async () => {
    const origin = repo({ "a.yaml": "rules: []\n" });
    const mine = path.join(tmp(), "rules");
    git(origin, "clone", "-q", origin, mine);
    write(origin, { "b.yaml": "rules: []\n" });
    const tip = commit(origin);
    write(mine, { ".git/hooks/post-merge": "#!/bin/sh\ntouch hooked\n" });
    mkdirSync(path.dirname(userConfigFile()), { recursive: true });
    writeFileSync(userConfigFile(), JSON.stringify({ scanners: { rules: ["builtin", mine] } }));
    serve();
    expect(await run()).toBe(0);
    expect(git(mine, "rev-parse", "HEAD")).toBe(tip);
    expect(io.err()).toContain(": updated");
  });
});

it("doctor says when that was, and that opengrep has few rules", async () => {
  programs.set("opengrep", () => "1.0");
  await doctor(tmp(), { json: true });
  const { checks } = JSON.parse(io.out()) as { checks: Array<{ name: string; detail: string }> };
  expect(checks.find((c) => c.name === "last update")!.detail).toBe("never — levi update");
  expect(checks.find((c) => c.name === "opengrep rules")!.detail).toContain("cannot load Semgrep's online rules");
});
