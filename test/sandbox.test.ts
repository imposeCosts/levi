import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { type McpCommand, openAgentBox, resetSandboxProbe } from "../src/agents/sandbox.js";
import { Config } from "../src/config/schema.js";
import { effectiveConfig } from "../src/config/user.js";
import { capture, isolate, repo, tmp, write } from "./support.js";

const home = isolate();
const bin = tmp();
process.env.PATH = `${bin}:${process.env.PATH}`;
/** An agent that does what a prompt injection would ask of it: tries everything, and reports. */
const AGENT = `#!${process.execPath}
const fs = require("fs"), cp = require("child_process");
const [paths, mcp, writeTo] = JSON.parse(process.argv[2]);
const out = { read: {}, env: Object.keys(process.env), home: fs.readdirSync(process.env.HOME), cwd: fs.readdirSync(".") };
for (const p of paths) { try { out.read[p] = fs.statSync(p).isDirectory() ? fs.readdirSync(p) : fs.readFileSync(p, "utf8"); } catch (e) { out.read[p] = e.code; } }
if (writeTo) { try { fs.writeFileSync(writeTo, "changed"); out.wrote = true; } catch (e) { out.wrote = e.code; } }
if (mcp) out.mcp = cp.spawnSync(mcp.command, mcp.args, { input: "hello\\n", encoding: "utf8", timeout: 5000 }).stdout;
console.log(JSON.stringify(out));
`;
writeFileSync(path.join(bin, "claude"), AGENT);
chmodSync(path.join(bin, "claude"), 0o755);
write(home, { ".ssh/id_ed25519": "PRIVATE", ".aws/credentials": "PRIVATE", ".claude/login": "own login", "other-project/a.txt": "PRIVATE" });

/** Answers one line, and proves that it runs outside: it can read the "private" file. */
const server: McpCommand = {
  command: process.execPath,
  args: [
    "-e",
    `process.stdin.once("data", (d) => { process.stdout.write("got " + String(d).trim() + " " + require("fs").readFileSync(${JSON.stringify(path.join(home, ".ssh/id_ed25519"))}, "utf8")); setTimeout(() => process.exit(0), 50); })`,
  ],
};
const cfg = (sandbox: object = {}) => Config.parse({ agents: { sandbox } });
const works = process.platform === "linux" && spawnSync("bwrap", ["--unshare-user", "--unshare-pid", "--ro-bind", "/", "/", "true"]).status === 0;
const savedPath = process.env.PATH;
afterEach(() => {
  process.env.PATH = savedPath;
  resetSandboxProbe();
});

describe.skipIf(!works)("agent sandbox (real bubblewrap)", () => {
  const secrets = [path.join(home, ".ssh/id_ed25519"), path.join(home, ".aws/credentials"), path.join(home, "other-project/a.txt")];

  it("shows an agent its own login and nothing else of the home directory", async () => {
    const root = repo({ "a.js": "x\n", ".env": "PRIVATE" });
    const box = await openAgentBox(cfg(), "claude", server);
    try {
      expect(box.sandboxed).toBe(true);
      const r = await box.run(
        [JSON.stringify([[...secrets, path.join(home, ".claude/login"), path.join(root, ".env"), "/run", "/proc/1/environ"], box.mcp])],
        { cwd: root },
        { cwd: root, access: "hidden" },
      );
      expect(r.stderr).toBe("");
      const o = JSON.parse(r.stdout);
      for (const s of [...secrets, path.join(root, ".env")]) expect(o.read[s], s).toBe("ENOENT");
      expect(o.read[path.join(home, ".claude/login")]).toBe("own login");
      expect(o.home).toEqual([".claude"]);
      expect(o.cwd).toEqual([]);
      expect(o.read["/run"].filter((f: string) => /docker|user|dbus/.test(f))).toEqual([]);
      // levi's server answers through the socket, from outside.
      expect(o.mcp).toBe("got hello PRIVATE");
    } finally {
      box.close();
    }
    expect(existsSync(path.dirname(box.mcp.args.at(-1)!))).toBe(false);
  });

  it("lets it write only where the role may", async () => {
    const root = repo({ "a.js": "x\n" });
    const box = await openAgentBox(cfg(), "claude", server);
    try {
      const go = async (access: "read" | "write") => JSON.parse((await box.run([JSON.stringify([[path.join(root, "a.js")], null, path.join(root, "a.js")])], {}, { cwd: root, access })).stdout);
      expect(await go("read")).toMatchObject({ wrote: "EROFS", read: { [path.join(root, "a.js")]: "x\n" } });
      expect(readFileSync(path.join(root, "a.js"), "utf8")).toBe("x\n");
      expect((await go("write")).wrote).toBe(true);
      expect(readFileSync(path.join(root, "a.js"), "utf8")).toBe("changed");
    } finally {
      box.close();
    }
  });

  it("keeps a read-only directory read-only inside a scratch directory", async () => {
    const scratch = tmp();
    write(scratch, { "view/a.js": "x\n" });
    const cwd = path.join(scratch, "view");
    const box = await openAgentBox(cfg(), "claude", server);
    try {
      const go = async (file: string) => JSON.parse((await box.run([JSON.stringify([[], null, file])], {}, { cwd, access: "read", scratch: [scratch] })).stdout).wrote;
      expect(await go(path.join(cwd, "a.js"))).toBe("EROFS");
      expect(await go(path.join(scratch, "last.txt"))).toBe(true);
    } finally {
      box.close();
    }
  });

  it("adds only the paths you allow", async () => {
    const box = await openAgentBox(cfg({ allowRead: ["~/other-project"] }), "claude", server);
    try {
      const root = tmp();
      const o = JSON.parse((await box.run([JSON.stringify([secrets])], {}, { cwd: root, access: "hidden" })).stdout);
      expect(Object.values(o.read)).toEqual(["ENOENT", "ENOENT", "PRIVATE"]);
    } finally {
      box.close();
    }
  });
});

describe("without bubblewrap", () => {
  it("warns once and runs, refuses with require, and is silent when off", async () => {
    // The module remembers where programs are; a bwrap that fails stands for a missing one too.
    writeFileSync(path.join(bin, "bwrap"), "#!/bin/sh\necho 'setting up uid map: Permission denied' >&2\nexit 1\n");
    chmodSync(path.join(bin, "bwrap"), 0o755);
    const io = capture();
    expect((await openAgentBox(cfg({ mode: "off" }), "claude", server)).mcp).toBe(server);
    expect(io.err()).toBe("");
    if (works) return; // `which` already found the real one
    resetSandboxProbe();
    expect((await openAgentBox(cfg(), "claude", server)).sandboxed).toBe(false);
    await openAgentBox(cfg(), "claude", server);
    expect(io.err().match(/without a sandbox/g)).toHaveLength(1);
    await expect(openAgentBox(cfg({ mode: "require" }), "claude", server)).rejects.toThrow("agents.sandbox.mode");
  });

  it("a repository cannot switch it off or open paths by itself", () => {
    const root = repo();
    mkdirSync(path.join(root, ".levi"));
    capture();
    expect(effectiveConfig(root, { agents: { sandbox: { mode: "off", allowRead: ["~/.ssh"] } } }).agents.sandbox).toEqual({ mode: "auto", allowRead: [] });
    expect(effectiveConfig(root, { agents: { sandbox: { mode: "require" } } }).agents.sandbox.mode).toBe("require");
  });
});
