import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";

describe("Safe Chain", () => {
  it("wraps the package manager when the policy says so, and refuses to go on without it", async () => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), "levi-safe-chain-"));
    const bin = path.join(tmp, "bin");
    const log = path.join(tmp, "log");
    mkdirSync(bin);
    for (const c of ["npm", "safe-chain"]) {
      writeFileSync(path.join(bin, c), `#!/bin/sh\necho "${c} $*" >> "${log}"\n`);
      chmodSync(path.join(bin, c), 0o755);
    }
    writeFileSync(path.join(tmp, "package.json"), '{"dependencies":{"a":"1.0.0"}}');
    const before = process.env.PATH;
    process.env.PATH = `${bin}:/usr/bin:/bin`;
    // A fresh module each time: lookups on PATH are cached.
    const apply = async (safeChain: boolean) => {
      vi.resetModules();
      const { applyUpdate } = await import("../src/deps/apply.js");
      return applyUpdate(tmp, { ecosystem: "npm", name: "a", version: "1.0.1", reason: "manual" }, { safeChain });
    };
    try {
      expect((await apply(false)).applied).toBe(true);
      expect((await apply(true)).applied).toBe(true);
      expect(
        readFileSync(log, "utf8")
          .split("\n")
          .map((l) => l.split(" ").slice(0, 3).join(" ")),
      ).toEqual(["npm install a@1.0.1", "safe-chain npm install", ""]);
      rmSync(path.join(bin, "safe-chain"));
      expect(await apply(true)).toMatchObject({ applied: false, detail: expect.stringContaining("not on PATH") });
    } finally {
      process.env.PATH = before;
    }
  });
});
