import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { copyVisibleTree, ignoredPaths } from "../src/util/gitignore.js";

const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "protocol.file.allow=always", ...args], { cwd, stdio: "pipe" });

describe("ignoredPaths", () => {
  it("handles submodules and symlinked directories", () => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), "levi-sub-"));
    const lib = path.join(tmp, "lib");
    const root = path.join(tmp, "root");
    for (const dir of [lib, root]) {
      mkdirSync(dir);
      git(dir, "init", "-q");
    }
    writeFileSync(path.join(lib, ".gitignore"), "secret.env\n");
    writeFileSync(path.join(lib, "a.js"), "");
    git(lib, "add", ".");
    git(lib, "commit", "-qm", "lib");
    git(root, "submodule", "add", "-q", lib, "vendor/lib");
    symlinkSync(lib, path.join(root, "link"));

    writeFileSync(path.join(root, ".gitignore"), "node_modules/\n");
    mkdirSync(path.join(root, "node_modules"));
    writeFileSync(path.join(root, "node_modules", "x.js"), "");
    writeFileSync(path.join(root, "vendor/lib/secret.env"), "");
    const copy = path.join(tmp, "copy");
    copyVisibleTree(root, copy);
    expect(existsSync(path.join(copy, "vendor/lib/a.js"))).toBe(true);
    for (const f of ["node_modules", "vendor/lib/secret.env", "link"]) expect(existsSync(path.join(copy, f))).toBe(false);

    const got = ignoredPaths(root, ["vendor/lib/a.js", "vendor/lib/secret.env", "link/a.js", "app.js"]);
    expect([...got].sort()).toEqual(["link/a.js", "vendor/lib/secret.env"]);
  });
});
