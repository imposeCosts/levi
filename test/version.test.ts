import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { VERSION } from "../src/util/version.js";

const read = (f: string) => readFileSync(new URL(`../${f}`, import.meta.url), "utf8");

it("VERSION, package.json and the newest entry in CHANGES.md agree", () => {
  expect(VERSION).toMatch(/^\d+\.\d+\.\d+$/);
  const pkg = JSON.parse(read("package.json"));
  expect(pkg.version).toBe(VERSION);
  expect(pkg.files).toContain("VERSION"); // read at run time
  // Changes that are not released yet may come first.
  expect(/^## (?!Unreleased$)(\S+)/m.exec(read("CHANGES.md"))?.[1]).toBe(VERSION);
});
