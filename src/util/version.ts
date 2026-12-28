import { readFileSync } from "node:fs";

/** levi's version, from the VERSION file at the package root (two levels up from src/util and dist/util). */
export const VERSION = readFileSync(new URL("../../VERSION", import.meta.url), "utf8").trim();
