import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import type { z } from "zod";

/**
 * What an agent said about some content, so the same content is not paid for twice. In your home
 * directory, never in the repository: a commit must not be able to say "already read, it is fine".
 */
const file = (kind: string, key: string) => path.join(process.env.XDG_CACHE_HOME || path.join(os.homedir(), ".cache"), "levi", kind, `${key}.json`);

/** Everything the answer depends on: content, instructions, backend, model. */
export const answerKey = (...parts: string[]) => createHash("sha256").update(parts.join("\0")).digest("hex");

export function cachedAnswer<T extends z.ZodType>(kind: string, key: string, schema: T): z.infer<T> | null {
  try {
    return schema.parse(JSON.parse(readFileSync(file(kind, key), "utf8")));
  } catch {
    return null; // not asked before, or not a file levi wrote
  }
}

export function saveAnswer(kind: string, key: string, value: unknown): void {
  try {
    mkdirSync(path.dirname(file(kind, key)), { recursive: true });
    writeFileSync(file(kind, key), JSON.stringify(value));
  } catch {
    /* a cache is a help, not a need */
  }
}
