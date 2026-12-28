import type { Config } from "../config/schema.js";
import { visibleFiles } from "../util/gitignore.js";
import { log } from "../util/log.js";
import { codegraphReady, index } from "./codegraph.js";
import { graph, joernReady, languagesOf } from "./joern.js";

/** Builds the indexes before agents start: an agent does not wait minutes for its first answer. */
export async function prepareIndexes(root: string, cfg: Config): Promise<void> {
  if (codegraphReady(cfg)) {
    try {
      await index(root);
    } catch (e) {
      log.warn(`no code index from CodeGraph: ${(e as Error).message.split("\n")[0]}. Agents read and search instead`);
    }
  }
  if (cfg.codeIndex.joern && !joernReady(cfg)) log.warn("codeIndex.joern is on, but joern, joern-parse or bubblewrap is missing: agents work without it");
  if (joernReady(cfg)) {
    log.step("Joern reads the code (this can take minutes)");
    // One after another: each may use 4 GB.
    for (const f of languagesOf(visibleFiles(root) ?? [])) await graph(root, f).catch((e: Error) => log.warn(`no data flow for ${f.language}: ${e.message.split("\n")[0]}`));
  }
}
