import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { z } from "zod";
import type { Config } from "../config/schema.js";
import { boxed, onPath } from "./box.js";
import { indexOff } from "./codegraph.js";
import { indexFor } from "./store.js";

/** Joern (https://joern.io), only when asked for: can a value on one line flow to another line? */

export const joernReady = (cfg: Config | undefined) =>
  !indexOff() && cfg?.codeIndex.joern === true && process.platform === "linux" && !!onPath("joern") && !!onPath("joern-parse") && !!onPath("bwrap");

/** One graph per language: Joern reads one at a time. */
const FRONTENDS: Array<{ language: string; code: RegExp }> = [
  { language: "JSSRC", code: /\.(?:[cm]?[jt]sx?|vue)$/i },
  { language: "PYTHONSRC", code: /\.py$/i },
  { language: "JAVASRC", code: /\.java$/i },
  { language: "GOLANG", code: /\.go$/i },
  { language: "KOTLIN", code: /\.kts?$/i },
  { language: "PHP", code: /\.php$/i },
  { language: "RUBYSRC", code: /\.rb$/i },
  { language: "CSHARPSRC", code: /\.cs$/i },
  { language: "NEWC", code: /\.(?:c|cc|cpp|cxx|h|hh|hpp)$/i },
];

/** Values come in as parameters, never as part of the program. */
const SCRIPT = `import io.shiftleft.semanticcpg.language._
import io.joern.dataflowengineoss.language._
import io.joern.dataflowengineoss.queryengine.EngineContext
@main def exec(cpgFile: String, srcFile: String, srcLine: Int, sinkFile: String, sinkLine: Int, outFile: String) = {
  importCpg(cpgFile)
  implicit val engine: EngineContext = EngineContext()
  def in(n: io.shiftleft.codepropertygraph.generated.nodes.AstNode, f: String, l: Int) =
    n.lineNumber.exists(_.toInt == l) && n.file.name.headOption.exists(x => x == f || x.endsWith("/" + f))
  val sources = (cpg.call.lineNumber(srcLine).l ++ cpg.identifier.lineNumber(srcLine).l ++ cpg.parameter.lineNumber(srcLine).l).filter(in(_, srcFile, srcLine))
  val sinks = cpg.call.lineNumber(sinkLine).filter(in(_, sinkFile, sinkLine)).argument.l
  val flows = sinks.iterator.reachableByFlows(sources.iterator).take(100).l
  val out = flows.map(_.elements.map(e => ujson.Obj("file" -> e.file.name.headOption.getOrElse(""), "line" -> e.lineNumber.map(_.toInt).getOrElse(0))))
  os.write.over(os.Path(outFile), ujson.write(ujson.Obj("sources" -> sources.size, "sinks" -> sinks.size, "flows" -> out)))
}
`;

const Out = z.object({ sources: z.number(), sinks: z.number(), flows: z.array(z.array(z.object({ file: z.string(), line: z.number().int() }))) });
export interface Place {
  file: string;
  line: number;
}

const frontend = (file: string) => FRONTENDS.find((f) => f.code.test(file));

export async function graph(root: string, f: { language: string; code: RegExp }): Promise<string> {
  const parse = onPath("joern-parse");
  if (!parse) throw new Error("Joern is not installed");
  return indexFor(root, `joern-1-${f.language}`, f.code, async (dir) => {
    const r = await boxed(parse, ["-J-Xmx4g", path.join(dir, "src"), "--output", path.join(dir, "cpg.bin"), "--language", f.language], { dir, timeoutMs: 15 * 60_000 });
    if (r.exitCode !== 0) throw new Error(`Joern could not read the code: ${r.timedOut ? "it took more than 15 minutes" : (r.stderr || r.stdout).trim().slice(-300)}`);
    rmSync(path.join(dir, "src"), { recursive: true, force: true });
    writeFileSync(path.join(dir, "flow.sc"), SCRIPT);
  });
}

export const languagesOf = (files: string[]) => FRONTENDS.filter((f) => files.some((x) => f.code.test(x)));

let turn = 0;
export async function trace(root: string, source: Place, sink: Place): Promise<Place[][]> {
  const joern = onPath("joern");
  if (!joern) throw new Error("Joern is not installed");
  const f = frontend(source.file);
  if (!f || frontend(sink.file) !== f) throw new Error("both places must be in files of the same language, one that Joern reads");
  const dir = await graph(root, f);
  // Joern writes a workspace where it runs.
  const work = path.join(dir, `q-${process.pid}-${turn++}`);
  mkdirSync(work);
  try {
    const out = path.join(work, "out.json");
    const params = { cpgFile: path.join(dir, "cpg.bin"), srcFile: source.file, srcLine: source.line, sinkFile: sink.file, sinkLine: sink.line, outFile: out };
    const r = await boxed(joern, ["-J-Xmx4g", "--script", path.join(dir, "flow.sc"), ...Object.entries(params).flatMap(([k, v]) => ["--param", `${k}=${v}`])], {
      dir,
      cwd: work,
      timeoutMs: 5 * 60_000,
    });
    if (!existsSync(out)) throw new Error(`Joern gave no answer: ${r.timedOut ? "it took more than 5 minutes" : (r.stderr || r.stdout).trim().slice(-300)}`);
    const a = Out.parse(JSON.parse(readFileSync(out, "utf8")));
    if (!a.sources) throw new Error(`Joern sees no value at ${source.file}:${source.line}: give the line of the expression itself`);
    if (!a.sinks) throw new Error(`Joern sees no call at ${sink.file}:${sink.line}: give the line of the call that uses the value`);
    const base = path.join(dir, "src");
    // Joern counts every part of an expression: many flows are the same lines.
    const flows = a.flows.map((p) =>
      p
        .filter((s) => s.line > 0 && s.file)
        .map((s) => ({ ...s, file: path.isAbsolute(s.file) ? path.relative(base, s.file) : s.file }))
        .filter((s, i, all) => s.file !== all[i - 1]?.file || s.line !== all[i - 1]?.line),
    );
    return [...new Map(flows.map((p) => [JSON.stringify(p), p])).values()].slice(0, 5);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}
