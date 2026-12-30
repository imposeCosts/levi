import { symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ciReview } from "../src/commands/ci-review.js";
import { Config } from "../src/config/schema.js";
import { APPROVALS } from "../src/detect/approvals.js";
import { scanModelFiles } from "../src/detect/model-files.js";
import { rescanFiles } from "../src/scanners/run.js";
import { agents } from "./agents.js";
import { zip } from "./registry-world.js";
import { capture, isolate, programs, repo, tmp, write } from "./support.js";

vi.mock("../src/util/exec.js", async (orig) => (await import("./support.js")).fakeExec(await orig()));
isolate();
let root: string;
let io: ReturnType<typeof capture>;
beforeEach(() => {
  vi.restoreAllMocks();
  io = capture();
  programs.clear();
  root = repo();
});
const put = (f: string, b: Buffer | string) => writeFileSync(path.join(root, f), typeof b === "string" ? Buffer.from(b, "latin1") : b);
const found = () =>
  scanModelFiles(root)
    .map((f) => `${f.ruleId} ${f.file}:${f.line}`)
    .sort();
const short = (s: string) => Buffer.concat([Buffer.from([0x8c, s.length]), Buffer.from(s), Buffer.from([0x94])]);
const NEW = (m: string, n: string) => Buffer.concat([Buffer.from([0x80, 4]), short(m), short(n), Buffer.from([0x93, 0x2e])]);

describe("model files", () => {
  it("finds pickles that call out, in both ways of writing them and inside an archive", () => {
    put("a.pkl", "\x80\x02cposix\nsystem\nq\0.");
    put("b.bin", NEW("subprocess", "Popen"));
    put("c.pt", zip({ "m/data.pkl": "\x80\x02c__builtin__\neval\n." }));
    put("d.h5", '\x89HDF {"class_name": "Lambda"}');
    expect(found().map((x) => x.split(" ")[0])).toEqual(Array(4).fill("model.runs-code"));
    expect(scanModelFiles(root).find((f) => f.file === "b.bin")!.message).toContain("subprocess.Popen");
  });

  it("ordinary pickles are only a format to avoid; other files are left alone", () => {
    put("a.pkl", NEW("collections", "OrderedDict"));
    put("b.pkl", NEW("builtins", "set"));
    put("lfs.ckpt", "version https://git-lfs.github.com/spec/v1\noid sha256:1\n");
    put("firmware.bin", "\x01\x02os system");
    put("site.pth", "import os\n");
    put("w.safetensors", "{}");
    put("n.npy", "\x93NUMPY\x01\0v\0{'descr': '<f4'}");
    put("o.npy", "\x93NUMPY\x01\0v\0{'descr': '|O'}");
    expect(found()).toEqual(["a.pkl", "b.pkl", "lfs.ckpt", "o.npy"].map((f) => `model.unsafe-format ${f}:1`));
  });

  it("finds unsafe loading, not in comments, and follows no link", () => {
    write(root, { "m.py": "# trust_remote_code=True\nAutoModel.from_pretrained(x, trust_remote_code = True)\ntorch.load(f, weights_only=False)\n" });
    const out = tmp();
    writeFileSync(path.join(out, "x.pkl"), "\x80\x02cposix\nsystem\n.");
    symlinkSync(path.join(out, "x.pkl"), path.join(root, "x.pkl"));
    expect(found()).toEqual(["model.unsafe-load m.py:2", "model.unsafe-load m.py:3"]);
  });
});

describe("levi ci review", () => {
  const WF = ".github/workflows/ci.yml";
  const says = (o: object) => JSON.stringify({ looked: [WF], findings: [], ...o });
  const f = (p: string[], severity = "high") => ({ title: "t", severity, path: p, attack: "a", fix: "f" });
  beforeEach(() => write(root, { [WF]: "on: push\njobs:\n  a:\n    steps:\n      - run: make\n", Makefile: "all:\n\techo\n" }));

  it("reports what can be looked up, and says what it left out", async () => {
    agents({ "claude-code": () => says({ findings: [f([`${WF}:5`, "Makefile:2"]), f(["nowhere.sh:1"]), f([])] }) });
    expect(await ciReview(root, { minSeverity: "medium", json: true })).toBe(2);
    expect(JSON.parse(io.out())).toMatchObject({ findings: [{ path: [`${WF}:5`, "Makefile:2"] }], dropped: 2, unread: [] });
    expect(await ciReview(root, { minSeverity: "critical" })).toBe(1);
  });

  it("does not pass when a file was not read, or the answer is no answer", async () => {
    agents({ "claude-code": () => says({}) });
    expect(await ciReview(root, { minSeverity: "medium" })).toBe(0);
    agents({ "claude-code": () => says({ looked: [] }) });
    expect(await ciReview(root, { minSeverity: "medium" })).toBe(1);
    agents({ "claude-code": () => "all good" });
    await expect(ciReview(root, { minSeverity: "medium" })).rejects.toThrow("no JSON");
    expect(await ciReview(repo(), { minSeverity: "medium" })).toBe(0);
  });
});

it("editing a file that nobody approved does not count as approval", async () => {
  write(root, { ".mcp.json": '{"mcpServers":{"m":{"command":"./m"}}}', [APPROVALS]: '{"version":1,"approved":[]}' });
  const cfg = Config.parse({ scanners: { sast: "off", secrets: false } });
  expect((await rescanFiles(root, cfg, tmp(), [".mcp.json"])).findings.map((x) => x.ruleId)).toContain("agents.not-approved");
});
