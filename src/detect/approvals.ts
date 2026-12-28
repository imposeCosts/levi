import { existsSync, lstatSync, readFileSync } from "node:fs";
import path from "node:path";
import { z } from "zod";
import type { Finding } from "../config/schema.js";
import { fingerprint } from "../scanners/normalize.js";
import type { AgentToolingItem } from "./agent-tooling.js";

/**
 * Which skills, MCP servers and hooks a person has approved, by content. Committed with the project.
 * Without the file nothing is asked; with it, everything new or changed is a finding until approved.
 */
export const APPROVALS = ".levi/agent-tooling.lock.json";

const Approval = z.object({ kind: z.string(), name: z.string(), file: z.string(), sha256: z.string().regex(/^[0-9a-f]{64}$/), approvedAt: z.string() });
export type Approval = z.infer<typeof Approval>;
const Lock = z.object({ version: z.literal(1), approved: z.array(Approval) });

/** These run or steer agents. Instructions, tasks and extensions are listed by `levi scan` only. */
export const needsApproval = (i: AgentToolingItem) => i.kind === "skill" || i.kind === "mcp-server" || i.kind === "hook";

/** Null: approvals are not in use. A file that cannot be read approves nothing. */
export function readApprovals(root: string): Approval[] | null {
  const f = path.join(root, APPROVALS);
  if (!lstatSync(f, { throwIfNoEntry: false }) && !existsSync(f)) return null;
  try {
    return lstatSync(f).isFile() ? Lock.parse(JSON.parse(readFileSync(f, "utf8"))).approved : [];
  } catch {
    return [];
  }
}

export type ApprovalState = "approved" | "changed" | "new";
const same = (a: Approval, i: AgentToolingItem) => a.kind === i.kind && a.name === i.name && a.file === i.file;

export function approvalState(i: AgentToolingItem, approved: Approval[]): ApprovalState {
  const mine = approved.filter((a) => same(a, i));
  return mine.some((a) => a.sha256 === i.sha256) ? "approved" : mine.length ? "changed" : "new";
}

export function unapproved(items: AgentToolingItem[], approved: Approval[] | null): Finding[] {
  if (!approved) return [];
  return items.filter(needsApproval).flatMap((i): Finding[] => {
    const state = approvalState(i, approved);
    if (state === "approved") return [];
    return [
      {
        // With the hash: another change is another finding, even if somebody accepted this one.
        fingerprint: fingerprint({ tool: "levi-agents", ruleId: "agents.not-approved", file: i.file, snippet: `${i.kind} ${i.name} ${i.sha256}` }),
        tool: "levi-agents",
        ruleId: "agents.not-approved",
        category: "agents.not-approved",
        title: state === "new" ? `New ${LABEL[i.kind]} that nobody approved` : `Approved ${LABEL[i.kind]} was changed`,
        message: `${LABEL[i.kind]} "${i.name}" ${state === "new" ? "is not in" : "no longer matches"} ${APPROVALS}. Read what it does, then run: levi tooling approve`,
        severity: "high",
        scannerSeverity: "high",
        file: i.file,
        line: 1,
        fixedVersions: [],
        cwe: ["CWE-829"],
        owaspTop10: ["A03"],
        asvs: ["V15"],
        absorbed: [],
      },
    ];
  });
}

export const LABEL: Record<AgentToolingItem["kind"], string> = { "mcp-server": "MCP server", skill: "skill", hook: "hook", instructions: "instructions", task: "task", extension: "extension" };

export const approvalsText = (approved: Approval[]) =>
  `${JSON.stringify({ version: 1, approved: [...approved].sort((a, b) => `${a.kind} ${a.file} ${a.name}`.localeCompare(`${b.kind} ${b.file} ${b.name}`)) }, null, 2)}\n`;
