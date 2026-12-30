import { clip } from "../util/untrusted.js";

/**
 * What levi asks a decision model. The questions are fixed text; everything from the repository, a
 * scanner or an agent goes into the state. Change the version when you change a question or its state:
 * answers to different wordings cannot be compared.
 */
export interface Question {
  id: string;
  instructions: string;
  criteria: { true: string; false: string };
}

export const CODE_VULNERABLE: Question = {
  id: "code-vulnerable@1",
  instructions: "Does this source code contain a security vulnerability that an attacker could exploit?",
  criteria: {
    true: "The code has an exploitable weakness, such as injection, a missing check, path traversal or unsafe parsing",
    false: "The code handles its input safely and has no exploitable weakness",
  },
};

export const FINDING_REAL: Question = {
  id: "finding-real@1",
  instructions: "A security tool reported a problem in this code. Is the report correct?",
  criteria: {
    true: "The reported weakness is really in the code and can be exploited",
    false: "The report is a false alarm: the code is safe or the weakness cannot be exploited",
  },
};

export const FIX_COMPLETE: Question = {
  id: "fix-complete@1",
  instructions: "Does this change completely fix the described security problem?",
  criteria: {
    true: "After the change the described problem can no longer be exploited",
    false: "The change does not address the problem, or an attacker can still exploit it",
  },
};

/** About 3,000 tokens of code: a CPU reads that in seconds, not minutes, and it fits one batch of the server. */
const MAX_CODE = 8_000;
const MAX_PROBLEM = 1_500;

export const codeState = (file: string, code: string) => `File: ${file}\n\nSource code:\n${clip(code, MAX_CODE)}`;

export const findingState = (f: { title: string; message: string; cwe: string[]; file?: string; line?: number }, code: string) =>
  `Report: ${problem(f)}\nPlace: ${f.file ?? "?"}:${f.line ?? "?"}\n\nSource code around it:\n${clip(code, MAX_CODE)}`;

export const fixState = (f: { title: string; message: string; cwe: string[] }, diff: string) => `Security problem: ${problem(f)}\n\nChange:\n${clip(diff, MAX_CODE)}`;

const problem = (f: { title: string; message: string; cwe: string[] }) => clip(`${f.title}${f.cwe.length ? ` (${f.cwe.join(", ")})` : ""}. ${f.message}`, MAX_PROBLEM);
