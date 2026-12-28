import { describe, expect, it } from "vitest";
import { nextStepsText } from "../src/fix/next-steps.js";

describe("fix next steps", () => {
  it("offers review, merge and discard, and pushing only without a PR", () => {
    const b = { branch: "levi/fix-1", base: "0123456789abcdef" };
    const text = nextStepsText({ ...b, prOpened: false });
    expect(text).toContain("git log -p 0123456789..levi/fix-1");
    expect(text).toContain("levi pr levi/fix-1");
    expect(nextStepsText({ ...b, prOpened: true })).not.toContain("levi pr");
  });
});
