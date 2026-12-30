import { defineConfig } from "vitest/config";

// Tests must not depend on what is installed on this machine.
// Many start git, which takes longer than the default 5 s on a busy or small machine.
// Only levi's own tests: evals/.cache holds other projects, with tests of theirs.
export default defineConfig({ test: { include: ["test/**/*.test.ts"], env: { LEVI_TARIFF_URL: "off", LEVI_SKILLS: "off", LEVI_CODE_INDEX: "off" }, testTimeout: 30_000, hookTimeout: 30_000 } });
