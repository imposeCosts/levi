/**
 * Where tests live, across ecosystems. The test-writer agent may only create
 * or edit files that match one of these, so it cannot touch the code under test.
 */
const TEST_DIR = /(^|\/)(tests?|__tests__|specs?|testdata|test_data|fixtures|e2e|integration[-_]tests?)\//i;
const TEST_FILE = [
  /\.(test|spec)\.[cm]?[jt]sx?$/i, // foo.test.ts, foo.spec.js
  /(^|\/)test_[^/]+\.py$/, // test_foo.py
  /_test\.py$/, // foo_test.py
  /(^|\/)conftest\.py$/,
  /_test\.go$/, // foo_test.go
  /(Test|Tests|IT)\.(java|kt|scala)$/, // FooTest.java
  /_spec\.rb$/, // foo_spec.rb
  /_test\.rb$/,
  /Test\.php$/, // FooTest.php
  /Tests?\.cs$/, // FooTests.cs
  /_test\.(c|cc|cpp|rs|exs?)$/,
];

/** Paths a test writer must never touch even inside a test directory. */
const NEVER = [/(^|\/)\.git\//, /(^|\/)\.levi\//, /(^|\/)node_modules\//, /(^|\/)(package(-lock)?\.json|pnpm-lock\.yaml|yarn\.lock)$/];

export function isTestPath(rel: string): boolean {
  const p = rel.replace(/\\/g, "/").replace(/^\.\//, "");
  if (NEVER.some((re) => re.test(p))) return false;
  return TEST_DIR.test(p) || TEST_FILE.some((re) => re.test(p));
}

/**
 * Output that means a test failed because it could not load or compile, not
 * because the vulnerable behaviour was observed. A "fails before the fix"
 * result like this proves nothing: the test probably imports something the
 * patch added.
 */
const WRONG_REASON = [
  /Cannot find module/i,
  /ERR_MODULE_NOT_FOUND/,
  /is not a function/,
  /is not exported|does not provide an export named/i,
  /ReferenceError: \w+ is not defined/,
  /SyntaxError/,
  /ModuleNotFoundError|ImportError/,
  /NameError: name/,
  /AttributeError: module/,
  /undefined: \w+/, // go
  /cannot find symbol/, // java
  /error\[E0(425|432|433)\]/, // rust unresolved name/import
  /uninitialized constant/, // ruby
  /Call to undefined (function|method)/, // php
];

export function failedForWrongReason(output: string): string | null {
  for (const re of WRONG_REASON) {
    const m = re.exec(output);
    if (m) return m[0];
  }
  return null;
}
