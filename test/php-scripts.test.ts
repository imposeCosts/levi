import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { phpFileOf, phpScripts, writePhpScripts } from "../src/scanners/php-scripts.js";
import { repo, tmp } from "./support.js";

/** Every script keeps its place: what is found at a line and column is at the same one in the PHP file. */
function check(php: string, ...expected: string[]) {
  const found = phpScripts(php);
  expect(found.map((s) => s.trim().replace(/\s+/g, " "))).toEqual(expected);
  for (const s of found) {
    expect(s.length).toBeLessThanOrEqual(php.length);
    for (const m of s.matchAll(/render\d?|\n/g)) expect(php.slice(m.index, m.index + m[0].length)).toBe(m[0]);
  }
}

describe("scripts in PHP files", () => {
  it("are found in the HTML, with a value where PHP prints one", () => {
    check("<p>a</p>\n<script>\nlet x = <?= $x ?>; render(x);\n</script>", "let x = 0 ; render(x);");
    check("<script>var a = '<?php echo $a; ?>'; render(a)</script>", "var a = '0 '; render(a)");
    check("<script><?php if ($a): ?>render(1);<?php endif ?></script>", "render(1);");
  });

  it("are read quickly in a file made to be slow", () => {
    const n = 200_000;
    const started = performance.now();
    for (const part of ["<<<A\n", "<script>", "<script ", "<script>a</script>"]) phpScripts((part.startsWith("<<<") ? "<?php " : "") + part.repeat(n / part.length));
    for (const part of ["{$", "${"]) phpScripts(`<?php "${part.repeat(n / 2)}"`);
    expect(performance.now() - started).toBeLessThan(5000); // was over a minute
  });

  it("are found in strings, with their quotes and variables", () => {
    check('<?php\n$html .= "\n<script>\n\trender(\\"a\\", {$x->y[\'z\']}, $n);\n</script>";', 'render( "a ", 0 , 0 );');
    check("<?php echo '<script>render(\\'a\\')</script>';", "render( 'a ')");
    check('<?php $a = "<script>render(\\"\\\\n\\")</script>";', 'render( " \\n ")');
    check("<?php\n$h = <<<EOT\n<script>\nrender('$name');\n</script>\nEOT;\n", "render('0 ');");
    check("<?php\n$h = <<<'EOT'\n<script>render('$name')</script>\nEOT;\n", "render('$name')");
  });

  it("are put together from joined strings", () => {
    check("<?php echo '<script>var x = \"' . f($a, 'b') . '\"; render(x)</script>';", 'var x = "0 "; render(x)');
    check("<?php echo '<script>render(1);' .\n  'render(2)</script>';", "render(1); render(2)");
    check("<?php $a = '<script>'; $b = 'render(1)</script>';");
    check("<?php f('<script>' . $a, $b . '</script>');");
  });

  it("are left out when they are no JavaScript of the page, or only a comment in PHP", () => {
    check('<script src="a.js"></script><script type="application/json">{"a":1}</script><script> </script>');
    check("<?php // '<script>render()</script>'\n# \"<script>render()</script>\"\n/* '<script>render()</script>' */ ?>");
    check('<script type="module">render()</script><script type="text/javascript">render2()</script>', "render()", "render2()");
  });

  it("do not trip over broken files", () => {
    for (const s of ["", "<?php", "<?php '", "<?php <<<EOT\n<script>", "<?php <<<", "<script>", "<?php /*", "<?php )))' . '"]) expect(phpScripts(s)).toEqual([]);
  });
});

describe("writing them for the scanners", () => {
  it("names each after its PHP file, and skips excluded folders and other files", () => {
    const page = "<script>render(1)</script><script>render(2)</script>";
    const root = repo({ "a/x.php": page, "vendor/y.php": page, "z.html": page, "none.php": "<?php echo 1;", ".gitignore": "secret.php\n", "secret.php": page, ".semgrepignore": "b/\n" });
    const dest = path.join(tmp(), "scripts");
    expect(writePhpScripts(root, dest, ["vendor"])).toBe(2);
    expect(readFileSync(path.join(dest, "a/x.php.0.js"), "utf8")).toBe("        render(1)");
    expect(existsSync(path.join(dest, "secret.php.0.js"))).toBe(false);
    expect(readFileSync(path.join(dest, ".semgrepignore"), "utf8")).toBe("b/\n");
    expect(writePhpScripts(root, path.join(tmp(), "s"), [], ["z.html", "gone.php"])).toBe(0);
    // Only the first scripts get a text of their own; the others share one, at their places.
    const many = Array.from({ length: 30 }, (_, i) => `<p>\n<script>render${i % 10}()</script>`).join("\n");
    const texts = phpScripts(many);
    expect(texts).toHaveLength(21);
    expect(texts[20]!.match(/render\d/g)).toHaveLength(10);
    for (const m of texts[20]!.matchAll(/render\d/g)) expect(many.slice(m.index, m.index + 7)).toBe(m[0]);
    expect(phpFileOf("a/x.php.1.js")).toBe("a/x.php");
    expect(phpFileOf("src/a.0.js")).toBe("src/a.0.js");
  });
});
