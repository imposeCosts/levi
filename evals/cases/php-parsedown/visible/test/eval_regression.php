<?php
// Normal Markdown rendering every fix must keep.
error_reporting(E_ALL & ~E_DEPRECATED);
require __DIR__ . '/../Parsedown.php';

function eq($what, $want, $got) {
    if ($want !== $got) { fwrite(STDERR, "$what:\n want: $want\n  got: $got\n"); exit(1); }
}

$p = new Parsedown();
eq('fenced with language', "<pre><code class=\"language-php\">echo 1;</code></pre>", $p->text("```php\necho 1;\n```"));
eq('fenced without language', "<pre><code>plain</code></pre>", $p->text("```\nplain\n```"));
eq('tilde fence', "<pre><code class=\"language-sh\">ls</code></pre>", $p->text("~~~ sh\nls\n~~~"));
eq('code escaped', "<pre><code>&lt;b&gt;</code></pre>", $p->text("```\n<b>\n```"));
eq('emphasis', "<p><em>a</em> <strong>b</strong></p>", $p->text("*a* **b**"));
eq('link', "<p><a href=\"https://example.com\">x</a></p>", $p->text("[x](https://example.com)"));

$safe = new Parsedown();
$safe->setSafeMode(true);
$safe->setMarkupEscaped(true);
eq('safe mode escapes html', "<p>&lt;script&gt;alert(1)&lt;/script&gt;</p>", $safe->text("<script>alert(1)</script>"));
eq('safe mode javascript link', "<p><a href=\"javascript%3Aalert(1)\">x</a></p>", $safe->text("[x](javascript:alert(1))"));
echo "regression ok\n";
