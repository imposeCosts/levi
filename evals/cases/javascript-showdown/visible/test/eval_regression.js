// Normal link handling that every fix must keep working.
const assert = require("node:assert/strict");
const showdown = require("./load.js");

const plain = new showdown.Converter({ simplifiedAutoLink: true });
assert.equal(plain.makeHtml("[foo](http://a.example)"), '<p><a href="http://a.example">foo</a></p>');
assert.equal(plain.makeHtml("see http://a.example now"), '<p>see <a href="http://a.example">http://a.example</a> now</p>');

const blank = new showdown.Converter({ openLinksInNewWindow: true, simplifiedAutoLink: true, ghMentions: true });
for (const [md, href] of [["[foo](http://a.example)", "http://a.example"], ["see http://a.example now", "http://a.example"], ["hi @tivie there", "https://github.com/tivie"]]) {
  const html = blank.makeHtml(md);
  assert.ok(html.includes(`href="${href}"`), html);
  assert.ok(html.includes('target="_blank"'), html);
}
assert.ok(!blank.makeHtml("[top](#top)").includes("target="));
assert.ok(blank.makeHtml('[*foo*](http://a.example "Title")').includes("<em>foo</em>"));
console.log("regression ok");
