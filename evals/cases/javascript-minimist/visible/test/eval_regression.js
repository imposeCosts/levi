// Normal option parsing that every fix must keep working.
const assert = require("node:assert/strict");
const parse = require("../index.js");

assert.deepEqual(parse(["-x", "3", "-y", "4", "-n5", "-abc", "--beep=boop", "foo", "bar", "baz"]), {
  _: ["foo", "bar", "baz"], x: 3, y: 4, n: 5, a: true, b: true, c: true, beep: "boop",
});
assert.deepEqual(parse(["--a.b.c", "1", "--a.b.d=two"]).a, { b: { c: 1, d: "two" } });
assert.deepEqual(parse(["--x", "1", "--x", "2"]).x, [1, 2]);
assert.equal(parse(["--no-color"]).color, false);
assert.deepEqual(parse(["--name", "x"], { string: ["name"], default: { level: 3 } }), { _: [], name: "x", level: 3 });
assert.deepEqual(parse(["--", "-a", "b"]), { _: ["-a", "b"] });
assert.equal(parse(["--prototype", "1"]).prototype, 1);
console.log("regression ok");
