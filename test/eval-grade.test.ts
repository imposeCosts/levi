import { describe, expect, it } from "vitest";
import { compareLocation, findingMatches, parseHunks } from "../evals/lib/grade.ts";

const upstream = `diff --git a/index.js b/index.js
index 1..2 100644
--- a/index.js
+++ b/index.js
@@ -68,10 +68,14 @@ function parse (args, opts) {
     function setKey (obj, keys, value) {
         var o = obj;
         for (var i = 0; i < keys.length-1; i++) {
             var key = keys[i];
-            if (key === '__proto__') return;
+            if (isConstructorOrProto(o, key)) return;
             if (o[key] === undefined) o[key] = {};
             if (o[key] === Object.prototype || o[key] === Number.prototype
                 || o[key] === String.prototype) o[key] = {};
             if (o[key] === Array.prototype) o[key] = [];
@@ -240,3 +244,7 @@ function isNumber (x) {
     return /^[-+]?(?:\\d+(?:\\.\\d*)?|\\.\\d+)(e[-+]?\\d+)?$/.test(x);
 }
 
+function isConstructorOrProto (obj, key) {
+    return key === 'constructor' && typeof obj[key] === 'function' || key === '__proto__';
+}
+
`;

const nearby = `diff --git a/index.js b/index.js
--- a/index.js
+++ b/index.js
@@ -70,3 +70,4 @@
         for (var i = 0; i < keys.length-1; i++) {
             var key = keys[i];
+            if (key === 'constructor' || key === 'prototype') return;
             if (key === '__proto__') return;
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1,1 +1,2 @@
 # minimist
+safer
`;

describe("eval grading", () => {
  it("maps changes to old-side line numbers", () => {
    const h = parseHunks(upstream);
    expect(h).toHaveLength(2);
    expect(h[0]).toEqual({ file: "index.js", lines: [72] });
    // A pure insertion is placed between its neighbours.
    expect(h[1]!.lines).toEqual([242, 243]);
  });

  it("compares a patch with the upstream fix by location", () => {
    const loc = compareLocation(upstream, nearby);
    expect(loc.files).toEqual({ hit: 1, of: 1 });
    expect(loc.hunks).toEqual({ hit: 1, of: 2 });
    expect(loc.extraFiles).toEqual(["README.md"]);
    expect(loc.size).toEqual({ patch: 2, upstream: 6 });
  });

  it("matches findings near an upstream hunk only", () => {
    expect(findingMatches(upstream, "index.js", 69)).toBe(true);
    expect(findingMatches(upstream, "index.js", 120)).toBe(false);
    expect(findingMatches(upstream, "other.js", 72)).toBe(false);
    expect(findingMatches(upstream, undefined, 72)).toBe(false);
  });
});
