// Puts the source files together as the project's build does, and runs the result.
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const src = path.join(__dirname, "..", "src");
const dir = (d) => fs.readdirSync(path.join(src, d)).filter((f) => f.endsWith(".js")).sort().map((f) => path.join(d, f));
const files = ["options.js", "showdown.js", "helpers.js", "converter.js", ...dir("subParsers"), ...dir("subParsers/makeMarkdown"), "loader.js"];
const m = { exports: {} };
const text = files.map((f) => fs.readFileSync(path.join(src, f), "utf8")).join("\n");
vm.runInThisContext(`(function (module, exports, define) {${text}\n})`).call({}, m, m.exports, undefined);
module.exports = m.exports;
