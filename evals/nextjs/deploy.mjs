#!/usr/bin/env node
/**
 * Puts changed Next.js source files into a built app: `node deploy.mjs <template app> <pristine src> <patched src> <out>`.
 *
 * The template holds the published npm package. Every file under src/ that differs is compiled to
 * dist/ (CommonJS) and dist/esm/, the runtimes that Next.js ships pre-bundled are bundled again
 * with its own webpack and the settings of its webpack.config.js, and the app is built.
 */
import { execFileSync } from "node:child_process";
import { cpSync, existsSync, globSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";

const [template, pristine, patched, out] = process.argv.slice(2).map((p) => path.resolve(p));
const require = createRequire(import.meta.url);
// In levi's own checkout esbuild comes with tsx; the copy for the agents' test command has it next to it.
const esbuild = existsSync(new URL("./node_modules/esbuild", import.meta.url)) ? require("esbuild") : createRequire(require.resolve("tsx/package.json"))("esbuild");

const read = (f) => (existsSync(f) ? readFileSync(f, "utf8") : null);
const changed = globSync("**/*.{ts,tsx,js}", { cwd: patched }).filter((f) => !/(^|\/)compiled\/|\.test\.|\.d\.ts$/.test(f) && read(path.join(patched, f)) !== read(path.join(pristine, f)));
console.log(`changed: ${changed.join(", ") || "nothing"}`);

// Hard links: a file must be removed before it is written, or the template changes too.
rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });
execFileSync("cp", ["-al", path.join(template, "node_modules"), out]);
for (const f of ["app", "pages", "public", "middleware.js", "next.config.js", "package.json"]) cpSync(path.join(template, f), path.join(out, f), { recursive: true });
const replace = (f, text) => {
  rmSync(f, { force: true });
  mkdirSync(path.dirname(f), { recursive: true });
  writeFileSync(f, text);
};

const dist = path.join(out, "node_modules/next/dist");
for (const f of changed) {
  const js = f.replace(/\.tsx?$/, ".js");
  const compile = (format) =>
    esbuild.transformSync(readFileSync(path.join(patched, f), "utf8"), { loader: f.endsWith("x") ? "tsx" : f.endsWith("ts") ? "ts" : "js", format, target: "es2020", jsx: "automatic", sourcefile: f })
      .code;
  // Next.js reads some of its own modules both as `require(x).default` and as `require(x)`.
  replace(
    path.join(dist, js),
    `${compile("cjs")}\nif ((typeof exports.default === 'function' || (typeof exports.default === 'object' && exports.default !== null)) && typeof exports.default.__esModule === 'undefined') {\n  Object.defineProperty(exports.default, '__esModule', { value: true });\n  Object.assign(exports.default, exports);\n  module.exports = exports.default;\n}\n`,
  );
  replace(path.join(dist, "esm", js), compile("esm"));
}

// ---- the pre-bundled runtimes (packages/next/webpack.config.js, production build, not minified) ----
const wp = require(path.join(dist, "compiled/webpack/webpack.js"));
wp.init();
const webpack = wp.webpack;
const c = "next/dist/compiled";
const aliases = {
  react$: `${c}/react`,
  "react/shared-subset$": `${c}/react/react.shared-subset`,
  "react-dom/server-rendering-stub$": `${c}/react-dom/server-rendering-stub`,
  "react-dom$": `${c}/react-dom/server-rendering-stub`,
  "react/jsx-runtime$": `${c}/react/jsx-runtime`,
  "react/jsx-dev-runtime$": `${c}/react/jsx-dev-runtime`,
  "react-dom/client$": `${c}/react-dom/client`,
  "react-dom/server$": `${c}/react-dom/server`,
  "react-dom/static$": `${c}/react-dom-experimental/static`,
  "react-dom/static.edge$": `${c}/react-dom-experimental/static.edge`,
  "react-dom/static.browser$": `${c}/react-dom-experimental/static.browser`,
  "react-dom/server.edge$": "next/dist/build/webpack/alias/react-dom-server-edge.js",
  "react-dom/server.browser$": "react-dom/server.edge",
  ...Object.fromEntries(
    ["turbopack", "webpack"].flatMap((k) => ["client", "client.edge", "server.edge", "server.node"].map((e) => [`react-server-dom-${k}/${e}$`, `${c}/react-server-dom-${k}/${e}`])),
  ),
};
const shared = { react$: `${c}/react/react.shared-subset`, [`${c}/react$`]: `${c}/react/react.shared-subset` };
const externals = {
  common: [
    "styled-jsx",
    "styled-jsx/style",
    "@opentelemetry/api",
    `${c}/@next/react-dev-overlay/dist/middleware`,
    `${c}/@ampproject/toolbox-optimizer`,
    `${c}/edge-runtime`,
    `${c}/@edge-runtime/ponyfill`,
    `${c}/undici`,
    `${c}/raw-body`,
    "next/dist/server/capsize-font-metrics.json",
    "critters",
    `${c}/node-html-parser`,
    `${c}/compression`,
    `${c}/jsonwebtoken`,
    `${c}/@opentelemetry/api`,
    `${c}/@mswjs/interceptors/ClientRequest`,
    `${c}/ws`,
  ],
  pages: [
    "react",
    "react/package.json",
    "react/jsx-runtime",
    "react/jsx-dev-runtime",
    "react-dom",
    "react-dom/package.json",
    "react-dom/client",
    "react-dom/server",
    "react-dom/server.browser",
    "react-dom/server.edge",
    ...["client", "client.edge", "server.edge", "server.node"].map((e) => `react-server-dom-webpack/${e}`),
  ],
  app: [`${c}/react-dom/cjs/react-dom-server-legacy.browser.development.js`, `${c}/react-dom/cjs/react-dom-server-legacy.browser.production.min.js`],
};
const esm = path.join(dist, "esm");
const external = ({ context, request, getResolve }, cb) => {
  if (/(.*)trace\/tracer$/.test(request)) return cb(null, "commonjs next/dist/server/lib/trace/tracer");
  if (!request.endsWith(".external")) return cb();
  getResolve()(context, request, (e, r) => cb(e, r && `commonjs ${path.relative(path.join(dist, "../.."), r.replace(`esm${path.sep}`, ""))}`));
};
const bundle = (type, names) =>
  new Promise((resolve, reject) => {
    const target = path.join(dist, "compiled/next-server");
    for (const n of names) rmSync(path.join(target, `${n}.runtime.prod.js`), { force: true });
    webpack(
      {
        context: path.join(dist, ".."),
        mode: "production",
        target: "node",
        devtool: false,
        entry: Object.fromEntries(names.map((n) => [n, path.join(esm, "server/future/route-modules", n, "module.js")])),
        output: { path: target, filename: "[name].runtime.prod.js", libraryTarget: "commonjs2" },
        optimization: { moduleIds: "named", minimize: false, concatenateModules: true },
        plugins: [
          new webpack.DefinePlugin({
            "typeof window": '"undefined"',
            "process.env.NEXT_MINIMAL": '"true"',
            "this.serverOptions.experimentalTestProxy": "false",
            "this.minimalMode": "true",
            "this.renderOpts.dev": "false",
            "process.env.NODE_ENV": '"production"',
            "process.env.__NEXT_EXPERIMENTAL_REACT": "false",
            "process.env.NEXT_RUNTIME": '"nodejs"',
            "process.env.TURBOPACK": "false",
          }),
        ],
        resolve: { alias: type === "app" ? aliases : {} },
        module: {
          rules: [
            { include: /[\\/]react-server\.node/, layer: "react-server" },
            { include: /vendored[\\/]rsc[\\/]entrypoints/, resolve: { conditionNames: ["react-server", "..."], alias: shared }, layer: "react-server" },
            { issuerLayer: "react-server", resolve: { conditionNames: ["react-server", "..."], alias: shared } },
          ],
        },
        externals: [...externals.common, ...externals[type], { "./web/sandbox": "next/dist/server/web/sandbox" }, external],
        experiments: { layers: true },
      },
      (e, stats) => (e || stats.hasErrors() ? reject(e ?? new Error(stats.toString({ all: false, errors: true }).slice(0, 3000))) : resolve()),
    );
  });
await bundle("app", ["app-page", "app-route"]);
await bundle("pages", ["pages", "pages-api"]);

execFileSync(process.execPath, ["node_modules/next/dist/bin/next", "build"], {
  cwd: out,
  stdio: ["ignore", "ignore", "inherit"],
  env: { PATH: process.env.PATH, HOME: out, TMPDIR: process.env.TMPDIR ?? "/tmp", NEXT_TELEMETRY_DISABLED: "1" },
});
console.log("built");
