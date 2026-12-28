# Legacy projects

Part of the [levi README](../README.md).

levi works the same on a ten-year-old codebase as on a new one; a few features exist for the old ones.

- **Baseline.** The first scan of an old project can report hundreds of findings. `levi scan --baseline` records everything open today as known debt: later scans (and CI gates on them) fail only on new findings. Baseline findings stay in the ledger, in reports and in `levi secure` plans, so you can still work them down; one that is fixed and comes back counts as new. `--include-baseline` counts them again.
- **End-of-life runtimes and frameworks.** Every scan checks the Node.js, Python, Go, Ruby, PHP and .NET versions the project declares (`.nvmrc`, `engines`, `.python-version`, `requires-python`, `go.mod`, `.ruby-version`, `composer.json`, `global.json`, `.tool-versions`, Dockerfile base images) and Angular, Vue, Next.js, Nuxt, Electron, Django, Rails, Laravel and Symfony against [endoflife.date](https://endoflife.date). Only the product name is sent, and answers are cached for a week. A release line that no longer gets security fixes is a high finding (`levi.eol.<product>`); one that ends within six months is medium. Turn it off with `scanners.eol: false`.
- **Major upgrades: `levi upgrade <target>[@version]`.** Runtimes (`nodejs@22`; without a version, the newest supported line) and packages (`next@15.1.0`, `django`, `pkg:npm/express@5.1.0`), on their own branch:
  1. levi makes the version change itself, so you can read it: for a runtime, every declaration above plus the `node-version:` style keys in GitHub workflows (nothing else in a workflow); for a package, only after the supply-chain gate allows the new version, through the same lockfile-only, no-install-scripts update as `levi deps`;
  2. it runs the tests. If they now fail (and passed before), the upgrade agent adapts the code: renamed APIs, changed defaults. It may not touch manifests, lockfiles, CI, build scripts or agent configuration, must not weaken security or tests, and names any other package the upgrade needs instead of adding it;
  3. the change is kept only if the scanners find nothing serious in it, the whole suite passes, and a reviewer on another backend accepts it. Otherwise the version change stays on the branch for you, with the reason.

  `levi secure` plans end-of-life findings as `upgrade` items, and `secure --apply` runs them.
- **Outdated dependencies in every ecosystem.** `levi deps --outdated` asks npm/pnpm and Go locally, and the public registries for Python (PyPI), Rust (crates.io), Ruby (RubyGems) and PHP (Packagist), with direct dependencies from the manifest and the versions in use from the lockfile. Without `--latest` it stays on the current major (on `0.x`, the current minor). Updates for Maven (`mvn versions:use-dep-version`, `pom.xml` only) and NuGet (`dotnet add package --no-restore`) can now be applied too.
- **Monorepos.** Workspaces are detected (`project.yaml` lists them), and fixes are gated on their own package's tests.
