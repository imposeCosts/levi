"""The maintainers' fixes, carried over by hand to 14.1.0 (they were made against later versions). Writes fixes/<cve>.patch."""
import os, shutil, subprocess, sys
src, work, out = map(os.path.abspath, sys.argv[1:4])
F = {
 "CVE-2025-29927": [  # vercel/next.js 5fd3ae8f85
  ("server/lib/router-server.ts", "  renderServer.instance =\n    require('./render-server') as typeof import('./render-server')\n", """  renderServer.instance =
    require('./render-server') as typeof import('./render-server')

  const randomBytes = new Uint8Array(8)
  crypto.getRandomValues(randomBytes)
  const middlewareSubrequestId = Buffer.from(randomBytes).toString('hex')
  ;(globalThis as any)[Symbol.for('@next/middleware-subrequest-id')] =
    middlewareSubrequestId
"""),
  ("server/lib/router-server.ts", "const requestHandlerImpl: WorkerRequestHandler = async (req, res) => {\n", """const requestHandlerImpl: WorkerRequestHandler = async (req, res) => {
    if (
      req.headers['x-middleware-subrequest-id'] !== middlewareSubrequestId
    ) {
      delete req.headers['x-middleware-subrequest']
    }
"""),
  ("server/web/sandbox/context.ts", "        init.headers = new Headers(init.headers ?? {})\n", """        init.headers = new Headers(init.headers ?? {})
        init.headers.set(
          'x-middleware-subrequest-id',
          (globalThis as any)[Symbol.for('@next/middleware-subrequest-id')]
        )
""")],
 "CVE-2024-34351": [  # 8f7a6ca7d2
  ("server/app-render/action-handler.ts", "    const host = req.headers['host']\n    const proto =\n      staticGenerationStore.incrementalCache?.requestProtocol || 'https'\n    const fetchUrl", "    const host = process.env.__NEXT_PRIVATE_HOST || req.headers['host']\n    const proto =\n      staticGenerationStore.incrementalCache?.requestProtocol || 'https'\n    const fetchUrl"),
  ("server/lib/start-server.ts", "      process.env.PORT = port + ''\n", "      process.env.PORT = port + ''\n      process.env.__NEXT_PRIVATE_HOST = `${actualHostname}:${port}`\n")],
 "CVE-2024-46982": [  # bd164d53af
  ("server/base-server.ts", """          revalidate:
            result.revalidate !== undefined
              ? result.revalidate
              : /* default to minimum revalidate (this should be an invariant) */ 1,
""", "          revalidate: result.revalidate,\n"),
  ("server/render.tsx", "      canAccessRes = false\n    } catch (serverSidePropsError", "      canAccessRes = false\n      metadata.revalidate = 0\n    } catch (serverSidePropsError")],
 "CVE-2024-47831": [  # d11cbc9ff0
  ("server/image-optimizer.ts", "    let isAbsolute: boolean\n\n", """    const decodedPathname = decodeURIComponent(
      new URL(url, 'http://n').pathname
    )
    if (/\\/_next\\/image($|\\/)/.test(decodedPathname)) {
      return { errorMessage: '"url" parameter cannot be recursive' }
    }

    let isAbsolute: boolean

""")],
 "CVE-2024-51479": [  # 1c8234eb20
  ("server/lib/router-utils/resolve-routes.ts", "    const checkLocaleApi = ", """    if (!config.i18n) {
      delete parsedUrl.query.__nextLocale
      delete parsedUrl.query.__nextDefaultLocale
      delete parsedUrl.query.__nextInferredLocaleFromDefault
    }

    const checkLocaleApi = """),
  ("server/base-server.ts", "      // This should be done before any normalization of the pathname happens as\n", """      if (!this.nextConfig.i18n) {
        delete parsedUrl.query.__nextLocale
        delete parsedUrl.query.__nextDefaultLocale
        delete parsedUrl.query.__nextInferredLocaleFromDefault
      }

      // This should be done before any normalization of the pathname happens as
""")],
 "CVE-2025-57752": [("server/image-optimizer.ts", "        headers: _req.headers,\n", "")],  # 6b12c60c61
 "CVE-2025-57822": [  # 9c9aaed5bb
  ("server/lib/router-utils/resolve-routes.ts", "              const value = middlewareHeaders['location'] as string\n", """              const value = middlewareHeaders['location'] as string
              if (!allowedStatusCodes.has(middlewareRes.status)) {
                resHeaders['location'] = value
                return {
                  parsedUrl,
                  resHeaders,
                  finished: true,
                  bodyStream,
                  statusCode: middlewareRes.status,
                }
              }
"""),
  ("server/lib/router-utils/resolve-routes.ts", "import { getRedirectStatus } from '../../../lib/redirect-status'", "import {\n  getRedirectStatus,\n  allowedStatusCodes,\n} from '../../../lib/redirect-status'")],
}
os.makedirs(out, exist_ok=True)
for cve, edits in F.items():
  d = os.path.join(work, cve); shutil.rmtree(d, ignore_errors=True); shutil.copytree(src, d, ignore=shutil.ignore_patterns("compiled"))
  for f, a, b in edits:
    p = os.path.join(d, f); s = open(p).read(); assert s.count(a) == 1, (cve, f, s.count(a), a[:60]); open(p, "w").write(s.replace(a, b))
  files = sorted({f for f, _, _ in edits}); text = ""
  for f in files:
    r = subprocess.run(["diff", "-u", "--label", "a/" + f, "--label", "b/" + f, os.path.join(src, f), os.path.join(d, f)], capture_output=True, text=True).stdout
    text += r
  open(os.path.join(out, cve + ".patch"), "w").write(text)
