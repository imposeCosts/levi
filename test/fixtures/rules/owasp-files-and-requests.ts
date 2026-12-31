// Examples for rules/owasp-files-and-requests.yaml. Vulnerable on purpose; nothing runs this file.
app.get("/file", async (req, res) => {
  // ruleid: levi.js.path-traversal
  fs.readFileSync("./docs/" + req.query.name);
  const file = path.join(ROOT, req.params.file);
  // ruleid: levi.js.path-traversal
  await fs.promises.readFile(file);
  // ruleid: levi.js.path-traversal
  res.sendFile(path.join(ROOT, req.query.name));
  // ruleid: levi.js.path-traversal
  res.download(req.query.name);
  // ok: levi.js.path-traversal
  res.sendFile(req.query.name, { root: ROOT });
  // ok: levi.js.path-traversal
  fs.readFileSync(path.join(ROOT, path.basename(req.query.name)));
  // ok: levi.js.path-traversal
  fs.writeFileSync("./out.json", req.body.text);
  const user = sessions.get(req.cookies.token);
  // ok: levi.js.path-traversal
  fs.writeFileSync(`uploads/${user.id}.png`, image);
  const full = path.resolve(ROOT, req.query.name);
  if (!full.startsWith(ROOT + path.sep)) return res.sendStatus(400);
  // ok: levi.js.path-traversal
  fs.createReadStream(full).pipe(res);
});

export const download = async ({ params, query }: Request, res: Response) => {
  // ruleid: levi.js.path-traversal
  res.sendFile(path.resolve("ftp/", params.file));
  // ruleid: levi.js.open-redirect
  res.redirect(query.to);
};

app.get("/proxy", async (req, res) => {
  // ruleid: levi.js.ssrf
  await fetch(req.query.url);
  const { target } = req.body;
  // ruleid: levi.js.ssrf
  await axios.get(target, { timeout: 5 });
  // ruleid: levi.js.ssrf
  await axios({ method: "get", url: req.body.url });
  // ruleid: levi.js.ssrf
  await fetch(`https://${req.query.host}/status`);
  // ruleid: levi.js.ssrf
  await got("https://" + req.query.host);
  // ok: levi.js.ssrf
  await fetch(`https://api.example.com/users/${req.params.id}`);
  // ok: levi.js.ssrf
  await fetch("https://api.example.com/users/" + req.params.id + "/posts");
  // ok: levi.js.ssrf
  await fetch(`${API_URL}/users/${req.params.id}`);
  // ok: levi.js.ssrf
  await fetch(`${process.env.API}/users/${req.params.id}`);
  // ok: levi.js.ssrf
  await fetch("https://api.example.com", { method: "POST", body: JSON.stringify(req.body) });
});

// A relay to one fixed server.
function relay(req, res) {
  // ok: levi.js.ssrf
  http.request({ host: upstream.hostname, port: 80, path: req.url, headers: { ...req.headers } }, res);
  // ruleid: levi.js.ssrf
  http.request({ hostname: req.query.host, path: "/" }, res);
}

export async function GET(req) {
  const { searchParams } = new URL(req.url);
  // ruleid: levi.js.ssrf
  return fetch(searchParams.get("url"));
}

app.get("/checked", async (req, res) => {
  const url = new URL(req.query.url);
  if (!ALLOWED.has(url.hostname)) return res.sendStatus(400);
  // ok: levi.js.ssrf
  await fetch(url);
});

app.get("/checked-inside", async (req, res) => {
  const raw = req.query.url;
  const parsed = new URL(raw);
  if (allowedHosts.includes(parsed.host)) {
    // ok: levi.js.ssrf
    await fetch(raw);
  }
});

app.get("/go", (req, res) => {
  // ruleid: levi.js.open-redirect
  res.redirect(req.query.next);
  // ruleid: levi.js.open-redirect
  res.redirect(302, req.query.next || "/");
  // ruleid: levi.js.open-redirect
  res.redirect("/" + req.query.next);
  // ok: levi.js.open-redirect
  res.redirect("/users/" + req.params.id);
  // ok: levi.js.open-redirect
  res.redirect(`/users/${req.params.id}`);
  // ok: levi.js.open-redirect
  res.redirect(`https://app.example.com/?q=${req.query.q}`);
});

app.get("/go-listed", (req, res) => {
  const next = req.query.next;
  if (!PAGES.includes(next)) return res.redirect("/");
  // ok: levi.js.open-redirect
  res.redirect(next);
});

app.get("/go-checked", async (req, res) => {
  const next = req.query.next;
  if (!isAllowedRedirect(next)) return res.sendStatus(400);
  // ok: levi.js.open-redirect
  res.redirect(next);
  const share = await Share.findByPk(req.query.id);
  // ok: levi.js.open-redirect
  res.redirect(share.url);
});

app.get("/go-function", (req, res) => {
  // ok: levi.js.open-redirect
  res.redirect(loginPage(req.query.client));
  // Not found: the rule stops at functions that it does not know.
  // todoruleid: levi.js.open-redirect
  res.redirect(decodeURIComponent(req.query.next));
  // ruleid: levi.js.open-redirect
  res.redirect(new URL(req.query.next));
});

app.get("/go-long-check", (req, res) => {
  const next = req.query.next;
  if (next && isAllowedRedirect(next)) {
    // ok: levi.js.open-redirect
    return res.redirect(next);
  }
  // ruleid: levi.js.open-redirect
  return res.redirect(req.query.other);
});

export function middleware(request) {
  if (!request.cookies.get("session")) {
    // ok: levi.js.open-redirect
    return NextResponse.redirect(new URL("/login", request.url));
  }
  // ruleid: levi.js.open-redirect
  return NextResponse.redirect(request.nextUrl.searchParams.get("next"));
}
