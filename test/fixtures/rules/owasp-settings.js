// Examples for rules/owasp-settings.yaml. Unsafe on purpose; nothing runs this file.
// ruleid: levi.js.cors-any-origin
app.use(cors({ origin: true, credentials: true }));
// ruleid: levi.js.cors-any-origin
app.enableCors({ credentials: true, methods: ["GET"], origin: (origin, cb) => cb(null, true) });
// ruleid: levi.js.cors-any-origin
app.use(cors({ origin: (origin) => origin, credentials: true }));
// ruleid: levi.js.cors-any-origin
app.use(cors({ origin: "*", credentials: true }));
// ok: levi.js.cors-any-origin
app.use(cors());
// ok: levi.js.cors-any-origin
app.use(cors({ origin: "https://app.example.com", credentials: true }));
// ok: levi.js.cors-any-origin
app.use(cors({ origin: true }));
// ok: levi.js.cors-any-origin
app.use(cors({ origin: (origin, cb) => cb(null, ALLOWED.has(origin)), credentials: true }));

app.use((req, res, next) => {
  // ruleid: levi.js.cors-origin-copied
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  res.setHeader("Access-Control-Allow-Credentials", "true");
  next();
});

app.use(function (req, res, next) {
  const origin = req.get("Origin");
  res.header("Access-Control-Allow-Credentials", true);
  // ruleid: levi.js.cors-origin-copied
  res.header("Access-Control-Allow-Origin", origin || "*");
  next();
});

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (ALLOWED.includes(origin)) {
    // ok: levi.js.cors-origin-copied
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
  }
  next();
});

// Without cookies, it gives away nothing more than "*".
app.use((req, res, next) => {
  // ok: levi.js.cors-origin-copied
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  next();
});

function login(req, res) {
  // ruleid: levi.js.login-cookie-flags
  res.cookie("session", id);
  // ruleid: levi.js.login-cookie-flags
  res.cookie("access_token", token, { maxAge: 3600 });
  // ruleid: levi.js.login-cookie-flags
  res.cookie("authToken", token, { httpOnly: false, secure: true });
  // ruleid: levi.js.login-cookie-flags
  res.cookie("sid", id, { httpOnly: true });
  // ruleid: levi.js.login-cookie-flags
  cookies().set("session", id, { path: "/" });
  // ruleid: levi.js.login-cookie-flags
  Cookies.set("token", token);
  // ruleid: levi.js.login-cookie-flags
  setCookie(c, "session", id);
  // ok: levi.js.login-cookie-flags
  res.cookie("session", id, { httpOnly: true, secure: true, sameSite: "lax" });
  // ok: levi.js.login-cookie-flags
  res.cookie("session", id, { httpOnly: true, secure: process.env.NODE_ENV === "production" });
  // ok: levi.js.login-cookie-flags
  res.cookie("session", id, cookieOptions);
  // ok: levi.js.login-cookie-flags
  res.cookie("session", id, { ...cookieOptions, maxAge: 1 });
  // ok: levi.js.login-cookie-flags
  res.cookie("theme", "dark");
  // Scripts must be able to read this one.
  // ok: levi.js.login-cookie-flags
  res.cookie("csrfToken", csrf);
  // Signing out.
  // ok: levi.js.login-cookie-flags
  res.cookie("session", "", { maxAge: 0 });
  // Koa sets httpOnly, and secure on HTTPS, by itself.
  // ok: levi.js.login-cookie-flags
  ctx.cookies.set("accessToken", token, { sameSite: "lax" });
  // ruleid: levi.js.login-cookie-flags
  ctx.cookies.set("accessToken", token, { httpOnly: false });
  // Another function of the same name.
  // ok: levi.js.login-cookie-flags
  setCookie("teams", JSON.stringify(sessions), { path: "/" });
  // Not a cookie.
  // ok: levi.js.login-cookie-flags
  store.set("session", id);
}

// ruleid: levi.js.tls-check-off
const agent = new https.Agent({ rejectUnauthorized: false });
// ruleid: levi.js.tls-check-off
const pool = new Pool({ connectionString, ssl: { rejectUnauthorized: false } });
// ruleid: levi.js.tls-check-off
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
// ok: levi.js.tls-check-off
const checked = new https.Agent({ rejectUnauthorized: true, ca });
// ok: levi.js.tls-check-off
const withCa = new Pool({ connectionString, ssl: { ca } });

// ruleid: levi.js.old-tls-version
https.createServer({ key, cert, minVersion: "TLSv1.1" });
// ruleid: levi.js.old-tls-version
tls.DEFAULT_MIN_VERSION = "TLSv1";
// ruleid: levi.js.old-tls-version
https.request({ host, secureProtocol: "TLSv1_method" });
// ok: levi.js.old-tls-version
https.createServer({ key, cert, minVersion: "TLSv1.2" });
// ok: levi.js.old-tls-version
https.request({ host, secureProtocol: "TLSv1_2_method" });
