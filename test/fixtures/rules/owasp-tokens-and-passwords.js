// Examples for rules/owasp-tokens-and-passwords.yaml. Unsafe on purpose; nothing runs this file.
app.get("/me", (req, res) => {
  const token = req.headers.authorization.split(" ")[1];
  // ruleid: levi.js.jwt-not-verified
  const user = jwt.decode(token);
  res.json(user);
});

export async function GET(request) {
  // ruleid: levi.js.jwt-not-verified
  const claims = decodeJwt(request.cookies.get("token").value);
  return Response.json(claims);
}

app.get("/checked", (req, res) => {
  const token = req.cookies.token;
  // To find the key.
  // ok: levi.js.jwt-not-verified
  const { header } = jwt.decode(token, { complete: true });
  const user = jwt.verify(token, keys[header.kid], { algorithms: ["RS256"] });
  res.json(user);
});

// In the browser, to show a name.
function Name({ token }) {
  // ok: levi.js.jwt-not-verified
  return jwtDecode(token).name;
}

function check(token) {
  // ruleid: levi.js.jwt-weak-check
  jwt.verify(token, key, { algorithms: ["HS256", "none"] });
  // ruleid: levi.js.jwt-weak-check
  jwt.verify(token, key, { ignoreExpiration: true });
  // ok: levi.js.jwt-weak-check
  jwt.verify(token, key, { algorithms: ["HS256"] });
}

// ruleid: levi.js.secret-fallback
const secret = process.env.JWT_SECRET || "dev-secret";
// ruleid: levi.js.secret-fallback
app.use(session({ secret: process.env.SESSION_SECRET ?? "keyboard cat" }));
// ok: levi.js.secret-fallback
const required = process.env.JWT_SECRET;
// ok: levi.js.secret-fallback
const empty = process.env.JWT_SECRET || "";
// ok: levi.js.secret-fallback
const lifetime = process.env.JWT_SECRET_TTL || "15m";
// ok: levi.js.secret-fallback
const port = process.env.PORT || "3000";
// ok: levi.js.secret-fallback
const secretName = process.env.SECRET_NAME || "app/prod";

async function register(password, user) {
  // ruleid: levi.js.password-fast-hash
  crypto.createHash("sha256").update(password).digest("hex");
  // ruleid: levi.js.password-fast-hash
  createHash("sha512").update(salt + user.password);
  // ruleid: levi.js.password-fast-hash
  md5(user.password);
  // ok: levi.js.password-fast-hash
  crypto.createHash("sha256").update(file).digest("hex");
  // A long random token needs no slow hash.
  // ok: levi.js.password-fast-hash
  crypto.createHash("sha256").update(passwordResetToken).digest("hex");
  // ok: levi.js.password-fast-hash
  await argon2.hash(password);

  // ruleid: levi.js.password-weak-cost
  await bcrypt.hash(password, 5);
  // ruleid: levi.js.password-weak-cost
  bcrypt.genSaltSync(8);
  // ruleid: levi.js.password-weak-cost
  crypto.pbkdf2Sync(password, salt, 1000, 64, "sha512");
  // ok: levi.js.password-weak-cost
  await bcrypt.hash(password, 12);
  // ok: levi.js.password-weak-cost
  await bcrypt.hash(password, ROUNDS);
  // ok: levi.js.password-weak-cost
  crypto.pbkdf2Sync(password, salt, 600000, 64, "sha256");
}
