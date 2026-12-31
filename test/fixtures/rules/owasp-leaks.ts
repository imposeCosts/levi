// Examples for rules/owasp-leaks.yaml. Unsafe on purpose; nothing runs this file.
function login(password: string, user: User, usage: Usage) {
  // ruleid: levi.js.secret-in-log
  console.log("login", password);
  // ruleid: levi.js.secret-in-log
  logger.info({ apiKey: user.apiKey });
  // ruleid: levi.js.secret-in-log
  console.log(`token: ${user.accessToken}`);
  // ruleid: levi.js.secret-in-log
  logger.debug(process.env.CLIENT_SECRET);
  // ok: levi.js.secret-in-log
  console.log("wrong password");
  // ok: levi.js.secret-in-log
  console.log("tokens used", usage.tokenCount);
  // ok: levi.js.secret-in-log
  logger.info("login", user.id);
  // ok: levi.js.secret-in-log
  console.log(Boolean(password));
}

app.use((err, req, res, next) => {
  // ruleid: levi.js.stack-to-visitor
  res.status(500).send(err.stack);
  // ruleid: levi.js.stack-to-visitor
  res.status(500).json({ message: "Failed", stack: err.stack });
  // ok: levi.js.stack-to-visitor
  res.status(500).json({ message: "Failed" });
  // ok: levi.js.stack-to-visitor
  res.json({ message: "Failed", stack: production ? undefined : err.stack });
  // ok: levi.js.stack-to-visitor
  logger.error(err.stack);
  if (process.env.NODE_ENV === "development") {
    // ok: levi.js.stack-to-visitor
    res.send(err.stack);
  }
});

// ruleid: levi.js.token-in-local-storage
localStorage.setItem("token", token);
// ruleid: levi.js.token-in-local-storage
sessionStorage.setItem("access_token", data.token);
// ok: levi.js.token-in-local-storage
localStorage.setItem("theme", "dark");
// ok: levi.js.token-in-local-storage
localStorage.setItem("push_device_token", id);
// ok: levi.js.token-in-local-storage
localStorage.removeItem("token");

// ruleid: levi.js.secret-in-code
const made = jwt.sign({ id }, "my-secret", { expiresIn: "1h" });
// ruleid: levi.js.secret-in-code
app.use(session({ secret: "keyboard cat", resave: false }));
// ok: levi.js.secret-in-code
const good = jwt.sign({ id }, process.env.JWT_SECRET);
// ok: levi.js.secret-in-code
app.use(session({ secret: config.sessionSecret }));
