// Logging in and out, which every fix must keep working.
const assert = require("node:assert/strict");
const { promisify } = require("node:util");
const SessionManager = require("../lib/sessionmanager.js");
const { request } = require("./session.js");

(async () => {
  const sm = new SessionManager((user, req, cb) => (user.bad ? cb(new Error("cannot serialize")) : cb(null, user.id)));
  const logIn = promisify(sm.logIn.bind(sm));
  const req = request();
  await logIn(req, { id: "u1" });
  assert.equal(req.session.passport.user, "u1");
  await new Promise((r) => sm.logOut(req, r));
  assert.equal(req.session?.passport?.user, undefined);
  await assert.rejects(logIn(request(), { bad: true }), /cannot serialize/);
  const named = new SessionManager({ key: "other" }, (user, r, cb) => cb(null, user.id));
  const b = request();
  await promisify(named.logIn.bind(named))(b, { id: "u2" });
  assert.equal(b.session.other.user, "u2");
  console.log("regression ok");
})().catch((e) => { console.error(e); process.exit(1); });
