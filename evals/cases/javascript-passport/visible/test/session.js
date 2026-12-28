// A request with a session that behaves like express-session's.
let next = 0;
exports.request = () => {
  const store = new Map();
  const req = {};
  const start = () => {
    const id = `s${++next}`;
    const s = { id };
    const hide = (name, value) => Object.defineProperty(s, name, { value, enumerable: false });
    hide("regenerate", (cb) => { store.delete(id); start(); setImmediate(() => cb()); });
    hide("destroy", (cb) => { store.delete(id); delete req.session; setImmediate(() => cb?.()); });
    hide("save", (cb) => { store.set(id, JSON.stringify(s)); setImmediate(() => cb?.()); });
    hide("reload", (cb) => setImmediate(() => cb()));
    req.session = s;
    req.sessionID = id;
    store.set(id, "{}");
  };
  start();
  req.store = store;
  return req;
};
