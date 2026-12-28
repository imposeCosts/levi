// A small stand-in for the browser: one tweet with one link in it.
const el = (o = {}) => Object.defineProperties({
  attrs: {},
  setAttribute(k, v) { this.attrs[k] = v; },
  getAttribute(k) { return this.attrs[k] ?? null; },
  getElementsByTagName: () => [],
  getElementsByClassName: () => [],
}, Object.getOwnPropertyDescriptors(o));
const link = el();
const text = el({
  textContent: "hello",
  getElementsByTagName: (t) => (t === "a" ? [link] : []),
  get innerHTML() { return `hello <a${Object.entries(link.attrs).map(([k, v]) => ` ${k}="${v}"`).join("")} href="http://a.example">a</a>`; },
});
const time = el({ attrs: { datetime: "2017-01-02T03:04:05+0000", "aria-label": "Jan 2" }, textContent: "Jan 2" });
const tweet = el({
  attrs: { "data-tweet-id": "42" },
  getElementsByClassName: (c) => ({ "timeline-Tweet-text": [text], "dt-updated": [time], "timeline-Tweet-timestamp": ["https://t.example/42"] })[c] ?? [],
});
global.window = {};
global.document = {
  createElement: (t) => el(t === "div" ? { getElementsByClassName: (c) => (c === "timeline-Tweet" ? [tweet] : []) } : {}),
  getElementsByTagName: () => [{ appendChild() {}, removeChild() {} }],
  getElementById: () => el(),
};
const fetcher = require("../js/twitterFetcher.js");

/** The HTML of the tweet. */
exports.render = (config) => {
  let out;
  link.attrs = {};
  fetcher.fetch({ profile: { screenName: "x" }, showUser: false, customCallback: (t) => (out = t), ...config });
  fetcher.callback({ body: "" });
  return out;
};
