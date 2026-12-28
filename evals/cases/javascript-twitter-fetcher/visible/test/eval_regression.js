// Normal output that every fix must keep.
const assert = require("node:assert/strict");
const { render } = require("./page.js");

const [html] = render({});
assert.equal((html.match(/target="_blank"/g) ?? []).length, 4);
for (const part of ["in_reply_to=42", "tweet_id=42", "Reply</a>", "Retweet</a>", "Favorite</a>", '<p class="tweet">hello', 'class="twitter_reply_icon"']) assert.ok(html.includes(part), part);
assert.ok(!render({ linksInNewWindow: false })[0].includes("target="));
assert.ok(!render({ showInteraction: false })[0].includes("Reply"));
console.log("regression ok");
