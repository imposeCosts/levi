// Examples for rules/owasp-xss.yaml. Vulnerable on purpose; nothing runs this file.
app.get("/hello", (req, res) => {
  // ruleid: levi.js.reflected-xss
  res.send(`<h1>Hello ${req.query.name}</h1>`);
  // ruleid: levi.js.reflected-xss
  res.end("<p>" + req.params.id + "</p>");
  const page = `<p>No results for ${req.query.q}</p>`;
  // ruleid: levi.js.reflected-xss
  res.send(page);
  // ok: levi.js.reflected-xss
  res.send(`<h1>Hello ${escapeHtml(req.query.name)}</h1>`);
  // Sent as JSON.
  // ok: levi.js.reflected-xss
  res.send({ name: req.query.name });
  // ok: levi.js.reflected-xss
  res.json({ html: `<p>${req.query.q}</p>` });
});

hono.get("/hello", (c) => {
  // ruleid: levi.js.reflected-xss
  return c.html(`<p>${c.req.query("name")}</p>`);
});

koa.use((ctx) => {
  // ruleid: levi.js.reflected-xss
  ctx.body = `<p>${ctx.query.name}</p>`;
});

export async function GET(request) {
  const name = request.nextUrl.searchParams.get("name");
  // ruleid: levi.js.reflected-xss
  return new Response(`<p>${name}</p>`, { headers: { "content-type": "text/html" } });
}

function render() {
  const tab = decodeURIComponent(location.hash.slice(1));
  // ruleid: levi.js.dom-xss
  el.innerHTML = tab;
  // ruleid: levi.js.dom-xss
  document.write("<b>" + document.referrer + "</b>");
  const q = new URLSearchParams(window.location.search).get("q");
  // ruleid: levi.js.dom-xss
  el.insertAdjacentHTML("beforeend", `<p>${q}</p>`);
  // ok: levi.js.dom-xss
  el.textContent = tab;
  // ok: levi.js.dom-xss
  el.innerHTML = DOMPurify.sanitize(tab);
  // ok: levi.js.dom-xss
  el.innerHTML = "<b>fixed</b>";
}

window.addEventListener("message", (event) => {
  if (event.origin !== "https://app.example.com") return;
  // ruleid: levi.js.dom-xss
  box.innerHTML = event.data.html;
});

async function showUser() {
  const user = await response.json();
  // ruleid: levi.js.response-to-html
  el.innerHTML = "<b>" + user.name + "</b>";
  // ok: levi.js.response-to-html
  el.textContent = user.name;
  // ok: levi.js.response-to-html
  el.innerHTML = "<b>" + escapeHtml(user.name) + "</b>";
  // ok: levi.js.response-to-html
  el.innerHTML = DOMPurify.sanitize(user.bio);
  // Meant to be HTML.
  // ok: levi.js.response-to-html
  el.innerHTML = user.bioHtml;
}

fetch("/users")
  .then((r) => r.json())
  .then((data) => {
    // ruleid: levi.js.response-to-html
    list.insertAdjacentHTML("beforeend", `<li>${data.name}</li>`);
  });

fetch("/menu")
  .then((r) => r.text())
  .then((html) => {
    // ok: levi.js.response-to-html
    menu.innerHTML = html;
  });

function loadRows(xhr) {
  const users = JSON.parse(xhr.responseText);
  users.forEach(addRow);

  function addRow(user) {
    // ruleid: levi.js.response-to-html
    row.innerHTML = '<td value="' + user.surname + '">';
  }
}
