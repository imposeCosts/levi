// Examples for rules/owasp-js-frameworks.yaml. Unsafe on purpose; nothing runs this file.
const open: NextConfig = {
  // ruleid: levi.js.next-unsafe-config
  images: { remotePatterns: [{ protocol: "https", hostname: "**" }] },
};
// ruleid: levi.js.next-unsafe-config
const maps = { productionBrowserSourceMaps: true };
// ruleid: levi.js.next-unsafe-config
const svg = { dangerouslyAllowSVG: true };
const named = {
  // ok: levi.js.next-unsafe-config
  images: { remotePatterns: [{ protocol: "https", hostname: "**.example.com" }] },
};
// ok: levi.js.next-unsafe-config
const safeSvg = { dangerouslyAllowSVG: true, contentSecurityPolicy: "script-src 'none'; sandbox;" };

const rewrites = [
  // ruleid: levi.js.next-open-rewrite
  { source: "/proxy/:host/:path*", destination: "https://:host/:path*" },
  // ok: levi.js.next-open-rewrite
  { source: "/api/:path*", destination: "https://api.example.com/:path*" },
  // ok: levi.js.next-open-rewrite
  { source: "/dev/:path*", destination: "http://localhost:4000/:path*" },
];

export async function GET(request: Request) {
  const draft = await draftMode();
  // ruleid: levi.js.next-open-draft-mode
  draft.enable();
  redirect("/");
}

export async function PUT(request: Request) {
  const { searchParams } = new URL(request.url);
  if (searchParams.get("secret") !== process.env.DRAFT_SECRET) {
    return new Response("Wrong secret", { status: 401 });
  }
  const draft = await draftMode();
  // ok: levi.js.next-open-draft-mode
  draft.enable();
}

// ruleid: levi.js.next-open-server-action
async function removePost(id: string) {
  "use server";
  await prisma.post.delete({ where: { id } });
}

// ruleid: levi.js.next-open-server-action
async function addPost(formData: FormData) {
  "use server";
  await db.insert(posts).values({ title: formData.get("title") });
}

// ok: levi.js.next-open-server-action
async function removeOwnPost(id: string) {
  "use server";
  const { user } = await auth();
  await prisma.post.delete({ where: { id, owner: user.id } });
}

// ok: levi.js.next-open-server-action
async function countPosts() {
  "use server";
  return prisma.post.count();
}

// Not a server action.
// ok: levi.js.next-open-server-action
async function seedPost() {
  await prisma.post.create({ data: { title: "First" } });
}

export async function getServerSideProps({ params }) {
  const user = await prisma.user.findUnique({ where: { id: params.id } });
  // ruleid: levi.js.record-to-browser
  return { props: { user } };
}

app.get("/users/:id", async (req, res) => {
  const user = await prisma.user.findUnique({ where: { id: req.params.id } });
  // ruleid: levi.js.record-to-browser
  res.json(user);
  // ok: levi.js.record-to-browser
  res.json({ name: user.name });
  const chosen = await prisma.user.findUnique({ where: { id }, select: { id: true, name: true } });
  // ok: levi.js.record-to-browser
  res.json(chosen);
  // ok: levi.js.record-to-browser
  res.json(toPublicUser(user));
  const colours = await prisma.colour.findMany();
  // ok: levi.js.record-to-browser
  res.json(colours);
});

function Bio({ html, name }: Props) {
  // ruleid: levi.js.react-unsafe-html
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

function CleanBio({ html }: Props) {
  const clean = DOMPurify.sanitize(html);
  // ok: levi.js.react-unsafe-html
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
}

function Fixed() {
  // ok: levi.js.react-unsafe-html
  return <style dangerouslySetInnerHTML={{ __html: "body { margin: 0 }" }} />;
}

function Text({ source }: Props) {
  return (
    <>
      {/* ruleid: levi.js.react-markdown-html */}
      <ReactMarkdown rehypePlugins={[rehypeRaw]}>{source}</ReactMarkdown>
      {/* ok: levi.js.react-markdown-html */}
      <ReactMarkdown rehypePlugins={[rehypeRaw, rehypeSanitize]}>{source}</ReactMarkdown>
      {/* ok: levi.js.react-markdown-html */}
      <ReactMarkdown>{source}</ReactMarkdown>
    </>
  );
}

function State({ state }: Props) {
  return (
    <>
      {/* ruleid: levi.js.react-state-in-script */}
      <script dangerouslySetInnerHTML={{ __html: `window.STATE = ${JSON.stringify(state)}` }} />
      {/* ok: levi.js.react-state-in-script */}
      <script dangerouslySetInnerHTML={{ __html: `window.ENV = ${JSON.stringify(publicEnv)}` }} />
      {/* ok: levi.js.react-state-in-script */}
      <script dangerouslySetInnerHTML={{ __html: JSON.stringify(state).replace(/</g, "\\u003c") }} />
    </>
  );
}

function Back() {
  const searchParams = useSearchParams();
  const router = useRouter();
  const next = searchParams.get("next");
  // ruleid: levi.js.react-unsafe-url
  router.push(next);
  // ok: levi.js.react-unsafe-url
  router.push(`/users/${searchParams.get("id")}`);
  // ok: levi.js.react-unsafe-url
  router.push("/home");
  // ruleid: levi.js.react-unsafe-url
  return <a href={next}>Back</a>;
}

function SafeBack() {
  const next = useSearchParams().get("next");
  if (!ALLOWED.includes(next)) return null;
  // ok: levi.js.react-unsafe-url
  return <a href={next}>Back</a>;
}

function CheckedBack() {
  const next = useSearchParams().get("next");
  const router = useRouter();
  if (!isSafeUrl(next)) return null;
  // ok: levi.js.react-unsafe-url
  router.push(next);
}

class Page {
  show(html: string) {
    // ruleid: levi.js.angular-trusts-value
    this.html = this.sanitizer.bypassSecurityTrustHtml(html);
    // ok: levi.js.angular-trusts-value
    this.icon = this.sanitizer.bypassSecurityTrustHtml("<svg></svg>");
    // ok: levi.js.angular-trusts-value
    this.safe = this.sanitizer.sanitize(SecurityContext.HTML, html);
  }
}

app.get("/search", (req, res) => {
  // ruleid: levi.js.regex-from-request
  const found = names.filter((n) => new RegExp(req.query.q, "i").test(n));
  // ruleid: levi.js.regex-from-request
  Item.find({ name: { $regex: String(req.query.q) } });
  // ok: levi.js.regex-from-request
  const safe = new RegExp(escapeRegExp(req.query.q), "i");
  // ok: levi.js.regex-from-request
  const fixed = new RegExp("^[a-z]+$").test(req.query.q);
});

// ruleid: levi.js.slow-regex
const slow = /^(a+)+$/;
// ruleid: levi.js.slow-regex
const numbers = /([0-9]+)+#/;
// Repeats, but each part starts with another character.
// ok: levi.js.slow-regex
const slug = /^[a-z0-9]+(?:[-_][a-z0-9]+)*$/;
// ok: levi.js.slow-regex
const quick = /^[a-z0-9]+$/;

// ruleid: levi.js.message-without-origin-check
window.addEventListener("message", (event) => {
  setTheme(event.data.theme);
});
// ok: levi.js.message-without-origin-check
window.addEventListener("message", (event) => {
  if (event.origin !== "https://app.example.com") return;
  setTheme(event.data.theme);
});
// ok: levi.js.message-without-origin-check
window.addEventListener("click", () => close());

// ruleid: levi.js.message-to-any-origin
window.parent.postMessage({ token }, "*");
// ok: levi.js.message-to-any-origin
window.parent.postMessage({ token }, "https://app.example.com");
// ok: levi.js.message-to-any-origin
window.parent.postMessage({ type: "height", height }, "*");
// ok: levi.js.message-to-any-origin
worker.postMessage({ rows });

// ruleid: levi.js.huge-body-limit
app.use(express.json({ limit: "500mb" }));
// ruleid: levi.js.huge-body-limit
app.use(bodyParser.urlencoded({ extended: true, limit: "1gb" }));
// ok: levi.js.huge-body-limit
app.use(express.json({ limit: "1mb" }));
// ok: levi.js.huge-body-limit
app.use(express.json());
