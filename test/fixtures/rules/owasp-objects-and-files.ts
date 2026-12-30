// Examples for rules/owasp-objects-and-files.yaml. Unsafe on purpose; nothing runs this file.
import * as serialize from "node-serialize";
import fileUpload from "express-fileupload";

// ruleid: levi.js.unsafe-deserialization
serialize.unserialize(text);
// ok: levi.js.unsafe-deserialization
JSON.parse(text);
// ok: levi.js.unsafe-deserialization
serialize.serialize(value);

// ruleid: levi.js.xxe
libxmljs.parseXml(text, { noent: true });
// ruleid: levi.js.xxe
libxml.parseXmlAsync(text, { replaceEntities: true, nonet: true });
// ok: levi.js.xxe
libxmljs.parseXml(text, { noent: false });
// ok: levi.js.xxe
libxmljs.parseXml(text);

app.post("/settings", (req, res) => {
  // ruleid: levi.js.prototype-pollution
  settings[req.body.section][req.body.key] = req.body.value;
  const { path: where, value } = req.body;
  // ruleid: levi.js.prototype-pollution
  _.set(settings, where, value);
  // ok: levi.js.prototype-pollution
  settings.theme[mode] = req.body.value;
  // ok: levi.js.prototype-pollution
  _.set(settings, "theme.dark", req.body.value);
  // ok: levi.js.prototype-pollution
  board[Number(req.body.x)][Number(req.body.y)] = 1;
  if (!SECTIONS.includes(where)) return res.sendStatus(400);
  // ok: levi.js.prototype-pollution
  _.set(settings, where, value);
});

app.post("/users", async (req, res) => {
  // ruleid: levi.js.mass-assignment
  await prisma.user.create({ data: req.body });
  // ruleid: levi.js.mass-assignment
  await prisma.user.update({ where: { id }, data: { ...req.body } });
  // ruleid: levi.js.mass-assignment
  await User.create(req.body);
  const body = req.body;
  // ruleid: levi.js.mass-assignment
  await User.findByIdAndUpdate(id, { $set: body });
  // ruleid: levi.js.mass-assignment
  await db.insert(users).values(body);
  // ruleid: levi.js.mass-assignment
  Object.assign(user, req.body);
  // ruleid: levi.js.mass-assignment
  const made = new User(req.body);
  await made.save();
  // ok: levi.js.mass-assignment
  await prisma.user.create({ data: { name: req.body.name } });
  const { name, email } = req.body;
  // ok: levi.js.mass-assignment
  await User.create({ name, email });
  const input = CreateUser.parse(req.body);
  // ok: levi.js.mass-assignment
  await prisma.user.create({ data: input });
  // ok: levi.js.mass-assignment
  await User.create(_.pick(req.body, ["name"]));
  // ok: levi.js.mass-assignment
  await stripe.customers.create(params);
});

const storage = multer.diskStorage({
  destination: "uploads",
  // ruleid: levi.js.upload-file-name
  filename: (req, file, cb) => cb(null, file.originalname),
});
const older = multer.diskStorage({
  filename: function (req, file, cb) {
    // ruleid: levi.js.upload-file-name
    cb(null, Date.now() + "-" + file.originalname);
  },
});
const better = multer.diskStorage({
  filename: (req, file, cb) => {
    // ok: levi.js.upload-file-name
    cb(null, randomUUID() + path.extname(file.originalname));
    // ok: levi.js.upload-file-name
    cb(null, sanitizeFilename(file.originalname));
  },
});

export async function POST(req: Request) {
  const form = await req.formData();
  const file = form.get("file") as File;
  // ruleid: levi.js.upload-file-name
  await writeFile(path.join("uploads", file.name), data);
  // ok: levi.js.upload-file-name
  await writeFile(path.join("uploads", randomUUID()), data);
}

// ruleid: levi.js.upload-no-size-limit
const upload = multer({ dest: "uploads/" });
// ruleid: levi.js.upload-no-size-limit
app.use(fileUpload());
// ok: levi.js.upload-no-size-limit
const limited = multer({ storage, limits: { fileSize: 5_000_000 } });
// ok: levi.js.upload-no-size-limit
const configured = multer(options);
// ok: levi.js.upload-no-size-limit
app.use(fileUpload({ limits: { fileSize: 5_000_000 } }));
