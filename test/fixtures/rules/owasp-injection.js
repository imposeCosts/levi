// Examples for rules/owasp-injection.yaml. Vulnerable on purpose; nothing runs this file.
app.post("/login", async (req, res) => {
  // ruleid: levi.js.nosql-query-object
  await User.findOne({ email: req.body.email, password: req.body.password });
  const { email } = req.body;
  // ruleid: levi.js.nosql-query-object
  await db.collection("users").deleteMany({ email });
  // ruleid: levi.js.nosql-query-object
  await User.find(req.query);
  // ok: levi.js.nosql-query-object
  await User.findOne({ email: String(req.body.email) });
  // ok: levi.js.nosql-query-object
  await User.findOne({ email: { $eq: req.body.email } });
  const safe = LoginSchema.parse(req.body);
  // ok: levi.js.nosql-query-object
  await User.findOne({ email: safe.email });
  // A path parameter is always text.
  // ok: levi.js.nosql-query-object
  await User.findOne({ slug: req.params.slug });
  // Sequelize: SQL, not MongoDB.
  // ok: levi.js.nosql-query-object
  await User.findOne({ where: { email: req.body.email } });
  // An array, not a database.
  // ok: levi.js.nosql-query-object
  const one = users.find((u) => u.id === req.body.id);
  // ok: levi.js.nosql-query-object
  await User.updateOne({ _id: session.userId }, { name: req.body.name });
});

app.get("/search", async (req, res) => {
  // ruleid: levi.js.nosql-where-code
  await Item.find({ $where: `this.owner == '${req.query.owner}'` });
  // ruleid: levi.js.nosql-where-code
  Item.find().$where("this.a == " + req.params.a);
  // ok: levi.js.nosql-where-code
  await Item.find({ $where: "this.a == this.b" });
  // ok: levi.js.nosql-where-code
  await Item.find({ $where: `this.a == ${Number(req.query.a)}` });
});

router.get("/people", (ctx) => {
  const name = ctx.query.name;
  // ruleid: levi.js.ldap-injection
  client.search("ou=people,dc=example", { filter: `(cn=${name})`, scope: "sub" }, cb);
  const filter = "(uid=" + ctx.query.uid + ")";
  // ruleid: levi.js.ldap-injection
  client.search("ou=people,dc=example", { filter }, cb);
  // ruleid: levi.js.ldap-injection
  client.search(`ou=${ctx.params.unit},dc=example`, { filter: "(cn=*)" }, cb);
  // ok: levi.js.ldap-injection
  client.search("ou=people,dc=example", { filter: new EqualityFilter({ attribute: "cn", value: name }) }, cb);
  // ok: levi.js.ldap-injection
  client.search("ou=people,dc=example", { filter: `(cn=${escapeFilter(name)})` }, cb);
  // A search index, not LDAP.
  // ok: levi.js.ldap-injection
  index.search(name, { limit: 5 });
});

app.get("/xml", (req, res) => {
  // ruleid: levi.js.xpath-injection
  xpath.select(`//user[@name='${req.query.name}']`, doc);
  const q = "//user[@id=" + req.params.id + "]";
  // ruleid: levi.js.xpath-injection
  xpath.parse(q);
  // ok: levi.js.xpath-injection
  xpath.parse("//user[@name=$name]").select({ node: doc, variables: { name: req.query.name } });
  // ok: levi.js.xpath-injection
  xpath.select(`//user[${Number(req.query.n)}]`, doc);
});

fastify.post("/preview", async (request, reply) => {
  // ruleid: levi.js.template-injection
  ejs.render(request.body.template, { user });
  // ruleid: levi.js.template-injection
  Handlebars.compile(`Hello ${request.query.name}`);
  // ruleid: levi.js.template-injection
  nunjucks.renderString("Hi " + request.body.name);
  // ok: levi.js.template-injection
  ejs.render("Hello <%= name %>", { name: request.query.name });
  // ok: levi.js.template-injection
  Handlebars.compile(source)({ name: request.body.name });
});
