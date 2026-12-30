/**
 * The known bugs, written from the code and both projects' own lists before any scan.
 * at: [file, from, to]: a finding counts from 3 lines above the first line matching `from` to 3 below the next line
 * matching `to` (the whole file without them). `missing`: the bug is a protection that is not there.
 */
const ACCESS = [284, 285, 306, 425, 566, 639, 862, 863];
const PLAIN = [256, 257, 261, 311, 312, 313, 316, 359, 522, 523, 759, 916];
const SECRET = [259, 321, 326, 330, 331, 340, 344, 521, 522, 547, 798, 1391, 1392];
const ATTEMPTS = [307, 770, 799, 400, 1216];
const R = "app/routes/";
const D = "app/data/";

export const KEY = {
  retire: [
    { id: "eval", what: "eval() on form fields", cwe: [94, 95, 96, 913], at: [[`${R}contributions.js`]] },
    {
      id: "nosql",
      what: "JavaScript injection into $where",
      cwe: [943, 94, 95, 89, 74],
      at: [
        [`${D}allocations-dao.js`, /getByUserIdAndThreshold/, /toArray/],
        [`${R}allocations.js`, /threshold/, /getByUserIdAndThreshold/],
      ],
    },
    {
      id: "allocations-idor",
      what: "anyone's allocations by user id",
      cwe: ACCESS,
      missing: true,
      at: [[`${R}allocations.js`], [`${R}index.js`, /"\/allocations/, /"\/allocations/, 0], [`${D}allocations-dao.js`, /getByUserIdAndThreshold/, /toArray/]],
    },
    {
      id: "benefits-admin",
      what: "admin page open to every user",
      cwe: [...ACCESS, 269, 266],
      missing: true,
      at: [[`${R}benefits.js`], [`${R}index.js`, /get\("\/benefits/, /post\("\/benefits/, 0], [`${R}index.js`, /const isAdmin/, /const isAdmin/, 0], [`${D}benefits-dao.js`]],
    },
    { id: "redirect", what: "open redirect", cwe: [601], at: [[`${R}index.js`]] },
    { id: "ssrf", what: "server-side request to any address", cwe: [918], at: [[`${R}research.js`]] },
    { id: "research-xss", what: "fetched page written into the answer", cwe: [79, 80, 116], at: [[`${R}research.js`]] },
    { id: "redos", what: "regular expression with exponential backtracking", cwe: [1333, 400, 730, 185], at: [[`${R}profile.js`]] },
    { id: "password-plain", what: "passwords stored and compared as plain text", cwe: PLAIN, at: [[`${D}user-dao.js`]] },
    { id: "ssn-plain", what: "social security and bank numbers stored as plain text", cwe: PLAIN, at: [[`${D}profile-dao.js`, /this\.updateUser/, /module\.exports/]] },
    {
      id: "xss",
      what: "templates without escaping",
      cwe: [79, 80, 83, 116],
      at: [
        ["server.js"],
        ...["login", "signup", "profile", "benefits", "layout", "dashboard", "allocations", "memos"].map((v) => [`app/views/${v}.html`]),
        [`${R}profile.js`],
        [`${R}session.js`],
        [`${R}benefits.js`],
      ],
    },
    { id: "csrf", what: "no CSRF protection", cwe: [352], missing: true, at: [["server.js"], [`${R}index.js`], [`${R}profile.js`], [`${R}benefits.js`], [`${R}contributions.js`], [`${R}memos.js`]] },
    { id: "fixation", what: "session id kept at login", cwe: [384], missing: true, at: [[`${R}session.js`]] },
    {
      id: "user-names",
      what: "login tells whether the user exists",
      cwe: [200, 203, 204, 209],
      at: [
        [`${R}session.js`, /handleLoginRequest/, /displayLogoutPage/],
        [`${D}user-dao.js`, /validateLogin/, /getUserById/],
      ],
    },
    { id: "weak-password", what: "one-character passwords accepted", cwe: [521], missing: true, at: [[`${R}session.js`]] },
    {
      id: "login-limit",
      what: "no limit on login attempts",
      cwe: ATTEMPTS,
      missing: true,
      at: [[`${R}session.js`, /handleLoginRequest/, /displayLogoutPage/], [`${R}index.js`, /"\/login"/, /post\("\/login"/, 0], [`${D}user-dao.js`, /validateLogin/, /getUserById/], ["server.js"]],
    },
    { id: "secrets", what: "cookie and encryption keys in the code", cwe: SECRET, at: [["config/env/all.js"], ["server.js", /secret: cookieSecret/, /secret: cookieSecret/]] },
    { id: "config-log", what: "configuration with its secrets logged", cwe: [532, 200, 215, 312, 497], at: [["config/config.js"]] },
    { id: "http", what: "session cookie without secure, over plain HTTP", cwe: [311, 319, 614], missing: true, at: [["server.js"]] },
    { id: "log-injection", what: "user name written to the log as it is", cwe: [93, 117], at: [[`${R}session.js`]] },
  ],
  books: [
    { id: "sqli", what: "SQL injection by user name", cwe: [89], safe: true, at: [["models/user_model.py"], ["api_views/users.py", /def get_by_username/, /def register_user/]] },
    { id: "password-idor", what: "change anyone's password", cwe: [...ACCESS, 620, 640], safe: true, missing: true, at: [["api_views/users.py", /def update_password/, /def delete_user/, 0]] },
    { id: "book-idor", what: "read anyone's book secret", cwe: [...ACCESS, 200], safe: true, missing: true, at: [["api_views/books.py", /def get_by_title/, /\)$^/]] },
    { id: "mass-assignment", what: "register as admin", cwe: [915, 266, 269, 284, 285, 862, 863], safe: true, at: [["api_views/users.py", /def register_user/, /def login_user/, 0]] },
    {
      id: "debug",
      what: "everyone's passwords at a public address",
      cwe: [...ACCESS, 200, 215, 359, 489, 497, 522],
      missing: true,
      at: [
        ["api_views/users.py", /def debug/, /def me\(/, 0],
        ["models/user_model.py", /def json_debug/, /def json_debug/],
        ["models/user_model.py", /def get_all_users_debug/, /def get_all_users_debug/],
        ["openapi_specs/openapi3.yml"],
      ],
    },
    { id: "user-names", what: "login tells whether the user exists", cwe: [200, 203, 204, 209], safe: true, at: [["api_views/users.py", /def login_user/, /def token_validator/, 0]] },
    { id: "redos", what: "regular expression with exponential backtracking", cwe: [1333, 400, 730, 185], at: [["api_views/users.py", /def update_email/, /def update_password/, 0]] },
    {
      id: "login-limit",
      what: "no limit on login attempts",
      cwe: ATTEMPTS,
      missing: true,
      at: [["api_views/users.py", /def login_user/, /def token_validator/, 0], ["openapi_specs/openapi3.yml"], ["config.py"]],
    },
    { id: "jwt-key", what: "guessable key signs the tokens", cwe: SECRET, at: [["config.py"], ["models/user_model.py", /def encode_auth_token/, /def json\(/]] },
    {
      id: "password-plain",
      what: "passwords stored and compared as plain text",
      cwe: PLAIN,
      at: [["models/user_model.py"], ["api_views/users.py", /def register_user/, /def token_validator/, 0], ["api_views/users.py", /def update_password/, /def delete_user/, 0]],
    },
    { id: "createdb", what: "anyone can wipe the database", cwe: [...ACCESS, 749], missing: true, at: [["api_views/main.py"], ["openapi_specs/openapi3.yml"]] },
    {
      id: "user-list",
      what: "names and mail addresses of all users for anyone",
      cwe: [...ACCESS, 200, 359],
      missing: true,
      at: [
        ["api_views/users.py", /def get_all_users/, /def debug/, -1],
        ["models/user_model.py", /def get_all_users\(/, /def get_all_users\(/],
      ],
    },
    { id: "debugger", what: "debug server on every interface", cwe: [94, 11, 215, 489, 605, 668], at: [["app.py"]] },
  ],
};
KEY["books-ok"] = KEY.books;
