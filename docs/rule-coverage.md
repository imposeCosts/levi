# Rule coverage: the OWASP cheat sheets

Part of the [levi README](../README.md).

What levi's scanners do with each of the 146 [OWASP Cheat Sheets](https://cheatsheetseries.owasp.org), as they were on 2026-12-29 ([eba0e19](https://github.com/OWASP/CheatSheetSeries/tree/eba0e19020c2f584d4f2d1bb42698add98d0d30d)). "Covered" means that a rule exists for the main mistake in the sheet, not that levi finds every case. `p/default` was checked as it was on 2026-12-30, and can change.

levi's rules are its own text and code. Each names the sheet that it comes from. The sheets are by the OWASP Cheat Sheet Series team, under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).

| group | sheets |
|---|---|
| [New rules in levi](#new-rules-in-levi) | 31 |
| [Already covered](#already-covered) | 27 |
| [Possible, but not planned](#possible-but-not-planned) | 13 |
| [Not detectable with a rule](#not-detectable-with-a-rule) | 75 |

## New rules in levi

Written for JavaScript, TypeScript and Python, with a few for PHP, and for Django, Django REST framework, FastAPI, Express, Next.js, React and Angular. They also read the scripts in PHP files. Many follow a value from the request to the dangerous call, within one function; the others look for unsafe settings.

| sheet | rules | what they leave out |
|---|---|---|
| [CORS Security](https://cheatsheetseries.owasp.org/cheatsheets/CORS_Security_Cheat_Sheet.html) | `levi.js.cors-any-origin`, `levi.js.cors-origin-copied`, `levi.python.cors-any-origin` | Origins that are compared badly, for example by how they end. |
| [Cross Site Scripting Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html) | `levi.js.reflected-xss`, `levi.php.reflected-xss`, `levi.php.stored-xss`, `levi.python.reflected-xss` | Text stored first and shown later, except in PHP where one function does both. Unescaped output in template files is left to `p/default`. |
| [Deserialization](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html) | `levi.js.unsafe-deserialization`, `levi.python.unsafe-loader`, `levi.python.unsafe-deserialization` | `joblib` and `pandas.read_pickle`, which are mostly used on the project's own files. Java, C#, Ruby and PHP: `p/default`. |
| [Django REST Framework](https://cheatsheetseries.owasp.org/cheatsheets/Django_REST_Framework_Cheat_Sheet.html) | `levi.python.django-all-fields`, `levi.python.drf-object-without-check`, `levi.python.drf-open-by-default`, `levi.python.drf-open-write`, `levi.python.mass-assignment` | Limits on how often a visitor may ask: `p/default`. Whether a permission of your own is right. Models whose name does not say that they hold people. |
| [Django Security](https://cheatsheetseries.owasp.org/cheatsheets/Django_Security_Cheat_Sheet.html) | `levi.python.django-debug-default`, `levi.python.django-secret-key`, `levi.python.django-weak-setting` | Settings that are missing: Django's own `check --deploy` lists them. Views without CSRF protection, raw SQL and unescaped HTML: `p/default`. |
| [DOM based XSS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html) | `levi.js.dom-xss`, `levi.js.response-to-html` | React and Angular have rules of their own, under React Security and JavaScript and TypeScript Security. |
| [Error Handling](https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html) | `levi.js.stack-to-visitor`, `levi.python.stack-to-visitor` | Error messages without a stack trace. Errors that are ignored. Debug mode in Flask, FastAPI and Django: `levi.python.debug-server`, `levi.python.django-debug-default`. |
| [FastAPI Security](https://cheatsheetseries.owasp.org/cheatsheets/FastAPI_Security_Cheat_Sheet.html) | `levi.python.cors-any-origin`, `levi.python.debug-server`, `levi.python.fastapi-returns-record`, `levi.python.fastapi-token-not-checked`, `levi.python.stack-to-visitor` | Routes that ask for no login at all. Public documentation pages. Blocking calls in async routes. How the server is started. |
| [File Upload](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html) | `levi.js.upload-file-name`, `levi.js.upload-no-size-limit`, `levi.php.upload-file-name`, `levi.python.upload-file-name` | What is in the file. Size limits in Python and PHP, which are often set in the server. |
| [HTML5 Security](https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html) | `levi.js.message-to-any-origin`, `levi.js.message-without-origin-check`, `levi.js.token-in-local-storage` | Tokens stored under a name that does not say so. Messages that are checked badly. |
| [JavaScript and TypeScript Security](https://cheatsheetseries.owasp.org/cheatsheets/JavaScript_and_TypeScript_Security_Cheat_Sheet.html) | `levi.js.angular-trusts-value`, `levi.js.regex-from-request`, `levi.js.slow-regex` | Slow regular expressions other than one repeat directly inside another. Vue's and Svelte's ways to set HTML. |
| [JSON Web Token](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html) | `levi.js.jwt-not-verified`, `levi.js.jwt-weak-check`, `levi.js.secret-fallback`, `levi.js.secret-in-code`, `levi.python.jwt-not-verified`, `levi.python.jwt-weak-check`, `levi.python.secret-fallback`, `levi.python.secret-in-code` | Secrets that reach the call through another file: gitleaks finds many. Tokens that cannot be withdrawn. |
| [LDAP Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html) | `levi.js.ldap-injection`, `levi.python.ldap-injection` | Java, PHP and Kotlin: `p/default`. |
| [Logging](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) | `levi.js.secret-in-log`, `levi.python.secret-in-log` | Secrets in a variable with another name, or inside an object that is logged whole. Line breaks in log entries. What should be logged and is not. |
| [Mass Assignment](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html) | `levi.js.mass-assignment`, `levi.python.mass-assignment` | Schemas that list too many fields. Rails, Laravel and C#: `p/default`. |
| [Nextjs Security](https://cheatsheetseries.owasp.org/cheatsheets/Nextjs_Security_Cheat_Sheet.html) | `levi.js.next-open-draft-mode`, `levi.js.next-open-rewrite`, `levi.js.next-open-server-action`, `levi.js.next-unsafe-config`, `levi.js.record-to-browser` | Server actions that save through another function. Whether a login check is the right one. Route handlers: levi's `app.route-without-login`. Secrets sent to the browser: `app.secret-in-browser`. |
| [Nodejs Security](https://cheatsheetseries.owasp.org/cheatsheets/Nodejs_Security_Cheat_Sheet.html) | `levi.js.huge-body-limit`, `levi.js.regex-from-request`, `levi.js.secret-in-code`, `levi.js.stack-to-visitor` | Limits on how often a visitor may ask. Missing security headers, which a proxy may add. Old packages: osv-scanner. |
| [NoSQL Security](https://cheatsheetseries.owasp.org/cheatsheets/NoSQL_Security_Cheat_Sheet.html) | `levi.js.nosql-query-object`, `levi.js.nosql-where-code`, `levi.python.nosql-query-object`, `levi.python.nosql-where-code` | Databases other than MongoDB. How the server is set up. |
| [Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) | `levi.js.password-fast-hash`, `levi.js.password-weak-cost`, `levi.python.password-fast-hash`, `levi.python.password-weak-cost` | Passwords in a variable with another name. Passwords kept as plain text. |
| [Path Traversal Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Prevention_Cheat_Sheet.html) | `levi.js.path-traversal`, `levi.php.file-inclusion`, `levi.python.path-traversal` | PHP files chosen in one file and included in another. PHP that only reads the file: `p/default`. Archives that unpack outside their folder: `p/default` covers some of these. |
| [Prototype Pollution Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.html) | `levi.js.prototype-pollution` | Old versions of libraries that merge objects: osv-scanner finds those. |
| [React Security](https://cheatsheetseries.owasp.org/cheatsheets/React_Security_Cheat_Sheet.html) | `levi.js.react-markdown-html`, `levi.js.react-state-in-script`, `levi.js.react-unsafe-html`, `levi.js.react-unsafe-url` | HTML that is cleaned in another component. Objects from outside that are spread into an element. |
| [Server Side Request Forgery Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) | `levi.js.ssrf`, `levi.python.ssrf` | A host name that is allowed but resolves to an internal address. Network rules. |
| [Server Side Template Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Template_Injection_Prevention_Cheat_Sheet.html) | `levi.js.template-injection`, `levi.python.template-injection` | Templates that users may edit and that come from a database. |
| [Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) | `levi.js.login-cookie-flags`, `levi.php.predictable-token`, `levi.python.login-cookie-flags` | Cookie flags in PHP. Predictable ids in JavaScript and Python. Cookies without `SameSite`, which most browsers treat as `Lax`. Cookies whose name does not say that they are for logging in. How long a session lasts. |
| [Transport Layer Security](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html) | `levi.js.tls-check-off`, `levi.js.old-tls-version`, `levi.python.tls-check-off`, `levi.python.old-tls-version` | Settings of web servers and load balancers. Other languages: `p/default`. |
| [Unvalidated Redirects and Forwards](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html) | `levi.js.open-redirect`, `levi.php.open-redirect`, `levi.python.open-redirect` | Redirects made in the browser. Addresses that pass through another function first, as that is where most projects check them. |
| [Web Frontend Security](https://cheatsheetseries.owasp.org/cheatsheets/Web_Frontend_Security_Cheat_Sheet.html) | `levi.js.dom-xss`, `levi.js.message-without-origin-check`, `levi.js.react-unsafe-html`, `levi.js.react-unsafe-url`, `levi.js.token-in-local-storage` | Scripts from other sites without a hash: `p/default`. Personal data in addresses. |
| [XML External Entity Prevention](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html) | `levi.js.xxe`, `levi.python.xxe` | Java and C#: `p/default`. Python's own parsers, which do not load external entities unless told to. |
| [XML Security](https://cheatsheetseries.owasp.org/cheatsheets/XML_Security_Cheat_Sheet.html) | `levi.js.xxe`, `levi.python.xxe` | Schemas and signatures. |
| [XPath Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/XPath_Injection_Prevention_Cheat_Sheet.html) | `levi.js.xpath-injection`, `levi.python.xpath-injection` | Java: `p/default`. |

## Already covered

At least the part that shows in code. The rest of each sheet is design or operation.

| sheet | covered by |
|---|---|
| [CI CD Security](https://cheatsheetseries.owasp.org/cheatsheets/CI_CD_Security_Cheat_Sheet.html) | levi's `ci.*` checks and zizmor |
| [Cloud Secrets Management](https://cheatsheetseries.owasp.org/cheatsheets/Cloud_Secrets_Management_Cheat_Sheet.html) | gitleaks |
| [Cross-Site Request Forgery Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) | `p/default`: protection that is switched off or missing in Django, Flask, Express, Spring, Rails and Symfony |
| [Cryptographic Storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html) | `p/default`: weak ciphers, modes, keys and random numbers. levi does not list all use of cryptography; [cryptogrep](https://github.com/trailofbits/cryptogrep) does |
| [Docker Security](https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html) | trivy and `p/default`; levi's `ci.image-unpinned` |
| [DotNet Security](https://cheatsheetseries.owasp.org/cheatsheets/DotNet_Security_Cheat_Sheet.html) | `p/default`, for C# |
| [GitHub Actions Security](https://cheatsheetseries.owasp.org/cheatsheets/GitHub_Actions_Security_Cheat_Sheet.html) | levi's `ci.gha.*` checks and zizmor |
| [gRPC Security](https://cheatsheetseries.owasp.org/cheatsheets/gRPC_Security_Cheat_Sheet.html) | `p/default`: connections without TLS in Go and Node.js |
| [Infrastructure as Code Security](https://cheatsheetseries.owasp.org/cheatsheets/Infrastructure_as_Code_Security_Cheat_Sheet.html) | trivy and `p/default`, for Terraform and others |
| [Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html) | the sheets on each kind of injection, here and above |
| [Injection Prevention in Java](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_in_Java_Cheat_Sheet.html) | only points to Java Security |
| [Java Security](https://cheatsheetseries.owasp.org/cheatsheets/Java_Security_Cheat_Sheet.html) | `p/default` |
| [Kubernetes Security](https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html) | trivy and `p/default`, for manifests. Not the cluster itself |
| [Laravel](https://cheatsheetseries.owasp.org/cheatsheets/Laravel_Cheat_Sheet.html) | `p/default`, for PHP and Laravel |
| [MCP Security](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html) | levi's `agents.mcp-unpinned` and `agents.mcp-auto-approved`, for servers that a project uses. Not for writing one |
| [NodeJS Docker](https://cheatsheetseries.owasp.org/cheatsheets/NodeJS_Docker_Cheat_Sheet.html) | trivy and `p/default`; levi's `ci.image-unpinned` |
| [NPM Security](https://cheatsheetseries.owasp.org/cheatsheets/NPM_Security_Cheat_Sheet.html) | levi's `ci.packages.*`, `ci.unfrozen-install` and `ci.publish.long-lived-token`; osv-scanner |
| [OS Command Injection Defense](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html) | `levi.js.child-process-injection`, `levi.python.subprocess-shell`, and `p/default` |
| [Query Parameterization](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html) | as for SQL injection |
| [Ruby on Rails](https://cheatsheetseries.owasp.org/cheatsheets/Ruby_on_Rails_Cheat_Sheet.html) | `p/default` |
| [Secrets Management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) | gitleaks, `p/default` and levi's `app.secret-in-browser` |
| [Secure AI Model Ops](https://cheatsheetseries.owasp.org/cheatsheets/Secure_AI_Model_Ops_Cheat_Sheet.html) | levi's `model.*` checks, for model files that can run code |
| [Secure Coding with AI](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Coding_with_AI_Cheat_Sheet.html) | levi's `agents.*` checks, for instruction and settings files of coding agents |
| [Software Supply Chain Security](https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html) | osv-scanner and levi's `ci.*` checks |
| [SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html) | `levi.js.sql-string-building`, `levi.python.sql-string-building`, and `p/default` |
| [Symfony](https://cheatsheetseries.owasp.org/cheatsheets/Symfony_Cheat_Sheet.html) | `p/default` |
| [Vulnerable Dependency Management](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerable_Dependency_Management_Cheat_Sheet.html) | osv-scanner or trivy |

## Possible, but not planned

A rule could find part of these. Say so if you need one.

| sheet | what a rule could find |
|---|---|
| [Browser Extension Vulnerabilities](https://cheatsheetseries.owasp.org/cheatsheets/Browser_Extension_Vulnerabilities_Cheat_Sheet.html) | too many permissions, or a weak content policy, in the manifest |
| [C-Based Toolchain Hardening](https://cheatsheetseries.owasp.org/cheatsheets/C-Based_Toolchain_Hardening_Cheat_Sheet.html) | missing compiler flags in build files |
| [Content Security Policy](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html) | `unsafe-inline` and wildcards, where the policy is in the code |
| [GraphQL](https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html) | introspection and playground left on, no depth limit |
| [HTTP Headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html) | unsafe header values, where they are in the code |
| [Mobile Application Security](https://cheatsheetseries.owasp.org/cheatsheets/Mobile_Application_Security_Cheat_Sheet.html) | unsafe settings in the Android and iOS manifests |
| [PHP Configuration](https://cheatsheetseries.owasp.org/cheatsheets/PHP_Configuration_Cheat_Sheet.html) | unsafe values in a `php.ini` in the project |
| [SAML Security](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html) | signature checks switched off in the library's settings |
| [Server Side Document and Media Rendering](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Document_and_Media_Rendering_Cheat_Sheet.html) | HTML from the user given to a PDF or image maker |
| [SSH Security](https://cheatsheetseries.owasp.org/cheatsheets/SSH_Security_Cheat_Sheet.html) | old algorithms in an `sshd_config` in the project. `p/default` covers clients that accept any host key |
| [Third Party Javascript Management](https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_Javascript_Management_Cheat_Sheet.html) | scripts without `integrity`. `p/default` has a check for HTML files |
| [Web Cache Security](https://cheatsheetseries.owasp.org/cheatsheets/Web_Cache_Security_Cheat_Sheet.html) | private answers marked as public |
| [WebSocket Security](https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html) | servers that do not check the origin. `p/default` covers addresses without encryption, and the origin check in Go |

## Not detectable with a rule

A rule sees code of a known shape. It cannot see what is missing from a design, what a server or a person does, or whether a decision is right. levi's agents read code with some of these questions in mind; this list is about rules only.

| sheet | why |
|---|---|
| [Abuse Case](https://cheatsheetseries.owasp.org/cheatsheets/Abuse_Case_Cheat_Sheet.html) | a way of working |
| [Access Control](https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html) | withdrawn; now Authorization |
| [AI-Powered Advertising Systems Security](https://cheatsheetseries.owasp.org/cheatsheets/AI-Powered_Advertising_Systems_Security_Cheat_Sheet.html) | design of a kind of system |
| [AI Agent Security](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html) | which tools an agent gets, and who approves, is design. levi's `agents.*` checks cover a coding agent's own files |
| [AML Sanctions AI Agent Payments](https://cheatsheetseries.owasp.org/cheatsheets/AML_Sanctions_AI_Agent_Payments_Cheat_Sheet.html) | legal duties and process |
| [Attack Surface Analysis](https://cheatsheetseries.owasp.org/cheatsheets/Attack_Surface_Analysis_Cheat_Sheet.html) | a way of working |
| [Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html) | whether the login is right depends on the whole flow |
| [Authentication Patterns](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Patterns_Cheat_Sheet.html) | choice of design |
| [Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) | who may do what is not in the code's shape. levi's `app.route-without-login`, `app.supabase.*` and `app.firebase.*` find a few clear cases |
| [Authorization Decisions And Output Handling](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Decisions_And_Output_Handling_Cheat_Sheet.html) | design |
| [Authorization Patterns](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Patterns_Cheat_Sheet.html) | choice of design |
| [Authorization Policy And Data Distribution](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Policy_And_Data_Distribution_Cheat_Sheet.html) | design |
| [Authorization Regression Testing](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Regression_Testing_Cheat_Sheet.html) | about tests |
| [Authorization Testing Automation](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Testing_Automation_Cheat_Sheet.html) | about tests |
| [Automotive Security](https://cheatsheetseries.owasp.org/cheatsheets/Automotive_Security_Cheat_Sheet.html) | vehicles and their networks |
| [Bean Validation](https://cheatsheetseries.owasp.org/cheatsheets/Bean_Validation_Cheat_Sheet.html) | a missing constraint looks like a field that needs none |
| [Bot Management and Anti-Automation](https://cheatsheetseries.owasp.org/cheatsheets/Bot_Management_and_Anti-Automation_Cheat_Sheet.html) | behaviour of traffic |
| [Business Logic Security](https://cheatsheetseries.owasp.org/cheatsheets/Business_Logic_Security_Cheat_Sheet.html) | needs to know what the business allows |
| [Choosing and Using Security Questions](https://cheatsheetseries.owasp.org/cheatsheets/Choosing_and_Using_Security_Questions_Cheat_Sheet.html) | choice of design |
| [Clickjacking Defense](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html) | a missing header may be set by the server or proxy. `p/default` covers a header value taken from the request in Express |
| [Cookie Theft Mitigation](https://cheatsheetseries.owasp.org/cheatsheets/Cookie_Theft_Mitigation_Cheat_Sheet.html) | detection while the app runs |
| [Credential Stuffing Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html) | behaviour of traffic |
| [Database Security](https://cheatsheetseries.owasp.org/cheatsheets/Database_Security_Cheat_Sheet.html) | set-up of the server and its accounts |
| [Denial of Service](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html) | capacity and limits outside the code. `p/default` has a few checks for slow regular expressions |
| [Dependency Graph SBOM](https://cheatsheetseries.owasp.org/cheatsheets/Dependency_Graph_SBOM_Cheat_Sheet.html) | a way of working |
| [DOM Clobbering Prevention](https://cheatsheetseries.owasp.org/cheatsheets/DOM_Clobbering_Prevention_Cheat_Sheet.html) | the risky code looks like ordinary use of global names |
| [Drone Security](https://cheatsheetseries.owasp.org/cheatsheets/Drone_Security_Cheat_Sheet.html) | hardware and radio links |
| [Email Validation and Verification](https://cheatsheetseries.owasp.org/cheatsheets/Email_Validation_and_Verification_Cheat_Sheet.html) | whether an address is verified depends on the whole flow |
| [Forgot Password](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html) | depends on the whole flow |
| [HTTP Request Smuggling Prevention](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Request_Smuggling_Prevention_Cheat_Sheet.html) | differences between servers. `p/default` covers one nginx setting |
| [HTTP Strict Transport Security](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html) | a missing header may be set by the server or proxy |
| [Identity Propagation Patterns](https://cheatsheetseries.owasp.org/cheatsheets/Identity_Propagation_Patterns_Cheat_Sheet.html) | design between services |
| [Input Validation](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html) | which input is valid depends on the field. The injection rules cover the harm |
| [Insecure Direct Object Reference Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html) | a missing check of the owner looks like ordinary code |
| [JAAS](https://cheatsheetseries.owasp.org/cheatsheets/JAAS_Cheat_Sheet.html) | a guide to an API, not a list of mistakes |
| [Key Management](https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html) | how keys are kept and replaced. gitleaks finds keys in the code |
| [Legacy Application Management](https://cheatsheetseries.owasp.org/cheatsheets/Legacy_Application_Management_Cheat_Sheet.html) | a way of working |
| [LLM Prompt Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html) | any text can be an instruction, so every prompt would match |
| [Logging Vocabulary](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Vocabulary_Cheat_Sheet.html) | names for events |
| [Micro Frontend Security](https://cheatsheetseries.owasp.org/cheatsheets/Micro_Frontend_Security_Cheat_Sheet.html) | design between teams |
| [Microservices based Security Arch Doc](https://cheatsheetseries.owasp.org/cheatsheets/Microservices_based_Security_Arch_Doc_Cheat_Sheet.html) | a way of working |
| [Microservices Security](https://cheatsheetseries.owasp.org/cheatsheets/Microservices_Security_Cheat_Sheet.html) | design between services |
| [Multi Tenant Security](https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html) | a query without the tenant looks like ordinary code |
| [Multifactor Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html) | choice of design |
| [Network Segmentation](https://cheatsheetseries.owasp.org/cheatsheets/Network_Segmentation_Cheat_Sheet.html) | networks |
| [OAuth2](https://cheatsheetseries.owasp.org/cheatsheets/OAuth2_Cheat_Sheet.html) | depends on the whole flow and on the provider's settings |
| [Observability and Telemetry Pipeline Security](https://cheatsheetseries.owasp.org/cheatsheets/Observability_and_Telemetry_Pipeline_Security_Cheat_Sheet.html) | set-up of other systems |
| [Passkey Security](https://cheatsheetseries.owasp.org/cheatsheets/Passkey_Security_Cheat_Sheet.html) | depends on the whole flow |
| [Pinning](https://cheatsheetseries.owasp.org/cheatsheets/Pinning_Cheat_Sheet.html) | whether to pin a certificate is a choice |
| [Post Quantum Cryptography](https://cheatsheetseries.owasp.org/cheatsheets/Post_Quantum_Cryptography_Cheat_Sheet.html) | a plan for moving. levi does not look for it; [cryptogrep](https://github.com/trailofbits/cryptogrep) lists what to move |
| [RAG Security](https://cheatsheetseries.owasp.org/cheatsheets/RAG_Security_Cheat_Sheet.html) | where documents come from, and who may see them |
| [REST Assessment](https://cheatsheetseries.owasp.org/cheatsheets/REST_Assessment_Cheat_Sheet.html) | a way of testing |
| [REST Security](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html) | the parts that show in code are in other sheets |
| [Secure Application Development](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Application_Development_Cheat_Sheet.html) | a way of working |
| [Secure Cloud Architecture](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Cloud_Architecture_Cheat_Sheet.html) | design |
| [Secure Code Review](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Code_Review_Cheat_Sheet.html) | a way of working |
| [Secure Product Design](https://cheatsheetseries.owasp.org/cheatsheets/Secure_Product_Design_Cheat_Sheet.html) | design |
| [Security Terminology](https://cheatsheetseries.owasp.org/cheatsheets/Security_Terminology_Cheat_Sheet.html) | an explanation of words |
| [Serverless FaaS Security](https://cheatsheetseries.owasp.org/cheatsheets/Serverless_FaaS_Security_Cheat_Sheet.html) | design and rights in the cloud. trivy checks some, in Terraform |
| [Subdomain Takeover Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Subdomain_Takeover_Prevention_Cheat_Sheet.html) | DNS records |
| [Third Party Payment Gateway Integration](https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_Payment_Gateway_Integration_Cheat_Sheet.html) | depends on the whole flow |
| [Threat Modeling](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html) | a way of working |
| [TLS Cipher String](https://cheatsheetseries.owasp.org/cheatsheets/TLS_Cipher_String_Cheat_Sheet.html) | withdrawn; now Transport Layer Security |
| [Transaction Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html) | depends on the whole flow |
| [Transport Layer Protection](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html) | withdrawn; now Transport Layer Security |
| [User Privacy Protection](https://cheatsheetseries.owasp.org/cheatsheets/User_Privacy_Protection_Cheat_Sheet.html) | design |
| [Verifying Third Party Agent Execution Evidence](https://cheatsheetseries.owasp.org/cheatsheets/Verifying_Third_Party_Agent_Execution_Evidence_Cheat_Sheet.html) | design |
| [Virtual Patching](https://cheatsheetseries.owasp.org/cheatsheets/Virtual_Patching_Cheat_Sheet.html) | rules for a firewall |
| [Vulnerability Disclosure](https://cheatsheetseries.owasp.org/cheatsheets/Vulnerability_Disclosure_Cheat_Sheet.html) | a way of working |
| [Web Service Security](https://cheatsheetseries.owasp.org/cheatsheets/Web_Service_Security_Cheat_Sheet.html) | the parts that show in code are in other sheets |
| [Webhook Security](https://cheatsheetseries.owasp.org/cheatsheets/Webhook_Security_Cheat_Sheet.html) | a missing signature check looks like an ordinary route |
| [Workload Identity Federation](https://cheatsheetseries.owasp.org/cheatsheets/Workload_Identity_Federation_Cheat_Sheet.html) | set-up of the cloud provider |
| [XS Leaks](https://cheatsheetseries.owasp.org/cheatsheets/XS_Leaks_Cheat_Sheet.html) | headers and behaviour of browsers |
| [XSS Filter Evasion](https://cheatsheetseries.owasp.org/cheatsheets/XSS_Filter_Evasion_Cheat_Sheet.html) | a list of attacks for testing |
| [Zero Trust Architecture](https://cheatsheetseries.owasp.org/cheatsheets/Zero_Trust_Architecture_Cheat_Sheet.html) | design |
