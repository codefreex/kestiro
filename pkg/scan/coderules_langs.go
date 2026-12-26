// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"regexp"

	"github.com/codefreex/kestiro/pkg/core"
)

// Code rules for C#, Kotlin, Rust, C and C++ (DET-002). They use the same
// pattern-plus-taint engine as the first six languages: each language has
// its request sources, its assignment forms and its function boundaries,
// and every rule ships with a true positive and a near-miss negative.

const tokenWords = `(?i)token|secret|passw|salt|nonce|otp|key|session|reset|csrf`

// fmtArg is a non-literal printf-style format argument: a variable, a
// field, an array element, or a call such as s.c_str().
const fmtArg = `[A-Za-z_][\w.\[\]>-]*(?:\(\s*\))?`

var (
	catBufOverflow = cat{slug: "buffer-overflow", cwe: "CWE-120", sev: core.SevHigh, kind: KindCode, taint: taintRaises, weak: core.SevMedium, cvss: cvssNetCritical,
		title: "Copy into a fixed-size buffer without a length limit",
		desc:  "strcpy, strcat, gets, sprintf with %s or scanf with %s copy as much data as they are given. Longer input overwrites memory next to the buffer, which can crash the program or let an attacker run code.",
		fix:   "Use bounded functions that take the buffer size (snprintf, strlcpy, fgets, scanf with a width such as %63s), or std::string in C++, and check the length before copying."}
	catFormatString = cat{slug: "format-string", cwe: "CWE-134", sev: core.SevHigh, kind: KindCode, taint: taintRaises, weak: core.SevMedium, cvss: cvssNetCritical,
		title: "Format string taken from a variable",
		desc:  "printf-style functions are called with a variable as the format. If the text can contain % sequences from a user, they can read memory and, with %n, write to it.",
		fix:   "Always pass a fixed format string and the data as an argument, for example printf(\"%s\", msg)."}
	catTempFile = cat{slug: "insecure-temp-file", cwe: "CWE-377", sev: core.SevMedium, kind: KindCode, cvss: cvssLocalLow,
		title: "Temporary file name that another process can take",
		desc:  "tmpnam, tempnam and mktemp return a name without creating the file. Another process can create a file or link with that name first and make this program write where it wants.",
		fix:   "Create the file and get its name in one step with mkstemp (or tmpfile), which opens it exclusively."}
	catAllocOverflow = cat{slug: "allocation-size-overflow", cwe: "CWE-190", sev: core.SevMedium, kind: KindCode, taint: taintRequired, cvss: cvssNetHigh,
		title: "Allocation size multiplied from untrusted input",
		desc:  "The size passed to malloc or realloc is a count read from input multiplied by an element size. A large count wraps around to a small number, the buffer is too small, and later writes run past its end.",
		fix:   "Check the count against a maximum before allocating, or use calloc (which checks the multiplication) or a checked multiply such as __builtin_mul_overflow."}
	catUnsafeMemory = cat{slug: "unchecked-memory-access", cwe: "CWE-119", sev: core.SevMedium, kind: KindCode, taint: taintRaises, weak: core.SevLow, cvss: cvssNetHigh,
		title: "Memory access that skips Rust's safety checks",
		desc:  "transmute, get_unchecked, from_raw_parts, set_len and from_utf8_unchecked turn off bounds or validity checks. A wrong index or length here reads or writes outside the data, as in C.",
		fix:   "Use the checked form (get, from_utf8, Vec::with_capacity plus push) unless profiling proves the check matters, and document the invariant that makes the unsafe call correct."}
	catWebViewBridge = cat{slug: "webview-javascript-bridge", cwe: "CWE-749", sev: core.SevMedium, kind: KindCode, cvss: cvssNetHigh,
		title: "WebView exposes app code to page scripts",
		desc:  "addJavascriptInterface or universal file access lets any page loaded in the WebView call into the app. If the WebView ever shows content an attacker controls, their script can use those methods.",
		fix:   "Load only your own pages in a WebView with a bridge, restrict navigation to an allowlist, and keep setAllowUniversalAccessFromFileURLs off."}
)

func init() {
	// Request sources.
	requestSources[LangCSharp] = regexp.MustCompile(`\bRequest\.(?:Query|QueryString|Form|Params|Headers|Cookies|RouteValues|Body|Path|ServerVariables)\b|\bRequest\s*\[|\bHttpContext\.Request\.|\bReadFromJsonAsync\b|\bReadFormAsync\s*\(`)
	requestSources[LangKotlin] = regexp.MustCompile(`\bcall\.(?:parameters|receive\w*|request\.(?:queryParameters|headers|header\(|cookies|uri|path\(\)))|\b(?:request|req|httpRequest)\.(?:getParameter|getHeader|getQueryString|getRequestURI|getInputStream|getReader|getCookies|queryParameters|headers)\b|\bintent\.(?:getStringExtra|getExtras|extras|data|dataString)\b|\.getQueryParameter\(`)
	requestSources[LangRust] = regexp.MustCompile(`\b(?:req|request)\.(?:query_string|match_info|uri|headers|body|param|query)\s*\(`)
	cSources := `\bgetenv\s*\(|\bargv\s*\[|\bQUERY_STRING\b`
	requestSources[LangC] = regexp.MustCompile(cSources)
	requestSources[LangCPP] = regexp.MustCompile(cSources + `|\breq\.(?:get_param_value|get_header_value|body|url_params|params)\b`)

	// Framework-bound parameters and C out-parameters.
	cOut := []*regexp.Regexp{
		regexp.MustCompile(`\b(?:recv|recvfrom|read)\s*\(\s*[^,()]+,\s*&?(\w+)`),
		regexp.MustCompile(`\b(?:fgets|gets|fread)\s*\(\s*&?(\w+)`),
		regexp.MustCompile(`\b(?:scanf)\s*\(\s*"[^"]*"\s*,\s*&?(\w+)`),
	}
	paramSources[LangCSharp] = []*regexp.Regexp{
		regexp.MustCompile(`\[From(?:Query|Body|Route|Form|Header)(?:\([^)]*\))?\]\s*[\w.<>\[\]?]+\s+(\w+)`),
	}
	paramSources[LangKotlin] = []*regexp.Regexp{
		regexp.MustCompile(`@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|ModelAttribute)(?:\([^)]*\))?\s+(?:val\s+)?(\w+)\s*:`),
	}
	paramSources[LangRust] = []*regexp.Regexp{
		regexp.MustCompile(`\b(?:Query|Path|Json|Form)\s*\(\s*(\w+)\s*\)\s*:\s*(?:axum::extract::|extract::|web::)?(?:Query|Path|Json|Form)\s*<`),
		regexp.MustCompile(`\b(\w+)\s*:\s*(?:axum::extract::|extract::|web::)?(?:Query|Path|Json|Form)\s*<`),
	}
	paramSources[LangC] = cOut
	paramSources[LangCPP] = append(append([]*regexp.Regexp{}, cOut...),
		regexp.MustCompile(`\bstd::getline\s*\(\s*[^,]+,\s*(\w+)`),
		regexp.MustCompile(`\b(?:std::)?cin\s*>>\s*(\w+)`),
	)

	// Assignments: group 1 is the left side, group 2 the right side.
	assignRes[LangCSharp] = []*regexp.Regexp{
		regexp.MustCompile(`^\s*(?:(?:const|readonly|static)\s+)*(?:[\w.<>\[\],? ]+\s+)?(\w+)\s*\+?=\s*([^=>].*)$`),
	}
	assignRes[LangKotlin] = []*regexp.Regexp{
		regexp.MustCompile(`^\s*(?:val|var)\s+(\w+)\s*(?::\s*[^=]+)?=\s*([^=].*)$`),
		regexp.MustCompile(`^\s*(\w+)\s*\+?=\s*([^=].*)$`),
	}
	assignRes[LangRust] = []*regexp.Regexp{
		regexp.MustCompile(`^\s*let\s+(?:mut\s+)?(\w+)\s*(?::\s*[^=]+)?=\s*([^=].*)$`),
		regexp.MustCompile(`^\s*(\w+)\s*\+?=\s*([^=].*)$`),
	}
	cAssign := []*regexp.Regexp{
		regexp.MustCompile(`^\s*(?:(?:const|static|unsigned|signed|struct|volatile|register|auto)\s+)*[\w:<>]+(?:\s*[*&]+\s*|\s+)(\w+)(?:\s*\[[^\]]*\])?\s*=\s*([^=].*)$`),
		regexp.MustCompile(`^\s*\*?(\w+)(?:\s*\[[^\]]*\])?\s*\+?=\s*([^=].*)$`),
		// Copying a string carries its taint to the destination buffer.
		regexp.MustCompile(`\b(?:strcpy|strncpy|strcat|strncat|memcpy|memmove|sprintf|snprintf|strlcpy|strlcat)\s*\(\s*(\w+)\s*,\s*(.*)$`),
	}
	assignRes[LangC] = cAssign
	assignRes[LangCPP] = cAssign

	// Function boundaries.
	scopeStart[LangCSharp] = regexp.MustCompile(`^\s+(?:(?:public|private|protected|internal|static|async|virtual|override|sealed)\s+)+[\w<>\[\], ?.]+\s+\w+\s*\([^;]*$`)
	scopeStart[LangKotlin] = regexp.MustCompile(`^\s*(?:(?:public|private|protected|internal|override|suspend|inline|open|operator)\s+)*fun\b`)
	scopeStart[LangRust] = regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+"[^"]*"\s+)?fn\s`)
	// The second form is the GNU style, where the return type sits on the
	// line above and the name starts the line: "serve(int sock)".
	cScope := regexp.MustCompile(`^(?:static\s+|inline\s+|extern\s+)*[A-Za-z_][\w:<>,\s]*?[\s*&]+[A-Za-z_][\w:~]*\s*\([^;]*$|^[A-Za-z_][\w:~]*\s*\([^;]*\)\s*(?:const\s*)?\{?\s*$`)
	scopeStart[LangC] = cScope
	scopeStart[LangCPP] = cScope

	addCode(csharpRules()...)
	addCode(kotlinRules()...)
	addCode(rustRules()...)
	addCode(cFamilyRules(LangC)...)
	addCode(cFamilyRules(LangCPP)...)
}

func csharpRules() []*codeRule {
	const L = LangCSharp
	return []*codeRule{
		catSQLi.on(L,
			"public IActionResult Find()\n{\n    string name = Request.Query[\"name\"];\n    var cmd = new SqlCommand(\"SELECT * FROM users WHERE name = '\" + name + \"'\", conn);\n    return Ok(cmd.ExecuteScalar());\n}\n",
			"public IActionResult Find()\n{\n    string name = Request.Query[\"name\"];\n    var cmd = new SqlCommand(\"SELECT * FROM users WHERE name = @name\", conn);\n    cmd.Parameters.AddWithValue(\"@name\", name);\n    return Ok(cmd.ExecuteScalar());\n}\n",
			sa(sqlStart, sqlInterp, sqlContext),
			sa(`\$@?"\s*(?i:select\s|insert\s+into\s|update\s+\w+\s+set\s|delete\s+from\s)`, `\{[^}]+\}`, sqlContext),
			sa(`\.(?:FromSqlRaw|ExecuteSqlRaw)(?:Async)?\s*\(`, `\+\s*\w|\$"`)),
		catCmd.on(L,
			"string host = Request.Query[\"host\"];\nProcess.Start(\"cmd.exe\", \"/c ping \" + host);\n",
			"string host = Request.Query[\"host\"];\nProcess.Start(\"ping\", \"-n 1 example.org\");\n",
			s(`\bProcess\.Start\s*\(|\bnew\s+ProcessStartInfo\s*\(|\.Arguments\s*=`)),
		catPath.on(L,
			"string file = Request.Query[\"file\"];\nvar text = System.IO.File.ReadAllText(Path.Combine(\"/srv/files\", file));\n",
			"string file = Path.GetFileName(Request.Query[\"file\"]);\nvar text = System.IO.File.ReadAllText(Path.Combine(\"/srv/files\", file));\n",
			s(`\bFile\.(?:ReadAll\w*|Open\w*|WriteAll\w*|AppendAll\w*|Delete|Copy|Move|Create)\s*\(|\bnew\s+(?:FileStream|StreamReader|StreamWriter|FileInfo)\s*\(|\bPhysicalFile\s*\(`)),
		catSSRF.on(L,
			"string url = Request.Query[\"url\"];\nvar body = await http.GetStringAsync(url);\n",
			"string url = Request.Query[\"url\"];\nvar body = await http.GetStringAsync(\"https://api.example.org/status\");\n",
			s(`\.(?:GetAsync|GetStringAsync|GetByteArrayAsync|GetStreamAsync|PostAsync|SendAsync|DownloadString|DownloadData)\s*\(|\bWebRequest\.Create\s*\(|\bnew\s+Uri\s*\(`)).withNot(fixedURL),
		catDeser.on(L,
			"var formatter = new BinaryFormatter();\nvar order = (Order)formatter.Deserialize(Request.Body);\n",
			"var order = JsonSerializer.Deserialize<Order>(body);\nvar settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };\n",
			s(`\bnew\s+(?:BinaryFormatter|NetDataContractSerializer|SoapFormatter|LosFormatter|ObjectStateFormatter)\s*\(|TypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects|Arrays)\b|\bnew\s+JavaScriptSerializer\s*\(\s*new\s+SimpleTypeResolver`)),
		catCrypto.on(L,
			"using var md5 = MD5.Create();\nvar hash = md5.ComputeHash(Encoding.UTF8.GetBytes(password));\n",
			"using var sha = SHA256.Create();\nvar hash = sha.ComputeHash(Encoding.UTF8.GetBytes(data));\n",
			s(`\b(?:MD5|SHA1|DES|TripleDES|RC2)\.Create\s*\(|\bnew\s+(?:MD5CryptoServiceProvider|SHA1CryptoServiceProvider|SHA1Managed|DESCryptoServiceProvider|RC2CryptoServiceProvider|TripleDESCryptoServiceProvider)\s*\(|\bCipherMode\.ECB\b`)),
		catTLS.on(L,
			"handler.ServerCertificateCustomValidationCallback = (msg, cert, chain, errors) => true;\n",
			"handler.ServerCertificateCustomValidationCallback = (msg, cert, chain, errors) => errors == SslPolicyErrors.None;\n",
			sa(`ServerCertificate(?:Custom)?ValidationCallback\s*\+?=`, `=>\s*true\b|delegate\s*\{\s*return\s+true`),
			s(`\bDangerousAcceptAnyServerCertificateValidator\b`)),
		catRedirect.on(L,
			"string returnUrl = Request.Query[\"returnUrl\"];\nreturn Redirect(returnUrl);\n",
			"string returnUrl = Request.Query[\"returnUrl\"];\nreturn LocalRedirect(returnUrl);\n",
			s(`(?:^|[^.\w])(?:Redirect|RedirectPermanent)\s*\(|\bResponse\.Redirect\s*\(`)).withNot(`Url\.IsLocalUrl|LocalRedirect`),
		catXSS.on(L,
			"string q = Request.Query[\"q\"];\nawait Response.WriteAsync(\"<p>Results for \" + q + \"</p>\");\n",
			"string q = Request.Query[\"q\"];\nawait Response.WriteAsync(\"<p>Results for \" + HtmlEncoder.Default.Encode(q) + \"</p>\");\n",
			s(`\bResponse\.Write(?:Async)?\s*\(|\bHtml\.Raw\s*\(|\bnew\s+HtmlString\s*\(`)).withNot(escapes),
		catRandom.on(L,
			"var resetToken = new Random().Next().ToString(\"x\");\n",
			"var resetToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));\n",
			sa(`\bnew\s+Random\s*\(`, tokenWords).onLine()),
		catXXE.on(L,
			"var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };\n",
			"var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };\n",
			s(`DtdProcessing\s*=\s*DtdProcessing\.Parse\b|XmlResolver\s*=\s*new\s+XmlUrlResolver|ProhibitDtd\s*=\s*false`)),
		catCORS.on(L,
			"builder.Services.AddCors(o => o.AddDefaultPolicy(p => p.AllowAnyOrigin().AllowAnyHeader()));\n",
			"builder.Services.AddCors(o => o.AddDefaultPolicy(p => p.WithOrigins(\"https://app.example.com\").AllowAnyHeader()));\n",
			s(`\.AllowAnyOrigin\s*\(\s*\)|\.SetIsOriginAllowed\s*\(\s*\w+\s*=>\s*true|WithOrigins\s*\(\s*"\*"\s*\)|Access-Control-Allow-Origin",\s*"\*"`)).quoted(),
		catJWT.on(L,
			"var parameters = new TokenValidationParameters { RequireSignedTokens = false, ValidateIssuerSigningKey = false };\n",
			"var parameters = new TokenValidationParameters { RequireSignedTokens = true, ValidateIssuerSigningKey = true, IssuerSigningKey = key };\n",
			s(`\bRequireSignedTokens\s*=\s*false|\bValidateIssuerSigningKey\s*=\s*false|\bSignatureValidator\s*=[^;]*new\s+JwtSecurityToken\s*\(`)),
	}
}

func kotlinRules() []*codeRule {
	const L = LangKotlin
	return []*codeRule{
		catSQLi.on(L,
			"@GetMapping(\"/users\")\nfun find(@RequestParam name: String): List<User> =\n    jdbc.query(\"SELECT * FROM users WHERE name = '$name'\", mapper)\n",
			"@GetMapping(\"/users\")\nfun find(@RequestParam name: String): List<User> =\n    jdbc.query(\"SELECT * FROM users WHERE name = ?\", mapper, name)\n",
			sa(sqlStart, sqlInterp, sqlContext)),
		catCmd.on(L,
			"get(\"/ping\") {\n    val host = call.request.queryParameters[\"host\"]\n    Runtime.getRuntime().exec(\"ping -c 1 $host\")\n}\n",
			"get(\"/ping\") {\n    val host = call.request.queryParameters[\"host\"]\n    ProcessBuilder(\"ping\", \"-c\", \"1\", \"example.org\").start()\n}\n",
			s(`Runtime\.getRuntime\(\)\.exec\s*\(|\bProcessBuilder\s*\(`)),
		catPath.on(L,
			"get(\"/files/{name}\") {\n    val name = call.parameters[\"name\"]\n    call.respondFile(File(\"/srv/files\", name!!))\n}\n",
			"get(\"/files/{name}\") {\n    val name = call.parameters[\"name\"]\n    call.respondFile(File(\"/srv/files/index.html\"))\n}\n",
			s(`\bFile\s*\(|\bPaths\.get\s*\(|\bPath\.of\s*\(|\bFile(?:Input|Output)Stream\s*\(`)),
		catSSRF.on(L,
			"get(\"/preview\") {\n    val target = call.request.queryParameters[\"url\"]\n    val body = URL(target).readText()\n    call.respondText(body)\n}\n",
			"get(\"/preview\") {\n    val target = call.request.queryParameters[\"url\"]\n    val body = URL(\"https://api.example.org/status\").readText()\n    call.respondText(body)\n}\n",
			s(`\bURL\s*\(|\bURI\.create\s*\(|\bclient\.(?:get|post|request)\s*(?:<[^>]*>)?\s*\(|\.url\s*\(`)).withNot(fixedURL),
		catDeser.on(L,
			"post(\"/orders\") {\n    val input = ObjectInputStream(call.receiveStream())\n    val order = input.readObject() as Order\n}\n",
			"post(\"/orders\") {\n    val order = Json.decodeFromString<Order>(call.receiveText())\n}\n",
			s(`\bObjectInputStream\s*\(|\bXMLDecoder\s*\(|\b(?:enable|activate)DefaultTyping\s*\(`)),
		catCrypto.on(L,
			"val md = MessageDigest.getInstance(\"MD5\")\n",
			"val md = MessageDigest.getInstance(\"SHA-256\")\n",
			s(`MessageDigest\.getInstance\s*\(\s*"(?:MD5|MD4|MD2|SHA-?1)"|Cipher\.getInstance\s*\(\s*"(?:DES|DESede|RC4|RC2|Blowfish|AES/ECB|AES")`)),
		catTLS.on(L,
			"val client = OkHttpClient.Builder().hostnameVerifier { _, _ -> true }.build()\n",
			"val client = OkHttpClient.Builder().certificatePinner(pinner).build()\n",
			s(`\bTrustAll\w*|NoopHostnameVerifier|hostnameVerifier\s*\{\s*\w+\s*,\s*\w+\s*->\s*true\s*\}|HostnameVerifier\s*\{\s*\w+\s*,\s*\w+\s*->\s*true|override\s+fun\s+checkServerTrusted\s*\([^)]*\)\s*(?:\{\s*\}|=\s*Unit)`)),
		catRedirect.on(L,
			"get(\"/login\") {\n    val next = call.request.queryParameters[\"next\"]\n    call.respondRedirect(next!!)\n}\n",
			"get(\"/login\") {\n    val next = call.request.queryParameters[\"next\"]\n    call.respondRedirect(\"/dashboard\")\n}\n",
			s(`\.sendRedirect\s*\(|\brespondRedirect\s*\(|"redirect:"\s*\+|"redirect:\$`)),
		catRandom.on(L,
			"val resetToken = Random.nextLong().toString(16)\n",
			"val resetToken = SecureRandom().nextLong().toString(16)\n",
			sa(`\bjava\.util\.Random\s*\(|\bRandom\s*\(\s*\)|\bRandom\.next\w*\s*\(|\bMath\.random\s*\(`, tokenWords).onLine()),
		catXXE.on(L,
			"val dbf = DocumentBuilderFactory.newInstance()\nval doc = dbf.newDocumentBuilder().parse(call.receiveStream())\n",
			"val dbf = DocumentBuilderFactory.newInstance()\ndbf.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true)\nval doc = dbf.newDocumentBuilder().parse(call.receiveStream())\n",
			s(`(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\s*\(`)).inWindow(-1, `disallow-doctype-decl|FEATURE_SECURE_PROCESSING|isExpandEntityReferences\s*=\s*false|setExpandEntityReferences\s*\(\s*false|SUPPORT_DTD["']?\s*,\s*false|ACCESS_EXTERNAL_DTD`, ""),
		catWebViewBridge.on(L,
			"webView.settings.javaScriptEnabled = true\nwebView.addJavascriptInterface(Bridge(), \"Android\")\n",
			"webView.settings.javaScriptEnabled = true\nwebView.removeJavascriptInterface(\"Android\")\n",
			s(`\.addJavascriptInterface\s*\(|\bsetAllowUniversalAccessFromFileURLs\s*\(\s*true|\ballowUniversalAccessFromFileURLs\s*=\s*true`)),
		catJWT.on(L,
			"val jwt = JWT.decode(token)\n",
			"val jwt = JWT.require(algorithm).build().verify(token)\n",
			s(`\bJWT\.decode\s*\(|Algorithm\.none\s*\(\)|\.parseUnsecuredClaims\s*\(`)),
	}
}

func rustRules() []*codeRule {
	const L = LangRust
	return []*codeRule{
		catSQLi.on(L,
			"async fn find(Query(params): Query<Search>, State(db): State<PgPool>) -> String {\n    let sql = format!(\"SELECT * FROM users WHERE name = '{}'\", params.name);\n    sqlx::query(&sql).fetch_all(&db).await.unwrap();\n    String::new()\n}\n",
			"async fn find(Query(params): Query<Search>, State(db): State<PgPool>) -> String {\n    sqlx::query(\"SELECT * FROM users WHERE name = $1\").bind(&params.name).fetch_all(&db).await.unwrap();\n    String::new()\n}\n",
			sa(`\bformat!\s*\(`, `(?i)"\s*(?:select\s+[\w*]|insert\s+into\s|update\s+\w+\s+set\s|delete\s+from\s)`, `\{[^}]*\}`)),
		catCmd.on(L,
			"async fn ping(Query(q): Query<Host>) -> String {\n    let out = Command::new(\"sh\").arg(\"-c\").arg(format!(\"ping -c 1 {}\", q.host)).output().unwrap();\n    String::from_utf8_lossy(&out.stdout).into_owned()\n}\n",
			"async fn ping(Query(q): Query<Host>) -> String {\n    let out = Command::new(\"ping\").args([\"-c\", \"1\", \"example.org\"]).output().unwrap();\n    String::from_utf8_lossy(&out.stdout).into_owned()\n}\n",
			s(`\bCommand::new\s*\(`)),
		catPath.on(L,
			"async fn download(Path(name): Path<String>) -> Vec<u8> {\n    std::fs::read(format!(\"/srv/files/{}\", name)).unwrap()\n}\n",
			"async fn download(Path(name): Path<String>) -> Vec<u8> {\n    let safe = std::path::Path::new(&name).file_name().unwrap().to_owned();\n    std::fs::read(std::path::Path::new(\"/srv/files\").join(safe)).unwrap()\n}\n",
			s(`\bfs::(?:read_to_string|read|write|remove_file|remove_dir_all|copy|rename)\s*\(|\bFile::(?:open|create)\s*\(|\bNamedFile::open\s*\(|\bServeFile::new\s*\(`)),
		catSSRF.on(L,
			"async fn fetch(Query(q): Query<Target>) -> String {\n    reqwest::get(&q.url).await.unwrap().text().await.unwrap()\n}\n",
			"async fn fetch(Query(q): Query<Target>) -> String {\n    let _ = q;\n    reqwest::get(\"https://api.example.org/status\").await.unwrap().text().await.unwrap()\n}\n",
			s(`\breqwest::(?:blocking::)?get\s*\(|\bclient\.(?:get|post|put|delete|request)\s*\(|\bureq::(?:get|post)\s*\(`)).withNot(fixedURL),
		catCrypto.on(L,
			"let digest = md5::compute(password.as_bytes());\n",
			"let digest = Sha256::digest(password.as_bytes());\n",
			s(`\bmd5::compute\s*\(|\b(?:Md5|Sha1|Md4)::(?:new|digest)\s*\(|\bDes::new\w*\s*\(|\bEcb<`)),
		catTLS.on(L,
			"let client = reqwest::Client::builder().danger_accept_invalid_certs(true).build()?;\n",
			"let client = reqwest::Client::builder().add_root_certificate(ca).build()?;\n",
			s(`danger_accept_invalid_(?:certs|hostnames)\s*\(\s*true|\.dangerous\(\)\s*\.set_certificate_verifier\s*\(|set_verify\s*\(\s*SslVerifyMode::NONE`)),
		catRedirect.on(L,
			"async fn login(Query(q): Query<Next>) -> Redirect {\n    Redirect::to(&q.next)\n}\n",
			"async fn login(Query(q): Query<Next>) -> Redirect {\n    let _ = q;\n    Redirect::to(\"/dashboard\")\n}\n",
			s(`\bRedirect::(?:to|temporary|permanent|see_other)\s*\(|\bheader::LOCATION\s*,`)),
		catXSS.on(L,
			"async fn hello(Query(q): Query<Greeting>) -> Html<String> {\n    Html(format!(\"<h1>Hello {}</h1>\", q.name))\n}\n",
			"async fn hello(Query(q): Query<Greeting>) -> Html<String> {\n    Html(format!(\"<h1>Hello {}</h1>\", html_escape::encode_text(&q.name)))\n}\n",
			s(`\bHtml\s*\(|\.body\s*\(\s*format!\s*\(`)).withNot(escapes),
		catCORS.on(L,
			"let app = Router::new().route(\"/\", get(root)).layer(CorsLayer::permissive());\n",
			"let app = Router::new().route(\"/\", get(root)).layer(CorsLayer::new().allow_origin(\"https://app.example.com\".parse::<HeaderValue>().unwrap()));\n",
			s(`\bCorsLayer::(?:very_)?permissive\s*\(|\bCors::permissive\s*\(|\.allow_any_origin\s*\(|\.allow_origin\s*\(\s*(?:Any|cors::Any|AllowOrigin::any\(\))\s*\)|\.send_wildcard\s*\(`)),
		catUnsafeMemory.on(L,
			"fn item(items: &[u32], i: usize) -> u32 {\n    unsafe { *items.get_unchecked(i) }\n}\n",
			"fn item(items: &[u32], i: usize) -> u32 {\n    items.get(i).copied().unwrap_or(0)\n}\n",
			s(`\bmem::transmute\s*(?:::<[^>]*>)?\s*\(|\.get_unchecked(?:_mut)?\s*\(|\bslice::from_raw_parts(?:_mut)?\s*\(|\.set_len\s*\(|\bfrom_utf8_unchecked\s*\(`)),
		catJWT.on(L,
			"let mut validation = Validation::new(Algorithm::HS256);\nvalidation.insecure_disable_signature_validation();\n",
			"let validation = Validation::new(Algorithm::HS256);\nlet data = decode::<Claims>(&token, &key, &validation)?;\n",
			s(`\binsecure_disable_signature_validation\s*\(|\bdangerous_insecure_decode\w*\s*\(|\bvalidate_signature\s*=\s*false|\.insecure_decode\s*\(`)),
		catRandom.on(L,
			"let reset_token: u64 = SmallRng::seed_from_u64(42).gen();\n",
			"let reset_token: u64 = OsRng.next_u64();\n",
			sa(`\b(?:SmallRng|StdRng|ChaCha\w*Rng|Pcg\w*|XorShiftRng)::seed_from_u64\s*\(|\bfastrand::|\boorandom::`, tokenWords).onLine()),
	}
}

// cFamilyRules returns the C or C++ rules. The sinks are shared; the
// fixtures are written in each language's own style.
func cFamilyRules(L Lang) []*codeRule {
	type fx struct{ pos, neg string }
	pick := func(c, cpp fx) (string, string) {
		if L == LangCPP {
			return cpp.pos, cpp.neg
		}
		return c.pos, c.neg
	}
	var out []*codeRule
	add := func(c cat, c99, cpp fx, sinks ...sinkPat) *codeRule {
		pos, neg := pick(c99, cpp)
		r := c.on(L, pos, neg, sinks...)
		out = append(out, r)
		return r
	}

	add(catBufOverflow,
		fx{"void greet(const char *name) {\n    char buf[64];\n    strcpy(buf, name);\n    printf(\"%s\\n\", buf);\n}\n",
			"void greet(const char *name) {\n    char buf[64];\n    snprintf(buf, sizeof buf, \"%s\", name);\n    printf(\"%s\\n\", buf);\n}\n"},
		fx{"void greet(const std::string &name) {\n    char buf[64];\n    strcpy(buf, name.c_str());\n    std::cout << buf << std::endl;\n}\n",
			"void greet(const std::string &name) {\n    std::string buf = name;\n    std::cout << buf << std::endl;\n}\n"},
		s(`\b(?:strcpy|strcat|gets|wcscpy|wcscat|lstrcpy\w*|lstrcat\w*|StrCpy\w*|StrCat\w*)\s*\(`),
		sa(`\b(?:sprintf|vsprintf)\s*\(`, `%s`),
		sa(`\b(?:scanf|fscanf|sscanf)\s*\(`, `%s`))
	add(catFormatString,
		fx{"void log_request(int fd) {\n    char msg[256];\n    read(fd, msg, sizeof msg - 1);\n    printf(msg);\n}\n",
			"void log_request(int fd) {\n    char msg[256];\n    read(fd, msg, sizeof msg - 1);\n    printf(\"%s\", msg);\n}\n"},
		fx{"void log_line(const std::string &line) {\n    printf(line.c_str());\n}\n",
			"void log_line(const std::string &line) {\n    printf(\"%s\", line.c_str());\n}\n"},
		s(`\b(?:printf|vprintf)\s*\(\s*`+fmtArg+`\s*\)`),
		s(`\b(?:fprintf|vfprintf|dprintf|syslog)\s*\(\s*[^,()]+,\s*`+fmtArg+`\s*\)`),
		s(`\bsprintf\s*\(\s*\w+\s*,\s*`+fmtArg+`\s*\)`),
		s(`\bsnprintf\s*\(\s*\w+\s*,\s*[^,]+,\s*`+fmtArg+`\s*\)`))
	add(catCmd,
		fx{"int main(void) {\n    char cmd[256];\n    const char *host = getenv(\"QUERY_STRING\");\n    snprintf(cmd, sizeof cmd, \"ping -c 1 %s\", host);\n    system(cmd);\n    return 0;\n}\n",
			"int main(void) {\n    const char *host = getenv(\"QUERY_STRING\");\n    if (host == NULL) return 1;\n    system(\"ping -c 1 127.0.0.1\");\n    return 0;\n}\n"},
		fx{"int main() {\n    std::string host;\n    std::getline(std::cin, host);\n    std::system((\"ping -c 1 \" + host).c_str());\n}\n",
			"int main() {\n    std::string host;\n    std::getline(std::cin, host);\n    std::system(\"ping -c 1 127.0.0.1\");\n}\n"},
		s(`\b(?:system|popen|_popen|_wsystem|_wpopen|WinExec|ShellExecute\w*)\s*\(|\bexecl\w*\s*\(\s*"/bin/(?:ba)?sh"`))
	add(catSQLi,
		fx{"void find_user(sqlite3 *db, int fd) {\n    char name[64], q[256];\n    read(fd, name, sizeof name - 1);\n    snprintf(q, sizeof q, \"SELECT * FROM users WHERE name = '%s'\", name);\n    sqlite3_exec(db, q, NULL, NULL, NULL);\n}\n",
			"void find_user(sqlite3 *db, int fd) {\n    char name[64];\n    sqlite3_stmt *st;\n    read(fd, name, sizeof name - 1);\n    sqlite3_prepare_v2(db, \"SELECT * FROM users WHERE name = ?\", -1, &st, NULL);\n    sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);\n}\n"},
		fx{"void find_user(sqlite3 *db, const httplib::Request &req) {\n    std::string name = req.get_param_value(\"name\");\n    std::string q = \"SELECT * FROM users WHERE name = '\" + name + \"'\";\n    sqlite3_exec(db, q.c_str(), nullptr, nullptr, nullptr);\n}\n",
			"void find_user(sqlite3 *db, const httplib::Request &req) {\n    std::string name = req.get_param_value(\"name\");\n    sqlite3_stmt *st;\n    sqlite3_prepare_v2(db, \"SELECT * FROM users WHERE name = ?\", -1, &st, nullptr);\n    sqlite3_bind_text(st, 1, name.c_str(), -1, SQLITE_TRANSIENT);\n}\n"},
		sa(`\b(?:sprintf|snprintf|asprintf)\s*\(`, `(?i)"\s*(?:select\s|insert\s+into\s|update\s+\w+\s+set\s|delete\s+from\s)[^"]*%s`),
		sa(sqlStart, sqlInterp, sqlContext),
		s(`\b(?:sqlite3_exec|mysql_query|mysql_real_query|PQexec|SQLExecDirect\w*)\s*\(\s*[^,()]+,\s*[A-Za-z_]`))
	add(catPath,
		fx{"int main(void) {\n    char path[512];\n    const char *name = getenv(\"QUERY_STRING\");\n    snprintf(path, sizeof path, \"/var/www/files/%s\", name);\n    FILE *f = fopen(path, \"r\");\n    return f == NULL;\n}\n",
			"int main(void) {\n    const char *name = getenv(\"QUERY_STRING\");\n    if (name == NULL || strchr(name, '/') != NULL) return 1;\n    FILE *f = fopen(\"/var/www/files/index.html\", \"r\");\n    return f == NULL;\n}\n"},
		fx{"void download(const httplib::Request &req, httplib::Response &res) {\n    std::string name = req.get_param_value(\"file\");\n    std::ifstream in(\"/srv/files/\" + name);\n}\n",
			"void download(const httplib::Request &req, httplib::Response &res) {\n    std::string name = std::filesystem::path(req.get_param_value(\"file\")).filename().string();\n    std::ifstream in(\"/srv/files/\" + name);\n}\n"},
		s(`\b(?:fopen|freopen|_wfopen|open|unlink|remove|opendir|CreateFile\w*)\s*\(|\bstd::(?:ifstream|ofstream|fstream)\b|\bstd::filesystem::(?:remove|remove_all|copy|rename)\s*\(`))
	add(catCrypto,
		fx{"unsigned char digest[16];\nMD5((const unsigned char *)password, strlen(password), digest);\n",
			"unsigned char digest[32];\nSHA256((const unsigned char *)password, strlen(password), digest);\n"},
		fx{"unsigned char digest[MD5_DIGEST_LENGTH];\nMD5(reinterpret_cast<const unsigned char *>(pw.data()), pw.size(), digest);\n",
			"unsigned char digest[SHA256_DIGEST_LENGTH];\nSHA256(reinterpret_cast<const unsigned char *>(pw.data()), pw.size(), digest);\n"},
		s(`\b(?:MD5|MD4|SHA1)(?:_Init|_Update|_Final)?\s*\(|\bEVP_(?:md5|md4|sha1|des_\w+|rc4|bf_\w+|aes_\d+_ecb)\s*\(|\bDES_\w*crypt\w*\s*\(`))
	add(catTLS,
		fx{"curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);\n",
			"curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);\n"},
		fx{"ctx.set_verify_mode(boost::asio::ssl::verify_none);\n",
			"ctx.set_verify_mode(boost::asio::ssl::verify_peer);\n"},
		s(`\bSSL_(?:CTX_)?set_verify\s*\(\s*[^,]+,\s*SSL_VERIFY_NONE\b|\bset_verify_mode\s*\(\s*(?:boost::asio::)?ssl::verify_none\b|\benable_server_certificate_verification\s*\(\s*false`),
		sa(`\bCURLOPT_SSL_VERIFY(?:PEER|HOST)\b`, `^CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*0L?\s*\)`))
	add(catRandom,
		fx{"int session_token = rand();\n",
			"unsigned char session_token[32];\nRAND_bytes(session_token, sizeof session_token);\n"},
		fx{"std::string reset_token = std::to_string(std::rand());\n",
			"std::random_device rd;\nstd::string reset_token = to_hex(secure_random_bytes(32));\n"},
		sa(`\b(?:rand|random|drand48|lrand48|mrand48)\s*\(\s*\)|\bstd::(?:mt19937(?:_64)?|minstd_rand0?|default_random_engine)\b`, tokenWords).onLine())
	add(catTempFile,
		fx{"char name[L_tmpnam];\ntmpnam(name);\nFILE *f = fopen(name, \"w\");\n",
			"char name[] = \"/tmp/upload-XXXXXX\";\nint fd = mkstemp(name);\n"},
		fx{"std::string name = std::tmpnam(nullptr);\nstd::ofstream out(name);\n",
			"char name[] = \"/tmp/upload-XXXXXX\";\nint fd = mkstemp(name);\n"},
		s(`\b(?:tmpnam|tmpnam_r|tmpnam_s|tempnam|mktemp|_mktemp|_mktemp_s)\s*\(`))
	add(catAllocOverflow,
		fx{"struct item *load_items(int fd) {\n    uint32_t count;\n    read(fd, &count, sizeof count);\n    struct item *items = malloc(count * sizeof(struct item));\n    return items;\n}\n",
			"struct item *load_items(int fd) {\n    uint32_t count;\n    read(fd, &count, sizeof count);\n    if (count > MAX_ITEMS) return NULL;\n    struct item *items = calloc(count, sizeof(struct item));\n    return items;\n}\n"},
		fx{"Item *load_items(int fd) {\n    uint32_t count;\n    read(fd, &count, sizeof count);\n    Item *items = static_cast<Item *>(malloc(count * sizeof(Item)));\n    return items;\n}\n",
			"std::vector<Item> load_items(int fd) {\n    uint32_t count;\n    read(fd, &count, sizeof count);\n    if (count > kMaxItems) return {};\n    return std::vector<Item>(count);\n}\n"},
		s(`\b(?:malloc|alloca|realloc|kmalloc|HeapAlloc)\s*\([^;]*\*`))
	return out
}
