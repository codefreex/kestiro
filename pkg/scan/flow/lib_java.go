// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"regexp"
	"strings"
)

// ctKey is a hidden variable that holds the response's content type.
const ctKey = "\x00ct"

// ---------------------------------------------------------------- sources

var javaRequestReads = map[string]bool{"getParameter": true, "getParameterValues": true, "getParameterMap": true, "getParameterNames": true,
	"getHeader": true, "getHeaders": true, "getHeaderNames": true, "getQueryString": true, "getCookies": true, "getInputStream": true, "getReader": true,
	"getPathInfo": true, "getRequestURI": true, "getRequestURL": true, "getPart": true, "getParts": true, "getFile": true, "getFiles": true,
	"getPathTranslated": true, "getRemoteUser": true, "getFileMap": true, "getMultiFileMap": true, "getQueryParams": true, "getURI": true,
	"getRequestPathInfo": true}

// Parameters filled from the request by Spring, JAX-RS and friends.
var javaInputAnn = map[string]bool{"RequestParam": true, "PathVariable": true, "RequestBody": true, "RequestHeader": true, "CookieValue": true,
	"ModelAttribute": true, "RequestPart": true, "MatrixVariable": true, "QueryParam": true, "PathParam": true, "FormParam": true, "HeaderParam": true,
	"CookieParam": true, "BeanParam": true, "MatrixParam": true, "FormDataParam": true, "QueryValue": true, "Header": true, "Body": true,
	"QueryParameter": true}

func (e *engine) javaSource(c *callCtx) (val, bool) {
	switch c.typ {
	case "HttpServletRequest", "ServletRequest", "HttpServletRequestWrapper", "ServerHttpRequest", "MultipartHttpServletRequest", "MultipartRequest", "WebRequest", "NativeWebRequest", "StaplerRequest", "StaplerRequest2", "SlingHttpServletRequest":
		if !javaRequestReads[c.name] {
			return val{}, false
		}
		v := val{t: e.origin(c.fr, c.x.Line, "request."+c.name+"()"), typ: "String"}
		switch c.name {
		case "getParameterValues":
			v.typ = "String[]"
		case "getCookies":
			v.typ = "Cookie[]"
		case "getParameterMap", "getFileMap", "getMultiFileMap", "getQueryParams":
			v.typ = "Map"
		case "getInputStream":
			v.typ = "InputStream"
		case "getReader":
			v.typ = "BufferedReader"
		case "getHeaders", "getHeaderNames", "getParameterNames":
			v.typ = "Enumeration"
		case "getPart", "getFile":
			v.typ = "Part"
		}
		return v, true
	case "ExternalContext":
		// JavaServer Faces: the request as the faces context sees it.
		switch c.name {
		case "getRequestParameterMap", "getRequestParameterValuesMap", "getRequestHeaderMap", "getRequestHeaderValuesMap", "getRequestCookieMap", "getRequestPathInfo", "getRequestParameterNames":
			v := val{t: e.origin(c.fr, c.x.Line, "externalContext."+c.name+"()"), typ: "String"}
			if strings.HasSuffix(c.name, "Map") {
				v.typ = "Map"
			}
			return v, true
		}
	case "Part", "MimeBodyPart", "BodyPart", "MimePart":
		// An e-mail attachment's name is chosen by its sender.
		if c.name == "getFileName" {
			t := e.origin(c.fr, c.x.Line, "an attachment's file name")
			return val{t: cleaned(t, allSinks&^Path), typ: "String"}, true
		}
	case "Metadata":
		// The name an embedded document gives itself (Apache Tika).
		if c.name == "get" && len(c.x.L) == 1 && strings.Contains(strings.ToUpper(dotted(c.x.L[0])), "RESOURCE_NAME") {
			t := e.origin(c.fr, c.x.Line, "an embedded document's name")
			return val{t: cleaned(t, allSinks&^Path), typ: "String"}, true
		}
	case "ZipEntry", "ArchiveEntry", "ZipArchiveEntry", "TarArchiveEntry", "JarEntry", "TarEntry", "JarArchiveEntry", "SevenZArchiveEntry", "FileHeader":
		// Names inside an archive are chosen by whoever made the archive.
		if c.name == "getName" || c.name == "getFileName" || c.name == "getLinkName" {
			t := e.origin(c.fr, c.x.Line, "an archive entry's name")
			return val{t: cleaned(t, allSinks&^Path), typ: "String"}, true
		}
	}
	return val{}, false
}

// ------------------------------------------------------------- sanitizers

var cleanNames = map[string]Sink{
	"encodeForHTML": XSS, "encodeForHTMLAttribute": XSS, "encodeForJavaScript": XSS, "encodeForCSS": XSS, "encodeForXML": XSS, "encodeForXMLAttribute": XSS,
	"htmlEscape": XSS, "escapeHtml": XSS, "escapeHtml3": XSS, "escapeHtml4": XSS, "escapeXml": XSS, "escapeXml10": XSS, "escapeXml11": XSS, "forHtml": XSS,
	"forHtmlContent": XSS, "forHtmlAttribute": XSS, "forJavaScript": XSS, "forXml": XSS, "escapeEcmaScript": XSS, "javaScriptEscape": XSS, "escapeHTML": XSS,
	"encodeForURL": XSS | Path | Redirect, "forUriComponent": XSS | Path, "urlEncode": XSS | Path,
	"encodeForLDAP": LDAP, "encodeForDN": LDAP, "filterEncode": LDAP, "nameEncode": LDAP, "escapeLDAPSearchFilter": LDAP, "encodeValue": LDAP, "rdnValue": LDAP,
	"encodeForXPath": XPath, "encodeForSQL": SQL, "escapeSql": SQL, "encodeForOS": Command,
	"quoteReplacement": 0, "randomUUID": allSinks, "getExtension": Path, "sanitize": XSS | Path, "sanitizeFilename": Path, "sanitizeFileName": Path,
	"digest": allSinks, "hash": allSinks, "hashCode": allSinks, "encodeHex": allSinks, "encodeHexString": allSinks,
}

// sanitizer models functions whose result is safe for some sinks. Names
// that only mean something on a certain class are checked with it.
func (e *engine) sanitizer(c *callCtx) (val, bool) {
	in := e.argTaint(c)
	if c.has {
		in = unionT(in, c.st.all(c.recv))
	}
	s, ok := cleanNames[c.name]
	switch c.name {
	case "parseInt", "parseLong", "parseDouble", "parseFloat", "parseBoolean", "parseShort", "intValue", "longValue", "fromString", "toInt", "toLong", "toDouble":
		return val{typ: "int"}, true
	case "valueOf":
		if numericType(c.typ) {
			return val{typ: c.typ}, true
		}
	case "encode":
		if c.typ == "URLEncoder" || c.typ == "UriUtils" {
			s, ok = XSS|Path|SSRF, true
		}
	case "escape":
		s, ok = XSS, true
		if strings.Contains(c.typ, "Ldap") {
			s = LDAP
		}
	case "getName":
		if c.typ == "FilenameUtils" {
			s, ok = Path, true
		} else if c.typ == "File" || c.typ == "Path" {
			s, ok = Path, true
		}
	case "getFileName", "getBaseName":
		s, ok = Path, c.typ == "FilenameUtils" || c.typ == "Path" || c.typ == "StringUtils"
	case "clean":
		s, ok = XSS, c.typ == "Jsoup" || c.typ == "Cleaner"
	case "replaceAll", "replace":
		if len(c.args) == 2 && c.args[0].c != nil && c.args[1].c != nil {
			if k := replaced(c.args[0].c.s, c.args[1].c.text(), c.name == "replaceAll"); k != 0 {
				s, ok = k, true
			}
		}
	}
	if !ok {
		return val{}, false
	}
	return val{t: cleaned(in, s), typ: "String"}, true
}

var negClass = regexp.MustCompile(`^\(?\[\^([^\]]*)\]\)?[+*]?$`)

// replaced returns the sinks a text is safe for after every match of from
// was replaced by to.
func replaced(from, to string, isRe bool) Sink {
	if isRe {
		if m := negClass.FindStringSubmatch(from); m != nil && !strings.ContainsAny(m[1], `'"<>;/|&(.`) && !strings.Contains(m[1], `\\`) {
			return allSinks
		}
	}
	switch from {
	case "'":
		if to != "'" {
			return SQL | XPath
		}
	case "<":
		return XSS
	case "/", "\\", "[/\\\\]":
		return Path
	}
	return 0
}

// ------------------------------------------------------------------ sinks

type sinkSpec struct {
	types string // "|"-separated, with bars at both ends
	args  []int  // nil: every argument
	s     Sink
	recv  bool // the receiver itself must be untrusted
}

var javaCallSinks = map[string][]sinkSpec{}

func addSinks(s Sink, types string, args []int, names ...string) {
	for _, n := range names {
		javaCallSinks[n] = append(javaCallSinks[n], sinkSpec{types: "|" + types + "|", args: args, s: s})
	}
}

func addRecvSinks(s Sink, types string, names ...string) {
	for _, n := range names {
		javaCallSinks[n] = append(javaCallSinks[n], sinkSpec{types: "|" + types + "|", s: s, recv: true})
	}
}

func init() {
	first := []int{0}
	addSinks(SQL, "Statement|PreparedStatement|CallableStatement", first, "execute", "executeQuery", "executeUpdate", "executeLargeUpdate", "addBatch")
	addSinks(SQL, "Connection", first, "prepareStatement", "prepareCall", "nativeSQL")
	addSinks(SQL, "JdbcTemplate|JdbcOperations|NamedParameterJdbcTemplate|NamedParameterJdbcOperations|SimpleJdbcTemplate", first,
		"query", "queryForObject", "queryForList", "queryForMap", "queryForRowSet", "queryForInt", "queryForLong", "queryForStream", "update", "execute", "batchUpdate")
	addSinks(SQL, "EntityManager|Session|StatelessSession|JpaEntityManager|SessionImplementor|PersistenceManager", first, "createQuery", "createNativeQuery", "createSQLQuery", "newQuery")
	addSinks(SQL, "QueryRunner", nil, "query", "update", "batch", "execute")
	addSinks(Command, "Runtime", nil, "exec")
	addSinks(Command, "ProcessBuilder", nil, "command")
	addSinks(Command, "CommandLine", first, "parse")
	addSinks(LDAP, "DirContext|InitialDirContext|LdapContext|InitialLdapContext|EventDirContext|LdapTemplate|LdapOperations|LDAPConnection", []int{0, 1}, "search", "searchForObject", "findByDn", "searchForContext")
	addSinks(XPath, "XPath|XPathExpression|XPathFactory|DOMXPath|Node|Document", first, "evaluate", "compile", "selectNodes", "selectSingleNode", "createXPath")
	addSinks(Trust, "HttpSession", []int{0, 1}, "setAttribute", "putValue")
	addSinks(XSS, "ResponseWriter|JspWriter|ServletOutputStream", nil, "write", "print", "println", "printf", "format", "append")
	addSinks(Redirect, "HttpServletResponse", first, "sendRedirect")
	addSinks(Code, "ScriptEngine|Compilable", first, "eval", "compile")
	addSinks(Code, "GroovyShell|GroovyClassLoader|Eval|SimpleTemplateEngine|GroovyScriptEngine", first, "evaluate", "parse", "parseClass", "me", "createTemplate", "run")
	addSinks(Code, "ExpressionParser|SpelExpressionParser|TemplateAwareExpressionParser", first, "parseExpression", "parseRaw")
	addSinks(Code, "Ognl|OgnlUtil|MVEL|ELProcessor|JexlEngine|JexlBuilder|Interpreter|BshInterpreter|Jexl", first, "getValue", "setValue", "parseExpression", "eval", "executeExpression", "compileExpression", "createExpression", "createScript", "compile")
	addSinks(Code, "ExpressionFactory", []int{1}, "createValueExpression", "createMethodExpression")
	addSinks(Code, "Velocity|VelocityEngine", []int{3}, "evaluate")
	addSinks(Code, "ConstraintValidatorContext", first, "buildConstraintViolationWithTemplate")
	addRecvSinks(SSRF, "URL|URI", "openStream", "openConnection", "getContent")
	addSinks(SSRF, "RestTemplate|RestOperations", first, "getForObject", "getForEntity", "postForObject", "postForEntity", "exchange", "execute", "put", "delete")
	addSinks(Deserialize, "XStream|Yaml|XMLDecoder|Kryo|Hessian2Input", first, "fromXML", "load", "loadAll", "loadAs")
	addRecvSinks(Deserialize, "ObjectInputStream|XMLDecoder", "readObject", "readUnshared")
	addSinks(Path, "Files", nil, "newInputStream", "newOutputStream", "newBufferedReader", "newBufferedWriter", "readAllBytes", "readAllLines", "readString", "lines", "write", "writeString", "copy", "move", "delete", "deleteIfExists", "createFile", "createDirectory", "createDirectories", "exists", "list", "walk", "size")
	addSinks(Path, "FileUtils|FileSystemUtils|FileCopyUtils", nil, "readFileToString", "readFileToByteArray", "openInputStream", "openOutputStream", "writeStringToFile", "writeByteArrayToFile", "copyFile", "copyInputStreamToFile", "deleteQuietly", "forceDelete", "deleteDirectory", "moveFile", "copy", "readLines", "deleteRecursively", "copyURLToFile", "touch", "forceMkdir")
	addSinks(Path, "ServletContext|ExternalContext", first, "getResourceAsStream", "getResource", "getRealPath", "getResourcePaths")
	addSinks(Path, "ClassLoader|URLClassLoader", first, "getResource", "getResourceAsStream", "getResources")
	addSinks(Path, "ResourceResolver", first, "getResource", "resolve")
	addSinks(Path, "FileSystem|DistributedFileSystem|LocalFileSystem|FileContext", first, "mkdirs", "create", "createNewFile", "open", "delete", "rename", "append", "listStatus", "copyFromLocalFile", "copyToLocalFile", "moveFromLocalFile")
	addSinks(Path, "HttpServletRequest|ServletRequest|ServletContext", first, "getRequestDispatcher")
	addSinks(Command, "DefaultExecutor|Executor|DaemonExecutor", first, "execute")
	addSinks(Code, "ValueStack|OgnlValueStack", first, "findValue", "findString", "setValue", "setParameter")
	addSinks(Code, "TextParseUtil", first, "translateVariables", "translateVariablesCollection")
	// A JDBC URL picks the driver and its options; some options load
	// classes, run scripts or read files.
	addSinks(Code, "DriverManager", first, "getConnection")
	addSinks(Code, "HikariConfig|HikariDataSource|DruidDataSource|BasicDataSource|ComboPooledDataSource|DriverManagerDataSource|PGSimpleDataSource|MysqlDataSource", first, "setJdbcUrl", "setUrl", "setURL")
	addSinks(SSRF, "Jsoup", first, "connect")
	addSinks(SSRF, "HttpRequest", first, "newBuilder")
	addSinks(SSRF, "WebClient", first, "create")
	addRecvSinks(Path, "File|ResolvedPath|Path", "exists", "delete", "createNewFile", "mkdir", "mkdirs", "list", "listFiles", "canRead", "canWrite", "canExecute", "length", "renameTo", "isFile", "isDirectory", "deleteOnExit", "toFile", "setLastModified")
}

var javaNewSink = map[string]sinkSpec{
	"FileInputStream": {s: Path}, "FileOutputStream": {s: Path}, "FileReader": {s: Path}, "FileWriter": {s: Path}, "RandomAccessFile": {s: Path},
	"ZipFile": {s: Path}, "JarFile": {s: Path}, "FileSystemResource": {s: Path}, "PrintWriter": {s: Path, args: []int{0}}, "PrintStream": {s: Path, args: []int{0}},
	"ProcessBuilder": {s: Command}, "HttpGet": {s: SSRF}, "HttpPost": {s: SSRF}, "HttpPut": {s: SSRF}, "HttpDelete": {s: SSRF}, "HttpHead": {s: SSRF},
	"RedirectView": {s: Redirect}, "GroovyCodeSource": {s: Code}, "ClassPathResource": {s: Path, args: []int{0}}, "UrlResource": {s: SSRF, args: []int{0}},
	"Template": {s: Code, args: []int{1}}, "SimpleJdbcCall": {s: SQL}, "InitialDirContext": {},
}

func (e *engine) javaSinks(c *callCtx) {
	for _, s := range javaCallSinks[c.name] {
		if !strings.Contains(s.types, "|"+c.typ+"|") {
			continue
		}
		if s.recv {
			e.report(c, s.s, c.st.all(c.recv))
			continue
		}
		if s.s == XSS && !htmlResponse(c.st) {
			continue
		}
		for i, a := range c.args {
			if s.args != nil && !hasInt(s.args, i) {
				continue
			}
			if s.s == Path && (a.typ == "InputStream" || a.typ == "OutputStream" || a.typ == "byte[]" || c.name == "write" && i > 0) {
				continue
			}
			if s.s == Trust && i == 1 && c.st.h[a.o] != nil && c.st.h[a.o].k == oInst {
				continue
			}
			e.report(c, s.s, c.st.all(a))
		}
	}
	e.javaWeak(c)
}

func (e *engine) javaNewSinks(c *callCtx) {
	if c.typ == "Random" && len(c.args) <= 1 {
		if f := c.fr.file.Imports["Random"]; f == "" || strings.HasPrefix(f, "java.") {
			e.flag(c, WeakRandom, "java.util.Random")
		}
	}
	s, ok := javaNewSink[c.typ]
	if !ok || s.s == 0 {
		return
	}
	for i, a := range c.args {
		if s.args != nil && !hasInt(s.args, i) {
			continue
		}
		if s.s == Path {
			switch a.typ {
			case "File", "String", "Path", "ResolvedPath", "", "Html", "URI":
			default:
				continue
			}
		}
		e.report(c, s.s, c.st.all(a))
	}
}

func htmlResponse(st *state) bool {
	ct, ok := st.v[ctKey]
	if !ok || ct.c == nil {
		return true
	}
	s := strings.ToLower(ct.c.s)
	return s == "" || strings.Contains(s, "html") || strings.Contains(s, "svg") || strings.Contains(s, "xml")
}

func hasInt(xs []int, n int) bool {
	for _, x := range xs {
		if x == n {
			return true
		}
	}
	return false
}

// javaWeak reports weak algorithms and settings, which need no untrusted
// data: only the name or flag that is really used counts.
func (e *engine) javaWeak(c *callCtx) {
	k := c.arg(0).c
	switch {
	case c.name == "getInstance" && c.typ == "MessageDigest" && k != nil:
		if weakHash(k.text()) {
			e.flag(c, WeakHash, k.text())
		}
	case c.typ == "DigestUtils" && (strings.HasPrefix(c.name, "md5") || strings.HasPrefix(c.name, "md2") || strings.HasPrefix(c.name, "sha1") || c.name == "sha" || c.name == "shaHex" || c.name == "getMd5Digest" || c.name == "getSha1Digest"):
		e.flag(c, WeakHash, c.name)
	case c.name == "getInstance" && c.typ == "Cipher" && k != nil:
		if weakCipher(k.text()) {
			e.flag(c, WeakCipher, k.text())
		}
	case c.name == "random" && c.typ == "Math":
		e.flag(c, WeakRandom, "Math.random()")
	case c.name == "setSecure" && c.typ == "Cookie":
		if o := c.st.h[c.recv.o]; o != nil && k != nil {
			n := c.st.edit(c.recv.o)
			if n.keys == nil {
				n.keys = map[string]val{}
			}
			n.keys["\x00secure"] = val{c: k}
		}
	case c.name == "addCookie" && len(c.args) == 1:
		if o := c.st.h[c.args[0].o]; o != nil && c.args[0].typ == "Cookie" {
			if v, ok := o.keys["\x00secure"]; !ok || v.c != nil && !v.c.truth() {
				e.flag(c, InsecureCookie, "Secure flag not set")
			}
		}
	}
}

func weakHash(a string) bool {
	switch strings.ToUpper(strings.ReplaceAll(a, "-", "")) {
	case "MD2", "MD4", "MD5", "SHA", "SHA1":
		return true
	}
	return false
}

func weakCipher(a string) bool {
	a = strings.ToUpper(a)
	alg := a
	if i := strings.IndexByte(a, '/'); i >= 0 {
		alg = a[:i]
	}
	switch alg {
	case "DES", "DESEDE", "TRIPLEDES", "3DES", "RC2", "RC4", "ARCFOUR", "BLOWFISH", "DESEDEWRAP":
		return true
	case "AES":
		return a == "AES" || strings.Contains(a, "/ECB/") // the default mode is ECB
	}
	return false
}

// ---------------------------------------------------------------- library

var javaRetType = map[string]string{"createStatement": "Statement", "prepareStatement": "PreparedStatement", "prepareCall": "CallableStatement",
	"getRuntime": "Runtime", "getSession": "HttpSession", "getConnection": "Connection", "newXPath": "XPath", "getEngineByName": "ScriptEngine",
	"getEngineByExtension": "ScriptEngine", "getEngineByMimeType": "ScriptEngine", "openConnection": "URLConnection", "toPath": "Path", "getParentFile": "File", "toFile": "File",
	"getCanonicalPath": "ResolvedPath", "toRealPath": "ResolvedPath", "normalize": "ResolvedPath", "getCanonicalFile": "ResolvedPath", "getAbsoluteFile": "File",
	"getNextEntry": "ZipEntry", "getEntry": "ZipEntry", "getNextTarEntry": "TarArchiveEntry", "getNextZipEntry": "ZipArchiveEntry", "getNextJarEntry": "JarEntry",
	"getServletContext": "ServletContext", "getExternalContext": "ExternalContext", "getResourceResolver": "ResourceResolver", "resolve": "Path", "getCurrentSession": "Session", "openSession": "Session", "getEntityManager": "EntityManager",
	"getRequest": "HttpServletRequest", "getResponse": "HttpServletResponse", "getHttpServletRequest": "HttpServletRequest", "getHttpServletResponse": "HttpServletResponse",
	"currentTimeMillis": "long", "nanoTime": "long", "getBytes": "byte[]", "toUri": "URI", "toURL": "URL", "toURI": "URI", "create": ""}

func resultType(c *callCtx) string {
	if t, ok := javaRetType[c.name]; ok && (c.fr.file.Lang == "java" || c.fr.file.Lang == "kotlin") {
		if c.name == "getSession" && len(c.args) == 1 && c.args[0].typ != "boolean" && c.args[0].typ != "" {
			return ""
		}
		return t
	}
	switch c.name {
	case "toString", "trim", "substring", "toUpperCase", "toLowerCase", "concat", "join", "format", "replace", "replaceAll", "replaceFirst", "strip", "getName", "getValue", "getMessage", "getPath", "getAbsolutePath", "decode", "readLine", "nextLine", "intern", "repeat":
		return "String"
	case "getInstance", "newInstance", "getDefault", "newFactory":
		return c.typ
	case "split":
		return "String[]"
	case "size", "length", "nextInt", "read", "ordinal":
		return "int"
	}
	return ""
}

var javaCollections = map[string]objKind{"ArrayList": oList, "LinkedList": oList, "Vector": oList, "Stack": oList, "ArrayDeque": oList, "HashSet": oList, "TreeSet": oList,
	"LinkedHashSet": oList, "CopyOnWriteArrayList": oList, "PriorityQueue": oList, "HashMap": oMap, "TreeMap": oMap, "LinkedHashMap": oMap, "Hashtable": oMap,
	"ConcurrentHashMap": oMap, "Properties": oMap, "LinkedMultiValueMap": oMap, "ModelMap": oMap, "IdentityHashMap": oMap, "WeakHashMap": oMap}

func (e *engine) javaNew(c *callCtx) val {
	st := c.st
	if k, ok := javaCollections[c.typ]; ok {
		v := e.newObj(st, k, c.typ)
		if len(c.args) == 1 {
			src := st.h[c.args[0].o]
			n := st.h[v.o]
			switch {
			case src != nil && src.k == k:
				cp := src.copy()
				cp.k = k
				st.h[v.o] = cp
			case len(st.all(c.args[0])) > 0:
				n.rest.t = st.all(c.args[0])
				n.ordered = false
			}
		}
		return v
	}
	switch c.typ {
	case "StringBuilder", "StringBuffer", "StringWriter", "ByteArrayOutputStream", "StringJoiner", "CharArrayWriter":
		v := e.newObj(st, oBuilder, c.typ)
		n := st.h[v.o]
		n.rest.typ = "String"
		if len(c.args) == 1 && c.args[0].typ != "int" && c.args[0].typ != "" || len(c.args) == 1 && len(c.args[0].t) > 0 {
			n.rest.t, n.rest.c = st.all(c.args[0]), c.args[0].c
			if c.args[0].typ == "Html" {
				n.rest.typ = "Html"
			}
		} else if len(c.args) == 0 {
			n.rest.c = kStr("")
		}
		return v
	case "Cookie":
		v := val{o: e.alloc(st, &obj{k: oInst, keys: map[string]val{}, rest: val{t: e.argTaint(c)}}), typ: "Cookie"}
		return v
	case "String":
		v := val{t: e.argTaint(c), typ: "String"}
		if len(c.args) == 1 {
			v.c = c.args[0].c
		} else if len(c.args) == 0 {
			v.c = kStr("")
		}
		return v
	case "PrintWriter", "OutputStreamWriter", "BufferedWriter", "PrintStream", "BufferedOutputStream":
		if c.arg(0).typ == "ResponseWriter" {
			return c.arg(0)
		}
	case "SecureRandom":
		return val{typ: c.typ}
	}
	e.callbacks(c)
	v := val{t: e.argTaint(c), typ: c.typ}
	if c.typ == "File" && len(c.args) == 2 {
		v.t = unionT(st.all(c.args[0]), joined(st.all(c.args[1])))
	}
	return v
}

func (e *engine) javaLib(c *callCtx) (val, bool) {
	st := c.st
	switch c.name {
	case "resolve", "resolveSibling": // folder.resolve(name)
		if c.has && len(c.args) == 1 {
			return val{t: unionT(st.all(c.recv), joined(st.all(c.args[0]))), typ: "Path"}, true
		}
	case "get", "of":
		if (c.typ == "Paths" || c.typ == "Path") && !c.has {
			v := val{t: e.argTaint(c), typ: "Path"}
			if len(c.args) > 1 {
				v.t = joined(v.t)
			}
			return v, true
		}
	}
	switch c.typ {
	case "HttpServletResponse", "ServletResponse":
		switch c.name {
		case "getWriter", "getOutputStream":
			return val{typ: "ResponseWriter"}, true
		case "setContentType":
			st.v[ctKey] = c.arg(0)
			return val{}, true
		case "setHeader", "addHeader":
			if k := c.arg(0).c; k != nil {
				switch strings.ToLower(k.s) {
				case "content-type":
					st.v[ctKey] = c.arg(1)
				case "location":
					e.report(c, Redirect, st.all(c.arg(1)))
				}
			}
			return val{}, true
		}
	case "ResponseWriter":
		return val{typ: "ResponseWriter"}, true // out.append(..).append(..)
	case "Arrays", "List", "Set", "Collections", "Stream", "ImmutableList", "ImmutableSet":
		if !c.has && (c.name == "asList" || c.name == "of" || c.name == "singletonList" || c.name == "singleton" || c.name == "copyOf" || c.name == "unmodifiableList" || c.name == "unmodifiableSet") {
			if len(c.args) == 1 && st.h[c.args[0].o] != nil {
				return c.args[0], true
			}
			v := e.newObj(st, oList, "List")
			st.h[v.o].list = append([]val(nil), c.args...)
			return v, true
		}
	case "Map", "ImmutableMap":
		if !c.has && c.name == "of" {
			v := e.newObj(st, oMap, "Map")
			for i := 0; i+1 < len(c.args); i += 2 {
				e.store(st, v, c.args[i].c, c.args[i+1])
			}
			return v, true
		}
	case "System":
		switch c.name {
		case "getProperty", "getenv", "lineSeparator":
			return val{typ: "String"}, true
		case "arraycopy":
			e.taintExpr(c, argExpr(c, 2), st.all(c.arg(0)))
			return val{}, true
		}
	case "SecureRandom", "Math", "Random", "ThreadLocalRandom", "Logger", "Log", "LOG", "LOGGER":
		return val{typ: "int"}, true
	case "Statement", "PreparedStatement", "CallableStatement", "Connection", "JdbcTemplate", "EntityManager", "ResultSet", "Query", "TypedQuery":
		// What a database or directory returns is not the request.
		return val{typ: resultType(c)}, true
	case "HttpSession":
		if c.name == "getAttribute" || c.name == "getValue" {
			return val{}, true
		}
	case "Class", "ClassLoader", "Thread":
		if c.name == "getResourceAsStream" && c.arg(0).c != nil {
			return val{typ: "ConstStream", c: c.arg(0).c}, true
		}
	case "String":
		if !c.has && (c.name == "format" || c.name == "join") {
			out := val{t: joined(e.argTaint(c)), typ: "String"}
			if len(c.args) > 0 && htmlText(c.args[0].c) {
				out.typ = "Html"
			}
			return out, true
		}
		if !c.has && (c.name == "valueOf" || c.name == "copyValueOf") {
			return val{t: st.all(c.arg(0)), c: c.arg(0).c, typ: "String"}, true
		}
	case "PropertyResourceBundle", "ResourceBundle":
		return val{typ: "String"}, true
	}
	if c.name == "getResourceAsStream" && len(c.args) == 1 && c.args[0].c != nil {
		return val{typ: "ConstStream", c: c.args[0].c}, true
	}
	// A read into a buffer the caller passed in.
	if (c.name == "read" || c.name == "readFully" || c.name == "getChars") && len(c.args) > 0 {
		if ts := st.all(c.recv); len(ts) > 0 {
			i := 0
			if c.name == "getChars" {
				i = 2
			}
			e.taintExpr(c, argExpr(c, i), ts)
			return val{typ: "int"}, true
		}
	}
	if c.recv.c != nil && c.recv.c.k == 's' {
		if k, t := stringMethod(c); k != nil {
			return val{c: k, typ: t}, true
		}
	}
	return val{}, false
}

func argExpr(c *callCtx, i int) *expr {
	if i < len(c.x.L) {
		return c.x.L[i]
	}
	return nil
}

// stringMethod computes a method of a known string with known arguments.
func stringMethod(c *callCtx) (*konst, string) {
	s := c.recv.c.s
	str := func(i int) (string, bool) {
		if a := c.arg(i).c; a != nil && a.k == 's' {
			return a.s, true
		}
		return "", false
	}
	num := func(i int) (int, bool) {
		if a := c.arg(i).c; a != nil && a.k == 'i' {
			return int(a.i), true
		}
		return 0, false
	}
	switch c.name {
	case "length":
		return kInt(int64(len(s))), "int"
	case "isEmpty":
		return kBool(s == ""), "boolean"
	case "trim", "strip":
		return kStr(strings.TrimSpace(s)), "String"
	case "toUpperCase", "upper":
		return kStr(strings.ToUpper(s)), "String"
	case "toLowerCase", "lower":
		return kStr(strings.ToLower(s)), "String"
	case "toString", "intern":
		return kStr(s), "String"
	case "charAt":
		if i, ok := num(0); ok && i >= 0 && i < len(s) {
			return kStr(s[i : i+1]), "char"
		}
	case "substring":
		a, ok := num(0)
		z, ok2 := num(1)
		if len(c.args) == 1 {
			z, ok2 = len(s), true
		}
		if ok && ok2 && a >= 0 && a <= z && z <= len(s) {
			return kStr(s[a:z]), "String"
		}
	}
	a, ok := str(0)
	if !ok {
		return nil, ""
	}
	switch c.name {
	case "equals":
		return kBool(s == a), "boolean"
	case "equalsIgnoreCase":
		return kBool(strings.EqualFold(s, a)), "boolean"
	case "contains":
		return kBool(strings.Contains(s, a)), "boolean"
	case "startsWith", "startswith":
		return kBool(strings.HasPrefix(s, a)), "boolean"
	case "endsWith", "endswith":
		return kBool(strings.HasSuffix(s, a)), "boolean"
	case "indexOf", "find":
		return kInt(int64(strings.Index(s, a))), "int"
	case "concat":
		return kStr(s + a), "String"
	case "replace":
		if b, ok := str(1); ok && len(s) < 1<<12 && a != "" {
			return kStr(strings.ReplaceAll(s, a, b)), "String"
		}
	}
	return nil, ""
}
