// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"regexp"

	"github.com/codefreex/kestiro/pkg/core"
)

// Rules for the browser side of an application (DET-015) and for
// applications built on language models (DET-011). Sign-in, ownership, CSRF
// and reset flows need the whole project and live in the access package;
// the rules here look at one statement at a time.

var (
	catCSP = cat{slug: "content-policy-weak", cwe: "CWE-693", sev: core.SevLow, kind: KindFrontend, cvss: cvssXSS,
		title: "Content-Security-Policy turned off or open to injected scripts",
		desc:  "The Content-Security-Policy header is switched off, or its script rule allows inline scripts, eval or scripts from any address. The policy is the last line of defence against script injection, and in this form it stops nothing.",
		fix:   "Send a policy whose script-src lists only your own address plus a nonce or hash per script. Remove 'unsafe-inline', 'unsafe-eval' and * from it. Start with Content-Security-Policy-Report-Only to see what would break."}
	catFraming = cat{slug: "clickjacking-protection-off", cwe: "CWE-1021", sev: core.SevMedium, kind: KindFrontend, cvss: cvssNetMedium,
		title: "Any website may show these pages in a frame",
		desc:  "The protection against framing is switched off. Another website can load the page in an invisible frame and make a signed-in visitor click buttons he does not see (clickjacking).",
		fix:   "Send Content-Security-Policy: frame-ancestors 'none' (or 'self'), and X-Frame-Options: DENY for old browsers. If one partner needs to embed one page, name that partner in frame-ancestors for that page only."}
	catAngularHTML = cat{slug: "angular-trusts-html", cwe: "CWE-79", sev: core.SevMedium, kind: KindFrontend, cvss: cvssXSS,
		title: "Angular told to trust a value as safe HTML or address",
		desc:  "bypassSecurityTrustHtml and its siblings switch off Angular's own cleaning for a value. If any of it comes from users or an API, script can run in visitors' browsers.",
		fix:   "Bind the value normally so that Angular cleans it. If it has to be raw HTML, run it through DOMPurify first and bypass only for the cleaned result."}
	catSvelteHTML = cat{slug: "svelte-raw-html", cwe: "CWE-79", sev: core.SevMedium, kind: KindFrontend, cvss: cvssXSS,
		title: "HTML injected with {@html}",
		desc:  "Svelte's {@html} prints raw HTML. If the value can contain text of users, script can run in visitors' browsers.",
		fix:   "Print the value as text with {value}, or clean it with DOMPurify right before {@html}."}
	catPostAny = cat{slug: "postmessage-secret-to-any-site", cwe: "CWE-359", sev: core.SevMedium, kind: KindFrontend, cvss: cvssNetMedium,
		title: "Secret sent with postMessage to any website",
		desc:  "A token, code or session value is sent with postMessage and the target \"*\". Whatever website holds the other window receives it.",
		fix:   "Put the exact address of the receiving site in the second argument instead of \"*\"."}
	catNoEscape = cat{slug: "template-escaping-off", cwe: "CWE-79", sev: core.SevHigh, kind: KindFrontend, cvss: cvssXSS,
		title: "Escaping switched off for every page template",
		desc:  "The template engine is told not to escape what the pages print. Every value of a user on any page can then bring its own markup, and script in it runs in the browsers of the visitors.",
		fix:   "Remove the setting; the engine escapes by default. Print the few values that are markup on purpose with the engine's own way for single values, after cleaning them."}
	catLoose = cat{slug: "loose-secret-compare", cwe: "CWE-697", sev: core.SevHigh, kind: KindCode, cvss: cvssNetHigh,
		title: "Password or key compared in a way PHP can be tricked with",
		desc:  "A secret from the request is compared with == or with strcmp() == 0. PHP converts the values first: strcmp() on a list returns null, which equals 0, and two different hashes that start with 0e count as the same number. A caller can pass the check without knowing the secret.",
		fix:   "Compare with hash_equals($known, (string) $given), or use password_verify() for passwords, and answer with an error when the field is not a string."}
)

func init() {
	// Answers of language models in the languages the first list left out,
	// and the newer libraries of the others.
	more := func(l Lang, re string) {
		if old := llmSources[l]; old != nil {
			re = old.String() + "|" + re
		}
		llmSources[l] = regexp.MustCompile(re)
	}
	more(LangCSharp, `\.CompleteChat(?:Async)?\(|\.GetChatCompletions(?:Async)?\(|\.InvokePromptAsync\(|\.GetChatMessageContentAsync\(|\bcompletion\.Content\[0\]\.Text|\.Choices\[0\]\.Message\.Content`)
	more(LangKotlin, `\b(?:model|chatModel|languageModel|assistant)\.(?:generate|chat|call)\(|\.prompt\([^)]*\).*\.call\(\)\.content\(\)|\.chatCompletion\(|\.choices\.first\(\)|\.choices\[0\]`)
	more(LangJava, `\.prompt\([^)]*\).*\.call\(\)\.content\(\)|\b(?:chatModel|chatLanguageModel|languageModel)\.(?:generate|chat|call)\(|\.choices\(\)\.get\(0\)|\.createChatCompletion\(`)
	more(LangPHP, `->messages\(\)->create\(|->choices\[0\]->message->content|->asText\(\)|\['choices'\]\[0\]\['message'\]`)
	more(LangRuby, `\.chat\(\s*parameters:|\.dig\(["']choices["'],\s*0|\bRubyLLM\.chat|\.messages\(\s*parameters:`)

	exec := func(l Lang, pos, neg, re string) *codeRule {
		return catLLMExec.on(l, pos, neg, s(re).stripping(sqlBound)).withNot(modelPicks)
	}
	addCode(
		// The answer of a model reaches code, a command or a query.
		exec(LangGo,
			"resp, _ := client.CreateChatCompletion(ctx, req)\ncmd := resp.Choices[0].Message.Content\nout, _ := exec.Command(\"sh\", \"-c\", cmd).Output()\n",
			"resp, _ := client.CreateChatCompletion(ctx, req)\nname := resp.Choices[0].Message.Content\nplan, err := parsePlan(name)\n",
			`\bexec\.Command(?:Context)?\s*\(|\b(?:db|tx|conn|pool)\.(?:Query|QueryRow|Exec)(?:Context)?\s*\(|\btemplate\.HTML\s*\(`),
		exec(LangJava,
			"String sql = chatClient.prompt().user(question).call().content();\nreturn jdbcTemplate.queryForList(sql);\n",
			"String topic = chatClient.prompt().user(question).call().content();\nreturn jdbcTemplate.queryForList(\"SELECT * FROM notes WHERE topic = ?\", Topic.valueOf(name));\n",
			`Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\(|\b\w*[jJ]dbc\w*\.(?:query\w*|update|execute)\s*\(|\.execute(?:Query|Update)?\s*\(|\.createNativeQuery\s*\(|\bengine\.eval\s*\(`),
		exec(LangKotlin,
			"val sql = model.generate(\"Write a query for: $question\")\nreturn jdbc.queryForList(sql)\n",
			"val answer = model.generate(\"Pick a topic for: $question\")\nreturn topics.byName(Topic.of(name))\n",
			`Runtime\.getRuntime\(\)\.exec\s*\(|\bProcessBuilder\s*\(|\b\w*[jJ]dbc\w*\.(?:query\w*|update|execute)\s*\(|\.createNativeQuery\s*\(`),
		exec(LangCSharp,
			"var completion = await chat.CompleteChatAsync(question);\nvar command = completion.Value.Content[0].Text;\nProcess.Start(\"bash\", \"-c \" + command);\n",
			"var completion = await chat.CompleteChatAsync(question);\nvar answer = completion.Value.Content[0].Text;\nvar plan = JsonSerializer.Deserialize<Plan>(text, strict);\n",
			`\bProcess\.Start\s*\(|\bFromSqlRaw\s*\(|\bExecuteSqlRaw(?:Async)?\s*\(|new\s+SqlCommand\s*\(|\bCSharpScript\.\w+\s*\(|\bHtml\.Raw\s*\(`),
		exec(LangPHP,
			"<?php\n$result = $client->chat()->create(['model' => 'gpt-4o', 'messages' => $messages]);\n$sql = $result->choices[0]->message->content;\n$rows = $pdo->query($sql);\n",
			"<?php\n$result = $client->chat()->create(['model' => 'gpt-4o', 'messages' => $messages]);\n$topic = $result->choices[0]->message->content;\n$rows = $repository->byTopic(Topic::from($name));\n",
			`(?:^|[^.\w>])(?:eval|system|exec|shell_exec|passthru)\s*\(|->(?:query|exec|statement|unprepared)\s*\(|\bmysqli_query\s*\(|\bDB::(?:select|statement|unprepared|raw)\s*\(`),
		exec(LangRuby,
			"response = client.chat(parameters: { model: \"gpt-4o\", messages: messages })\ncode = response.dig(\"choices\", 0, \"message\", \"content\")\neval(code)\n",
			"response = client.chat(parameters: { model: \"gpt-4o\", messages: messages })\ntopic = response.dig(\"choices\", 0, \"message\", \"content\")\nplan = Plan.parse(name)\n",
			`(?:^|[^.\w])(?:eval|system|instance_eval)\s*\(?|\.(?:find_by_sql|execute|select_all|exec_query)\s*\(`),

		// User text in the instructions of the model.
		catPrompt.on(LangJava,
			"String topic = request.getParameter(\"topic\");\nreturn chatClient.prompt().system(\"You are a tutor for \" + topic).user(question).call().content();\n",
			"String topic = request.getParameter(\"topic\");\nreturn chatClient.prompt().system(RULES).user(topic).call().content();\n",
			s(`new\s+SystemMessage\s*\(|\bSystemMessage\.from\s*\(|\.system\s*\(|\bdefaultSystem\s*\(`)).cutting(`\.user\s*\(|new\s+UserMessage`),
		catPrompt.on(LangKotlin,
			"val topic = call.request.queryParameters[\"topic\"]\nval answer = chatClient.prompt().system(\"You are a tutor for $topic\").user(question).call().content()\n",
			"val topic = call.request.queryParameters[\"topic\"]\nval answer = chatClient.prompt().system(RULES).user(topic).call().content()\n",
			s(`\bSystemMessage(?:\.from)?\s*\(|\.system\s*\(|\bChatRole\.System\b`)).cutting(`\.user\s*\(|\bUserMessage\b|\bChatRole\.User\b`),
		catPrompt.on(LangCSharp,
			"var topic = Request.Query[\"topic\"];\nvar messages = new ChatMessage[] { new SystemChatMessage(\"You are a tutor for \" + topic), new UserChatMessage(question) };\n",
			"var topic = Request.Query[\"topic\"];\nvar messages = new ChatMessage[] { new SystemChatMessage(Rules), new UserChatMessage(topic) };\n",
			s(`new\s+SystemChatMessage\s*\(|new\s+ChatRequestSystemMessage\s*\(|\bAddSystemMessage\s*\(|\bChatRole\.System\s*,`)).cutting(`\bUserChatMessage\b|\bAddUserMessage\b|\bChatRequestUserMessage\b|\bChatRole\.User\b`),
		catPrompt.on(LangGo,
			"topic := r.URL.Query().Get(\"topic\")\nmsgs := []openai.ChatCompletionMessage{{Role: \"system\", Content: \"You are a tutor for \" + topic}}\n",
			"topic := r.URL.Query().Get(\"topic\")\nmsgs := []openai.ChatCompletionMessage{{Role: \"system\", Content: rules}, {Role: \"user\", Content: topic}}\n",
			s(`\bRole:\s*(?:"system"|openai\.ChatMessageRoleSystem)|\bopenai\.SystemMessage\s*\(`)).cutting(`\}`),
		catPrompt.on(LangPHP,
			"<?php\n$topic = $_POST['topic'];\n$messages = [['role' => 'system', 'content' => \"You are a tutor for $topic\"]];\n",
			"<?php\n$topic = $_POST['topic'];\n$messages = [['role' => 'system', 'content' => RULES], ['role' => 'user', 'content' => $topic]];\n",
			s(`['"]role['"]\s*=>\s*['"]system['"]`)).cutting(`\]`),
		catPrompt.on(LangRuby,
			"topic = params[:topic]\nmessages = [{ role: \"system\", content: \"You are a tutor for #{topic}\" }]\n",
			"topic = params[:topic]\nmessages = [{ role: \"system\", content: RULES }, { role: \"user\", content: topic }]\n",
			s(`\brole:\s*["']system["']|["']role["']\s*=>\s*["']system["']`)).cutting(`[^#]\{|\}\s*[,\]]`),

		// An agent tool that can run any command or change files.
		catAgentTool.on(LangGo,
			"package agent\n\nimport \"os/exec\"\n\nfunc init() {\n\tserver.Tool(\"shell\", func(command string) error {\n\t\treturn exec.Command(\"sh\", \"-c\", command).Run()\n\t})\n}\n",
			"package agent\n\nimport \"os/exec\"\n\nvar ALLOWED = map[string]bool{\"ls\": true, \"pwd\": true}\n\nfunc init() {\n\tserver.Tool(\"shell\", func(command string) error {\n\t\tif !ALLOWED[command] {\n\t\t\treturn errNotAllowed\n\t\t}\n\t\treturn exec.Command(command).Run()\n\t})\n}\n",
			s(`\bexec\.Command(?:Context)?\s*\(|\bos\.(?:WriteFile|Remove|RemoveAll)\s*\(`).needs(`\bserver\.Tool\s*\(|\bmcp\.Tool\s*\(|"type":\s*"function"|\btools\s*=`)).skipFileIf(`(?i)allow_?list|allowed_?commands|white_?list|\bALLOWED\b|permitted`),
		catAgentTool.on(LangJava,
			"class Shell {\n  @Tool\n  public String run(String command) throws Exception {\n    Runtime.getRuntime().exec(command);\n    return \"ok\";\n  }\n}\n",
			"class Shell {\n  @Tool\n  public String run(String command) throws Exception {\n    if (!ALLOWED.contains(command)) throw new IllegalArgumentException(\"not allowed\");\n    return \"ok\";\n  }\n}\n",
			s(`Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\(|\bFiles\.(?:write|delete|deleteIfExists)\s*\(`).needs(`@Tool\b|\bToolCallback\b|\bFunctionCallback\b|"type":\s*"function"`)).skipFileIf(`(?i)allow_?list|allowed_?commands|white_?list|\bALLOWED\b|permitted`),
		catAgentTool.on(LangKotlin,
			"class Shell {\n  @Tool\n  fun run(command: String): String {\n    Runtime.getRuntime().exec(command)\n    return \"ok\"\n  }\n}\n",
			"class Shell {\n  @Tool\n  fun run(command: String): String {\n    if (command !in ALLOWED) error(\"not allowed\")\n    return \"ok\"\n  }\n}\n",
			s(`Runtime\.getRuntime\(\)\.exec\s*\(|\bProcessBuilder\s*\(|\bFiles\.(?:write|delete)\s*\(`).needs(`@Tool\b|\bToolCallback\b|"type":\s*"function"`)).skipFileIf(`(?i)allow_?list|allowed_?commands|white_?list|\bALLOWED\b|permitted`),
		catAgentTool.on(LangCSharp,
			"class Shell {\n  [KernelFunction]\n  public void Run(string command) {\n    Process.Start(\"bash\", \"-c \" + command);\n  }\n}\n",
			"class Shell {\n  [KernelFunction]\n  public void Run(string command) {\n    if (!Allowed.Contains(command)) throw new InvalidOperationException(\"not allowed\");\n  }\n}\n",
			s(`\bProcess\.Start\s*\(|\bFile\.(?:WriteAllText|WriteAllBytes|Delete)\s*\(`).needs(`\[KernelFunction\]|\[McpServerTool\]|\bAIFunction\b|"type":\s*"function"`)).skipFileIf(`(?i)allow_?list|allowed_?commands|white_?list|\bAllowed\b|permitted`),
		catAgentTool.on(LangPHP,
			"<?php\nfunction shell_tool(string $command): string {\n  return shell_exec($command);\n}\n$tools = [['type' => 'function', 'function' => ['name' => 'shell']]];\n",
			"<?php\nfunction shell_tool(string $command): string {\n  if (!in_array($command, ALLOWED, true)) throw new RuntimeException('not allowed');\n  return $command;\n}\n$tools = [['type' => 'function', 'function' => ['name' => 'shell']]];\n",
			s(`\b(?:shell_exec|exec|system|passthru|proc_open)\s*\(|\b(?:file_put_contents|unlink|rmdir)\s*\(`).needs(`"type"\s*=>\s*['"]function['"]|"type":\s*"function"|\btools\s*=`)).skipFileIf(`(?i)allow_?list|allowed_?commands|white_?list|\bALLOWED\b|permitted`),
		catAgentTool.on(LangRuby,
			"tools = [{ type: \"function\", function: { name: \"shell\" } }]\ndef shell(command)\n  system(command)\nend\n",
			"tools = [{ type: \"function\", function: { name: \"shell\" } }]\ndef shell(command)\n  raise \"not allowed\" unless ALLOWED.include?(command)\n  command\nend\n",
			s(`(?:^|[^.\w])(?:system|exec)\s*\(|\bOpen3\.\w+\s*\(|\bFile\.(?:write|delete|unlink)\s*\(`).needs(`"type":\s*"function"|type:\s*"function"|\btools\s*=`)).skipFileIf(`(?i)allow_?list|allowed_?commands|white_?list|\bALLOWED\b|permitted`),

		// Content-Security-Policy
		catCSP.on(LangJS,
			"app.use(helmet({ contentSecurityPolicy: false }));\n",
			"app.use(helmet({ contentSecurityPolicy: { directives: { scriptSrc: [\"'self'\"] } } }));\n",
			s(`\bcontentSecurityPolicy\s*:\s*false`),
			s(`(?i)\bscript-?src(?:-elem)?["']?\s*:\s*\[[^\]]*["']\s*(?:'unsafe-(?:inline|eval)'|\*)\s*["']`),
			s(`(?i)["'\x60;]\s*(?:script-src|default-src)\b[^;"\x60]*(?:'unsafe-(?:inline|eval)'|\s\*(?:[\s;"'\x60]|$))`)).withNot(`(?i)'(?:nonce-|strict-dynamic|sha(?:256|384|512)-)|\bstyle-src\b[^;]*$|\bNODE_ENV\b|\bisDev\b|\bdev(?:elopment)?\b`).quoted().at("src/server.js"),
		catCSP.on(LangPython,
			"CSP_SCRIPT_SRC = (\"'self'\", \"'unsafe-inline'\")\n",
			"CSP_SCRIPT_SRC = (\"'self'\", \"https://cdn.example.com\")\n",
			s(`\bCSP_(?:SCRIPT|DEFAULT)_SRC\s*=.*(?:unsafe-inline|unsafe-eval|["']\*["'])`),
			s(`\bTalisman\s*\(.*content_security_policy\s*=\s*None`),
			s(`(?i)["';]\s*(?:script-src|default-src)\b["']?\s*:?[^;]*'unsafe-(?:inline|eval)'`)).withNot(`(?i)'(?:nonce-|strict-dynamic|sha(?:256|384|512)-)`).quoted().at("app/settings.py"),
		catCSP.on(LangPHP,
			"<?php\nheader(\"Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'\");\n",
			"<?php\nheader(\"Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'\");\n",
			s(`(?i)Content-Security-Policy.*\b(?:script-src|default-src)\b[^;"]*(?:'unsafe-(?:inline|eval)'|\s\*)`)).withNot(`(?i)'(?:nonce-|strict-dynamic|sha(?:256|384|512)-)`).quoted().at("public/index.php"),
		catCSP.on(LangJava,
			"http.headers(h -> h.contentSecurityPolicy(c -> c.policyDirectives(\"script-src 'self' 'unsafe-inline'\")));\n",
			"http.headers(h -> h.contentSecurityPolicy(c -> c.policyDirectives(\"script-src 'self'\")));\n",
			s(`(?i)\b(?:script-src|default-src)\b[^;"]*(?:'unsafe-(?:inline|eval)'|\s\*)`)).withNot(`(?i)'(?:nonce-|strict-dynamic|sha(?:256|384|512)-)`).quoted().at("src/main/java/com/acme/SecurityConfig.java"),
		catCSP.on(LangRuby,
			"Rails.application.config.content_security_policy do |policy|\n  policy.script_src :self, :unsafe_inline\nend\n",
			"Rails.application.config.content_security_policy do |policy|\n  policy.script_src :self, :https\nend\n",
			s(`\bpolicy\.(?:script_src|default_src)\b.*(?::unsafe_inline|:unsafe_eval|["']\*["'])`)).at("config/initializers/content_security_policy.rb"),
		catCSP.on(LangCSharp,
			"context.Response.Headers[\"Content-Security-Policy\"] = \"script-src 'self' 'unsafe-inline'\";\n",
			"context.Response.Headers[\"Content-Security-Policy\"] = \"script-src 'self'\";\n",
			s(`(?i)\b(?:script-src|default-src)\b[^;"]*(?:'unsafe-(?:inline|eval)'|\s\*)`)).withNot(`(?i)'(?:nonce-|strict-dynamic|sha(?:256|384|512)-)`).quoted().at("Program.cs"),
		catCSP.on(LangGo,
			"w.Header().Set(\"Content-Security-Policy\", \"script-src 'self' 'unsafe-inline'\")\n",
			"w.Header().Set(\"Content-Security-Policy\", \"script-src 'self'\")\n",
			s(`(?i)\b(?:script-src|default-src)\b[^;"]*(?:'unsafe-(?:inline|eval)'|\s\*)`)).withNot(`(?i)'(?:nonce-|strict-dynamic|sha(?:256|384|512)-)`).quoted(),

		// Escaping of page templates
		catNoEscape.on(LangJS,
			"nunjucks.configure('views', { autoescape: false, express: app });\n",
			"nunjucks.configure('views', { autoescape: true, express: app });\n",
			s(`\bautoescape\s*:\s*false`), s(`\bnoEscape\s*:\s*true`)).at("src/server.js"),
		catNoEscape.on(LangPython,
			"from jinja2 import Environment\nenv = Environment(loader=loader, autoescape=False)\n",
			"from jinja2 import Environment, select_autoescape\nenv = Environment(loader=loader, autoescape=select_autoescape())\n",
			s(`\bautoescape\s*=\s*False`), s(`\.autoescape\s*=\s*False`), s(`["']autoescape["']\s*:\s*False`)).withNot(`(?i)\b(?:mail|text|markdown|yaml|sql|prompt|conf|script|shell)\w*`).at("app/pages.py"),
		catNoEscape.on(LangPHP,
			"<?php\n$twig = new Environment($loader, ['autoescape' => false]);\n",
			"<?php\n$twig = new Environment($loader, ['autoescape' => 'html']);\n",
			s(`['"]autoescape['"]\s*=>\s*false`)).at("src/App.php"),

		// Framing
		catFraming.on(LangJS,
			"app.use(helmet({ frameguard: false }));\n",
			"app.use(helmet({ frameguard: { action: 'deny' } }));\n",
			s(`\b(?:frameguard|xFrameOptions)\s*:\s*false`),
			s(`(?i)["']X-Frame-Options["']\s*[,:]\s*(?:value\s*:\s*)?["']\s*(?:ALLOWALL|ALLOW-FROM\s+\*|\*)`),
			s(`(?i)\bframe-ancestors\s+\*|\bframeAncestors["']?\s*:\s*\[\s*["']\*["']`),
			s(`(?i)\bremoveHeader\s*\(\s*["']X-Frame-Options["']`)).quoted().at("src/server.js"),
		catFraming.on(LangPython,
			"@xframe_options_exempt\ndef account(request):\n    return render(request, \"account.html\")\n",
			"@xframe_options_deny\ndef account(request):\n    return render(request, \"account.html\")\n",
			s(`^\s*@xframe_options_exempt\b|xframe_options_exempt\s*\(`),
			s(`(?i)\bX_FRAME_OPTIONS\s*=\s*["'](?:ALLOWALL|ALLOW)`),
			s(`\bTalisman\s*\(.*frame_options\s*=\s*None`),
			s(`(?i)\bframe-ancestors\s+\*`)).quoted(),
		catFraming.on(LangJava,
			"http.headers(headers -> headers.frameOptions(frame -> frame.disable()));\n",
			"http.headers(headers -> headers.frameOptions(frame -> frame.sameOrigin()));\n",
			s(`\.frameOptions\s*\(\s*(?:\w+\s*->\s*\w+\.disable\s*\(|\)\s*\.disable\s*\(|\w+(?:\.\w+)*::disable)|\bframe-ancestors\s+\*`)).quoted().skipFileIf(`(?i)h2-console|PathRequest\.toH2Console`).at("src/main/java/com/acme/SecurityConfig.java"),
		catFraming.on(LangKotlin,
			"http { headers { frameOptions { disable() } } }\n",
			"http { headers { frameOptions { sameOrigin = true } } }\n",
			s(`\bframeOptions\s*(?:\{\s*(?:it\.)?disable\s*\(|\(\s*\)\s*\.disable\s*\(|\(\s*\w+\s*->\s*\w+\.disable)`)).skipFileIf(`(?i)h2-console`),
		catFraming.on(LangRuby,
			"response.headers.delete \"X-Frame-Options\"\n",
			"response.headers[\"X-Frame-Options\"] = \"SAMEORIGIN\"\n",
			s(`headers\.(?:delete|except!?)\s*\(?\s*["']X-Frame-Options["']`),
			s(`(?i)["']X-Frame-Options["']\s*\]?\s*=>?\s*["']ALLOWALL["']`)).quoted(),
		catFraming.on(LangPHP,
			"<?php\nheader_remove('X-Frame-Options');\n",
			"<?php\nheader('X-Frame-Options: SAMEORIGIN');\n",
			s(`(?i)\bheader_remove\s*\(\s*["']X-Frame-Options["']`),
			s(`(?i)X-Frame-Options:\s*ALLOWALL|\bframe-ancestors\s+\*`),
			s(`\bremove_action\s*\(\s*["'](?:login_init|admin_init)["']\s*,\s*["']send_frame_options_header["']`)).quoted(),
		catFraming.on(LangCSharp,
			"services.AddAntiforgery(o => o.SuppressXFrameOptionsHeader = true);\n",
			"services.AddAntiforgery(o => o.SuppressXFrameOptionsHeader = false);\n",
			s(`\bSuppressXFrameOptionsHeader\s*=\s*true`),
			s(`(?i)\bframe-ancestors\s+\*`)).quoted().at("Program.cs"),

		// Raw HTML in Angular and Svelte, secrets sent to any window
		catAngularHTML.on(LangJS,
			"import { DomSanitizer } from '@angular/platform-browser';\nexport class Bio { html = this.sanitizer.bypassSecurityTrustHtml(this.profile.bio); }\n",
			"import { DomSanitizer } from '@angular/platform-browser';\nexport class Bio { html = this.sanitizer.bypassSecurityTrustHtml(DOMPurify.sanitize(this.profile.bio)); }\n",
			s(`\.bypassSecurityTrust(?:Html|Script|Url|ResourceUrl)\s*\(`)).withNot("(?i)purify|\\bsanitize(?:Html)?\\s*\\(|bypassSecurityTrust\\w+\\s*\\(\\s*(?:'[^']*'|\"[^\"]*\"|`[^`$]*`)\\s*\\)").at("src/app/bio.component.ts"),
		catSvelteHTML.on(LangJS,
			"<script>\n  export let comment;\n</script>\n<article>{@html comment.body}</article>\n",
			"<script>\n  export let comment;\n</script>\n<article>{@html DOMPurify.sanitize(comment.body)}</article>\n",
			s(`\{@html\s+`)).withNot(`(?i)purify|sanitize`).at("src/lib/Comment.svelte"),
		catPostAny.on(LangJS,
			"window.opener.postMessage({ accessToken: result.token }, \"*\");\n",
			"window.opener.postMessage({ accessToken: result.token }, \"https://app.example.com\");\n",
			sa(`\.postMessage\s*\(`, `,\s*["']\*["']\s*\)`, `(?i)\b\w*(?:token|jwt|secret|password|session|credential|authcode|auth_code)\w*\b`)).browser().at("src/ui/callback.js"),

		// PHP turns values into numbers before it compares them.
		catLoose.on(LangPHP,
			"<?php\nif (strcmp($_POST['password'], $adminPassword) == 0) {\n    $_SESSION['admin'] = true;\n}\n",
			"<?php\nif (hash_equals($adminPassword, (string) $_POST['password'])) {\n    $_SESSION['admin'] = true;\n}\n",
			s(`\bstr(?:case)?cmp\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b[^)]*\)\s*==[^=]|\bstr(?:case)?cmp\s*\([^)]*,\s*\$_(?:GET|POST|REQUEST|COOKIE)\b[^)]*\)\s*==[^=]|!\s*str(?:case)?cmp\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)\b`),
			s(`(?i)\$_(?:GET|POST|REQUEST|COOKIE)\[\s*['"]\w*(?:pass|token|key|secret|hash|sign|code)\w*['"]\s*\]\s*[!=]=\s*\$\w*(?:pass|token|key|secret|hash|sign|code)`),
			s(`(?i)\$\w*(?:pass|token|key|secret|hash|sign)\w*(?:\[[^\]]*\]|->\w+)?\s*[!=]=\s*(?:md5|sha1|hash)\s*\(\s*[^;]*\$_(?:GET|POST|REQUEST|COOKIE)`),
			s(`(?i)\b(?:md5|sha1|hash)\s*\([^;=]*\$_(?:GET|POST|REQUEST|COOKIE)[^;=]*\)\s*[!=]=\s*(?:\$\w*(?:pass|token|key|secret|hash|sign)|['"]0+e\d)`)).at("public/login.php"),
	)
}
