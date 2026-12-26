// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"sort"
	"strings"
	"testing"
)

const (
	rawID    = "frontend.raw-template-output"
	reqRawID = "frontend.request-in-raw-template"
	noSRI    = "frontend.script-without-integrity"
	hijackID = "frontend.script-from-hijacked-site"
)

func onlyRules(hs []Hit, ids ...string) (out []Hit) {
	for _, h := range hs {
		for _, id := range ids {
			if h.RuleID == id {
				out = append(out, h)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].File+itoa(out[i].Line) < out[j].File+itoa(out[j].Line) })
	return out
}

// TestREQ_DET015_RawTemplateOutput: the way each template language prints
// without escaping, next to what looks the same and is harmless.
func TestREQ_DET015_RawTemplateOutput(t *testing.T) {
	for _, tt := range []struct{ file, bad, good string }{
		{"templates/post.html", `<p>{{ post.body|safe }}</p>`, `<p>{{ post.body }}</p> {{ data|tojson|safe }} {{ form.as_p|safe }} {{ post.body|bleach|safe }}`},
		{"templates/post.html", `<p>{{ post.body | default('') | safe }}</p>`, `<p>{{ post.body | default('safe') }}</p>`},
		{"templates/feed.jinja2", "{% autoescape false %}\n{{ item.text }}\n{% endautoescape %}", "{% autoescape true %}\n{{ item.text }}\n{% endautoescape %}"},
		{"templates/product.html.twig", `{{ product.description|raw }}`, `{{ product.description }} {{ block('body')|raw }} {{ options|json_encode|raw }}`},
		{"views/profile.njk", `<div>{{ user.bio | safe }}</div>`, `<div>{{ user.bio }}</div> {{ '<br>' | safe }}`},
		{"views/profile.ejs", `<div><%- user.bio %></div>`, `<%- include('../partials/nav', { user }) %><div><%= user.bio %></div><%- await include('x') %><%- csrfField() %>`},
		{"views/profile.ejs", "<script>var u = <%- JSON.stringify(user) %>;</script>", "<%- contentFor('scripts') %>"},
		{"views/layouts/main.hbs", `<body>{{{ page.html }}}</body>`, `<body>{{{ body }}}{{{ _sections.js }}} {{ page.html }}</body>`},
		{"views/note.handlebars", `{{& note.text }}`, `{{ note.text }} {{{ sanitize note.text }}}`},
		{"resources/views/post.blade.php", `{!! $post->body !!}`, `{{ $post->body }} {!! $posts->links() !!} {!! Form::open() !!} {!! nl2br(e($post->body)) !!} {!! clean($post->body) !!}`},
		{"app/views/posts/show.html.erb", `<%= raw @post.body %>`, `<%= @post.body %> <%= sanitize @post.body %> <%== yield :head %>`},
		{"app/views/posts/show.html.erb", `<%= @post.body.html_safe %>`, `<%= t("hello_html").html_safe %>`},
		{"app/views/posts/show.html.erb", `<%== @post.body %>`, `<%= link_to "Home", root_path %>`},
		{"app/views/posts/show.html.haml", "%p\n  != @post.body\n", "%p\n  = @post.body\n- if a != b\n"},
		{"app/views/posts/show.html.slim", "p\n  == @post.body\n", "p\n  = @post.body\n- if a == b\n"},
		{"views/post.pug", "div.body!= post.body\n", "div.body= post.body\nif a != b\n  p x\n!= include('x')\n"},
		{"views/post.pug", "p Hello !{user.name}\n", "p Hello #{user.name}\n"},
		{"Views/Post/Show.cshtml", `<div>@Html.Raw(Model.Post.Body)</div>`, `<div>@Model.Post.Body</div> @Html.Raw(Json.Serialize(Model.Chart)) @Html.Raw("<br>")`},
		{"Pages/Post.razor", `<div>@((MarkupString)post.Body)</div>`, `<div>@post.Body</div> @((MarkupString)Sanitizer.Sanitize(post.Body))`},
		{"src/main/resources/templates/post.html", `<p th:utext="${post.body}"></p>`, `<p th:text="${post.body}"></p>`},
		{"src/main/webapp/post.jsp", `<c:out value="${post.body}" escapeXml="false"/>`, `<c:out value="${post.body}"/>`},
		{"src/main/resources/templates/post.ftlh", `<p>${post.body?no_esc}</p>`, `<p>${post.body}</p>`},
		{"web/post.tmpl", `<p>{{ .Post.Body | safeHTML }}</p>`, `<p>{{ .Post.Body }}</p>`},
		{"templates/post.tpl", `<p>{$post.body nofilter}</p>`, `<p>{$post.body}</p>`},
	} {
		if hs := onlyRules(scanFiles(t, map[string]string{tt.file: tt.bad}), rawID, reqRawID); len(hs) != 1 || hs[0].RuleID != rawID {
			t.Errorf("%s: %s\n  got %v", tt.file, tt.bad, ruleIDs(hs))
		}
		if hs := onlyRules(scanFiles(t, map[string]string{tt.file: tt.good}), rawID, reqRawID); len(hs) != 0 {
			t.Errorf("%s: harmless text reported: %s\n  got %v", tt.file, tt.good, ruleIDs(hs))
		}
	}
}

// A value a handler takes from the request and hands to a page that prints
// it raw is more than a guess: both ends are known.
func TestREQ_DET015_RequestReachesRawTemplate(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"express": {
			"routes/search.js": "router.get('/search', async (req, res) => {\n  const q = req.query.q;\n  const rows = await db.find(q);\n  res.render('search', { title: 'Search', q, rows });\n});\n",
			"views/search.ejs": "<h1>Results for <%- q %></h1>\n"},
		"flask": {
			"app.py":               "@app.route('/hello')\ndef hello():\n    name = request.args.get('name', '')\n    return render_template('hello.html', title='Hi', name=name)\n",
			"templates/hello.html": "<h1>{{ title }}</h1>\n<p>{{ name|safe }}</p>\n"},
		"django": {
			"shop/views.py":                 "def find(request):\n    q = request.GET.get('q')\n    return render(request, 'shop/find.html', {'q': q, 'items': Item.objects.all()})\n",
			"shop/templates/shop/find.html": "<p>{{ q|safe }}</p>\n"},
		"laravel": {
			"app/Http/Controllers/FindController.php": "<?php\nclass FindController {\n  public function show(Request $request) {\n    $q = $request->input('q');\n    return view('shop.find', ['q' => $q]);\n  }\n}\n",
			"resources/views/shop/find.blade.php":     "<p>{!! $q !!}</p>\n"},
		"rails": {
			"app/controllers/posts_controller.rb": "class PostsController < ApplicationController\n  def index\n    @q = params[:q]\n    @posts = Post.search(@q)\n  end\nend\n",
			"app/views/posts/index.html.erb":      "<h1><%= raw @q %></h1>\n"},
		"an object made before": {
			"core/find.js":       "module.exports.search = function (req, res) {\n  db.find(req.body.name).then(rows => {\n    var output = {\n      rows: rows,\n      term: req.body.name\n    }\n    res.render('app/find', { output: output })\n  })\n}\n",
			"views/app/find.ejs": "<b><%- output.term %></b>\n"},
		"escaping off": {
			"server.js":       "nunjucks.configure('views', { autoescape: false, express: app });\napp.get('/find', (req, res) => {\n  const { q } = req.query;\n  res.render('find.html', { q });\n});\n",
			"views/find.html": "<title>Find</title>\n<p>{{ q }}</p>\n"},
		"jsp":   {"web/search.jsp": "<h1>Results for ${param.q}</h1>\n"},
		"razor": {"Views/Home/Find.cshtml": "<h1>@Html.Raw(Context.Request.Query[\"q\"])</h1>\n"},
	} {
		hs := onlyRules(scanFiles(t, files), rawID, reqRawID)
		if len(hs) != 1 || hs[0].RuleID != reqRawID || !hs[0].Context.Reachable || hs[0].Label != "likely" || len(hs[0].DataFlow) == 0 {
			t.Errorf("%s: got %v %+v", name, ruleIDs(hs), hs)
		}
	}
	// The same pages when the value is cleaned, looked up, or escaped.
	for name, files := range map[string]map[string]string{
		"cleaned in the handler": {
			"routes/search.js": "router.get('/search', (req, res) => {\n  const q = escapeHtml(req.query.q);\n  res.render('search', { q });\n});\n",
			"views/search.ejs": "<h1>Results for <%- q %></h1>\n"},
		"a record, not the text": {
			"app/controllers/posts_controller.rb": "class PostsController < ApplicationController\n  def show\n    @post = Post.find(params[:id])\n  end\nend\n",
			"app/views/posts/show.html.erb":       "<%= raw @post.body %>\n"},
		"a record found with the text": {
			"app.py":              "@app.route('/post')\ndef post():\n    pid = request.args.get('id')\n    post = Post.query.get(pid)\n    return render_template('post.html', post=post)\n",
			"templates/post.html": "<p>{{ post.body|safe }}</p>\n"},
		"escaping is on": {
			"server.js":       "nunjucks.configure('views', { autoescape: true, express: app });\napp.get('/find', (req, res) => {\n  res.render('find.html', { q: req.query.q });\n});\n",
			"views/find.html": "<p>{{ q }}</p>\n"},
		"another page": {
			"routes/search.js":  "router.get('/search', (req, res) => {\n  res.render('search', { q: req.query.q });\n});\n",
			"views/search.ejs":  "<h1><%= q %></h1>\n",
			"views/results.ejs": "<h1><%- q %></h1>\n"},
		"a tag's attribute": {"web/search.jsp": "<c:if test=\"${param.error != null}\">Wrong password</c:if>\n<c:out value=\"${param.q}\"/>\n"},
	} {
		if hs := onlyRules(scanFiles(t, files), reqRawID); len(hs) != 0 {
			t.Errorf("%s: %v", name, ruleIDs(hs))
		}
	}
}

// TestREQ_DET015_ThirdPartyScripts: files of public servers need a checksum;
// widgets that change all the time cannot have one.
func TestREQ_DET015_ThirdPartyScripts(t *testing.T) {
	page := `<!doctype html>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">
<link rel="preconnect" href="https://cdn.jsdelivr.net">
<script src="https://code.jquery.com/jquery-3.7.1.min.js"
        integrity="sha256-abc" crossorigin="anonymous"></script>
<script src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>
<script
  src="//cdnjs.cloudflare.com/ajax/libs/moment.js/2.29.4/moment.min.js"></script>
<script src="https://unpkg.com/htmx.org"></script>
`
	hs := onlyRules(scanFiles(t, map[string]string{"public/index.html": page}), noSRI, hijackID)
	if len(hs) != 1 || hs[0].Line != 8 || !strings.Contains(hs[0].Description, "3 files") || !strings.Contains(hs[0].Description, "unpkg.com/htmx.org") || strings.Contains(hs[0].Description, "jquery") {
		t.Fatalf("got %+v", hs)
	}
	for file, text := range map[string]string{
		"app/layout.tsx":                         "export default function L() {\n  return <Script src=\"https://unpkg.com/web-vitals@3.5.0/dist/web-vitals.iife.js\" />;\n}\n",
		"resources/views/layout.blade.php":       "<script src=\"https://cdn.datatables.net/1.13.6/js/jquery.dataTables.min.js\"></script>\n",
		"app/views/layouts/application.html.erb": "<script src=\"https://ajax.googleapis.com/ajax/libs/jquery/3.6.0/jquery.min.js\"></script>\n",
	} {
		if hs := onlyRules(scanFiles(t, map[string]string{file: text}), noSRI); len(hs) != 1 {
			t.Errorf("%s: %v", file, ruleIDs(hs))
		}
	}
	css := scanFiles(t, map[string]string{"index.html": `<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">`})
	if hs := onlyRules(css, noSRI); len(hs) != 1 || hs[0].Severity != "info" || !strings.HasPrefix(hs[0].Title, "Stylesheet") {
		t.Errorf("stylesheet: %+v", hs)
	}
	bad := scanFiles(t, map[string]string{"index.html": `<script src="//cdn.bootcss.com/jquery/3.2.1/jquery.min.js"></script>`})
	if hs := onlyRules(bad, noSRI, hijackID); len(hs) != 1 || hs[0].RuleID != hijackID || hs[0].Severity != "high" {
		t.Errorf("hijacked site: %+v", hs)
	}
}

// Several parts of one record on a page are one finding that names the lines.
func TestRawTemplateOutputIsOnePerRecord(t *testing.T) {
	hs := onlyRules(scanFiles(t, map[string]string{
		"templates/doc.html":         "<h1>{{ doc.title|safe }}</h1>\n{{ doc.body|safe }}\n<p>{{ doc.toc|safe }}</p>\n<i>{{ note|safe }}</i>\n",
		"templates/reset_email.html": "{% autoescape off %}\nHello {{ user.name }}\n{% endautoescape %}\n",
		"templates/about.html.twig":  "{{ 'help.about'|trans|raw }}\n",
	}), rawID, reqRawID)
	if len(hs) != 2 || hs[0].Line != 1 || !strings.HasSuffix(hs[0].Description, "Also on lines 2, 3.") || hs[1].Line != 4 {
		t.Errorf("got %v %+v", ruleIDs(hs), hs)
	}
}
