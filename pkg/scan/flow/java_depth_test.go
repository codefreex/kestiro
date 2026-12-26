// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"fmt"
	"testing"
)

// A message built from the input and thrown in a callee comes back out of
// the caught exception.
func TestJavaExceptionMessage(t *testing.T) {
	parser := "class Parser {\n Rule parse(String text) {\n  if (text.indexOf(';') >= 0) throw new IllegalArgumentException(\"bad rule: \" + text);\n  return new Rule();\n }\n}\n"
	src := servlet + "  try {\n   new Parser().parse(p);\n  } catch (IllegalArgumentException e) {\n   response.getWriter().println(\"<p>\" + %s + \"</p>\");\n  }\n }\n}\n"
	if got := run("T.java", fmt.Sprintf(src, "e.getMessage()"), "Parser.java", parser); sinks(got) != XSS {
		t.Fatalf("message of a thrown exception not followed: %v", got)
	}
	if got := run("T.java", fmt.Sprintf(src, "\"the rule is not valid\""), "Parser.java", parser); sinks(got) != 0 {
		t.Fatalf("fixed message reported: %v", got)
	}
	fixed := "class Parser {\n Rule parse(String text) {\n  if (text.indexOf(';') >= 0) throw new IllegalArgumentException(\"bad rule\");\n  return new Rule();\n }\n}\n"
	if got := run("T.java", fmt.Sprintf(src, "e.getMessage()"), "Parser.java", fixed); sinks(got) != 0 {
		t.Fatalf("exception without the input reported: %v", got)
	}
}

// The value a constraint validator checks was submitted by a client; a
// message template built from it is evaluated as an expression.
func TestJavaConstraintValidator(t *testing.T) {
	src := `public class CodeValidator implements ConstraintValidator<Code, String> {
  public boolean isValid(String value, ConstraintValidatorContext context) {
    if (value.matches("[A-Z]{3}")) return true;
    context.disableDefaultConstraintViolation();
    context.buildConstraintViolationWithTemplate(%s).addConstraintViolation();
    return false;
  }
}
`
	if got := run("V.java", fmt.Sprintf(src, "\"Not a code: \" + value")); sinks(got) != Code {
		t.Fatalf("validated value in a message template not found: %v", got)
	}
	if got := run("V.java", fmt.Sprintf(src, "\"Not a valid code\"")); sinks(got) != 0 {
		t.Fatalf("fixed template reported: %v", got)
	}
}

func TestJavaFacesRequest(t *testing.T) {
	src := `class Res {
  void serve(FacesContext ctx) throws Exception {
    ExternalContext ext = ctx.getExternalContext();
    String name = ext.getRequestParameterMap().get("ln");
    new FileInputStream(new File(root(), %s));
  }
}
`
	if got := run("R.java", fmt.Sprintf(src, "name")); sinks(got) != Path {
		t.Fatalf("faces request parameter not followed: %v", got)
	}
	if got := run("R.java", fmt.Sprintf(src, "FilenameUtils.getName(name)")); sinks(got) != 0 {
		t.Fatalf("base name reported: %v", got)
	}
}

// An object picked on one of two branches is called through the interface
// both classes implement, so each implementation is followed.
func TestJavaJoinedImplementations(t *testing.T) {
	iface := "interface Page { void write(PrintWriter w); }\n"
	fancy := "class Fancy implements Page {\n private final String css;\n Fancy(String css) { this.css = css; }\n public void write(PrintWriter w) { w.write(\"<link href='\" + %s + \"'>\"); }\n}\n"
	plain := "class Plain implements Page {\n public void write(PrintWriter w) { w.write(\"list\"); }\n}\n"
	src := servlet + "  Page page;\n  if (\"false\".equals(request.getParameter(\"f\"))) { page = new Plain(); } else { page = new Fancy(request.getPathInfo()); }\n  page.write(response.getWriter());\n }\n}\n"
	if got := run("T.java", src, "Page.java", iface, "Fancy.java", fmt.Sprintf(fancy, "css"), "Plain.java", plain); sinks(got) != XSS {
		t.Fatalf("implementation chosen on a branch not followed: %v", got)
	}
	if got := run("T.java", src, "Page.java", iface, "Fancy.java", fmt.Sprintf(fancy, "StringEscapeUtils.escapeHtml4(css)"), "Plain.java", plain); sinks(got) != 0 {
		t.Fatalf("escaped value reported: %v", got)
	}
}

// Spring binds unannotated parameters of a handler from the request: simple
// values by name, objects field by field.
func TestJavaSpringImplicitBinding(t *testing.T) {
	form := "public class Group {\n private String title; private int order;\n public String getTitle() { return title; }\n public int getOrder() { return order; }\n}\n"
	ctl := `@Controller
public class GroupController {
  @Autowired private JdbcTemplate jdbc;
  @PostMapping("/group/save")
  @ResponseBody
  public String save(%s) {
    jdbc.execute(%s);
    return "ok";
  }
}
`
	for _, tc := range []struct {
		param, use string
		want       Sink
	}{
		{"String name", "\"delete from g where name='\" + name + \"'\"", SQL},
		{"@Valid Group group", "\"delete from g where title='\" + group.getTitle() + \"'\"", SQL},
		{"@Valid Group group", "\"delete from g where id=\" + group.getOrder()", 0},
		{"Model model", "\"delete from g where x='\" + model + \"'\"", 0},
		{"int id", "\"delete from g where id=\" + id", 0},
	} {
		got := run("GroupController.java", fmt.Sprintf(ctl, tc.param, tc.use), "Group.java", form)
		if sinks(got) != tc.want {
			t.Errorf("%s / %s: sinks %b, want %b: %v", tc.param, tc.use, sinks(got), tc.want, got)
		}
	}
	// Without a mapping annotation the method is not a request handler.
	plain := "@Controller\npublic class C {\n @Autowired private JdbcTemplate jdbc;\n public void save(String name) { jdbc.execute(\"delete from g where name='\" + name + \"'\"); }\n}\n"
	if got := run("C.java", plain); sinks(got) != 0 {
		t.Errorf("method without a mapping reported: %v", got)
	}
}

func TestJavaJaxrsEntity(t *testing.T) {
	src := "@Path(\"/run\")\npublic class Run {\n @POST\n public String go(%s) throws Exception {\n  Runtime.getRuntime().exec(%s);\n  return \"ok\";\n }\n}\n"
	if got := run("Run.java", fmt.Sprintf(src, "String body", "body")); sinks(got) != Command {
		t.Fatalf("request body of a resource method not followed: %v", got)
	}
	if got := run("Run.java", fmt.Sprintf(src, "@Context UriInfo info", "\"date\"")); sinks(got) != 0 {
		t.Fatalf("fixed command reported: %v", got)
	}
}

// Struts fills an action's fields through its setters before execute runs.
func TestJavaStrutsActionFields(t *testing.T) {
	src := `public class Download extends ActionSupport {
  private String file;
  private int size;
  public void setFile(String file) { this.file = file; }
  public void setSize(int size) { this.size = size; }
  public String execute() throws Exception {
    new FileInputStream(new File("/srv/files", %s));
    return SUCCESS;
  }
}
`
	if got := run("Download.java", fmt.Sprintf(src, "file")); sinks(got) != Path {
		t.Fatalf("action field set by the request not followed: %v", got)
	}
	if got := run("Download.java", fmt.Sprintf(src, "String.valueOf(size)")); sinks(got) != 0 {
		t.Fatalf("number field reported: %v", got)
	}
}

func TestJavaLibrarySinks(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"hadoop", "  FileSystem fs = FileSystem.get(conf);\n  fs.delete(new org.apache.hadoop.fs.Path(\"/data/\" + p), true);\n", Path},
		{"hadoop fixed", "  FileSystem fs = FileSystem.get(conf);\n  fs.delete(new org.apache.hadoop.fs.Path(\"/data/tmp\"), true);\n", 0},
		{"value stack", "  ValueStack stack = ActionContext.getContext().getValueStack();\n  stack.findValue(p);\n", Code},
		{"value stack fixed", "  ValueStack stack = ActionContext.getContext().getValueStack();\n  stack.findValue(\"user.name\");\n", 0},
		{"jsoup", "  Jsoup.connect(p).get();\n", SSRF},
		{"jsoup fixed host", "  Jsoup.connect(\"https://news.example.com/\" + p).get();\n", 0},
		{"dispatcher", "  request.getRequestDispatcher(\"/WEB-INF/\" + p).forward(request, response);\n", Path},
	} {
		got := run("T.java", servlet+tc.body+" }\n}\n")
		if sinks(got) != tc.want {
			t.Errorf("%s: sinks %b, want %b: %v", tc.name, sinks(got), tc.want, got)
		}
	}
}

func TestJavaSpringRedirect(t *testing.T) {
	src := "@Controller\npublic class Login {\n @GetMapping(\"/done\")\n public String done(@RequestParam String next) {\n  return %s;\n }\n}\n"
	if got := run("Login.java", fmt.Sprintf(src, "\"redirect:\" + next")); sinks(got) != Redirect {
		t.Fatalf("redirect to a request value not found: %v", got)
	}
	if got := run("Login.java", fmt.Sprintf(src, "\"redirect:/home?tab=\" + next")); sinks(got) != 0 {
		t.Fatalf("redirect to a fixed path reported: %v", got)
	}
}

func TestJavaNetworkMessage(t *testing.T) {
	src := "public class LogProcessor implements RequestProcessor {\n public void process(Channel channel, Command command) {\n  String path = command.getBody();\n  new FileInputStream(%s);\n }\n}\n"
	if got := run("P.java", fmt.Sprintf(src, "path")); sinks(got) != Path {
		t.Fatalf("message from a peer not followed: %v", got)
	}
	if got := run("P.java", fmt.Sprintf(src, "\"/var/log/app.log\"")); sinks(got) != 0 {
		t.Fatalf("fixed path reported: %v", got)
	}
	h := "public class H extends SimpleChannelInboundHandler<String> {\n protected void channelRead0(ChannelHandlerContext ctx, String msg) throws Exception {\n  Runtime.getRuntime().exec(msg);\n }\n}\n"
	if got := run("H.java", h); sinks(got) != Command {
		t.Fatalf("netty message not followed: %v", got)
	}
}

func TestJavaJdbcURL(t *testing.T) {
	src := "@RestController\npublic class Ds {\n @PostMapping(\"/ds/test\")\n public String test(@RequestParam String host) throws Exception {\n  DriverManager.getConnection(%s, \"u\", \"p\");\n  return \"ok\";\n }\n}\n"
	if got := run("Ds.java", fmt.Sprintf(src, "\"jdbc:mysql://\" + host + \"/app\"")); sinks(got) != Code {
		t.Fatalf("JDBC URL from the request not found: %v", got)
	}
	if got := run("Ds.java", fmt.Sprintf(src, "\"jdbc:mysql://db.internal:3306/app\"")); sinks(got) != 0 {
		t.Fatalf("fixed JDBC URL reported: %v", got)
	}
}

func TestJavaResourceLookup(t *testing.T) {
	src := "class R {\n void serve(FacesContext ctx) throws Exception {\n  ExternalContext ext = ctx.getExternalContext();\n  String name = ext.getRequestPathInfo();\n  ext.getResourceAsStream(%s);\n }\n}\n"
	if got := run("R.java", fmt.Sprintf(src, "\"/resources/\" + name")); sinks(got) != Path {
		t.Fatalf("resource named by the request not found: %v", got)
	}
	if got := run("R.java", fmt.Sprintf(src, "\"/resources/app.css\"")); sinks(got) != 0 {
		t.Fatalf("fixed resource reported: %v", got)
	}
}

func TestJavaNamesInsideFiles(t *testing.T) {
	mail := "class Saver {\n void save(Message m, File dir) throws Exception {\n  Multipart mp = (Multipart) m.getContent();\n  MimeBodyPart part = (MimeBodyPart) mp.getBodyPart(0);\n  part.saveFile(new File(dir, %s));\n  new FileOutputStream(new File(dir, %s));\n }\n}\n"
	if got := run("S.java", fmt.Sprintf(mail, "\"a.bin\"", "part.getFileName()")); sinks(got) != Path {
		t.Fatalf("attachment name not followed: %v", got)
	}
	if got := run("S.java", fmt.Sprintf(mail, "\"a.bin\"", "FilenameUtils.getName(part.getFileName())")); sinks(got) != 0 {
		t.Fatalf("base name of an attachment reported: %v", got)
	}
	sling := "class S extends SlingSafeMethodsServlet {\n protected void doGet(SlingHttpServletRequest request, SlingHttpServletResponse response) {\n  String suffix = request.getRequestPathInfo().getSuffix();\n  request.getResourceResolver().getResource(%s);\n }\n}\n"
	if got := run("S.java", fmt.Sprintf(sling, "\"/apps/\" + suffix")); sinks(got) != Path {
		t.Fatalf("sling suffix not followed: %v", got)
	}
	if got := run("S.java", fmt.Sprintf(sling, "\"/apps/site/page\"")); sinks(got) != 0 {
		t.Fatalf("fixed resource reported: %v", got)
	}
}
