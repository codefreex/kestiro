// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import "strings"

// Web frameworks fill some parameters and fields from the request without
// an annotation that says so. These are the common cases.

var springMappings = map[string]bool{"RequestMapping": true, "GetMapping": true, "PostMapping": true, "PutMapping": true, "DeleteMapping": true, "PatchMapping": true}

var jaxrsMethods = map[string]bool{"GET": true, "POST": true, "PUT": true, "DELETE": true, "PATCH": true, "HEAD": true, "OPTIONS": true}

// frameworkTypes are parameter types a web framework fills with its own
// objects, not with request data.
var frameworkTypes = map[string]bool{"Model": true, "ModelMap": true, "ModelAndView": true, "BindingResult": true, "Errors": true, "RedirectAttributes": true,
	"HttpSession": true, "Principal": true, "Authentication": true, "Locale": true, "TimeZone": true, "ZoneId": true, "Pageable": true, "Sort": true,
	"HttpServletRequest": true, "HttpServletResponse": true, "ServletRequest": true, "ServletResponse": true, "WebRequest": true, "NativeWebRequest": true,
	"SessionStatus": true, "UriComponentsBuilder": true, "HttpEntity": true, "HttpHeaders": true, "InputStream": true, "OutputStream": true, "Reader": true,
	"Writer": true, "ServerWebExchange": true, "ServerHttpRequest": true, "ServerHttpResponse": true, "UserDetails": true, "SecurityContext": true,
	"UriInfo": true, "Request": true, "Response": true, "AsyncResponse": true, "SseEventSink": true, "Sse": true, "ContainerRequestContext": true,
	"HttpRequest": true, "Exchange": true, "Message": true, "Object": true}

// validationAnn only check a bound value; the value is still bound.
var validationAnn = map[string]bool{"Valid": true, "Validated": true, "NotNull": true, "NotBlank": true, "NotEmpty": true, "Nullable": true, "NonNull": true,
	"Size": true, "Email": true, "Length": true, "Min": true, "Max": true, "Pattern": true}

// springRoute: a request handler of a Spring MVC controller.
func springRoute(f *fn) bool {
	if f.Cls == nil || !hasAnn(f.Cls.Ann, "Controller", "RestController") {
		return false
	}
	for _, a := range f.Ann {
		if springMappings[a.Name] {
			return true
		}
	}
	return false
}

// jaxrsRoute: a resource method of a JAX-RS resource class.
func jaxrsRoute(f *fn) bool {
	for _, a := range f.Ann {
		if jaxrsMethods[a.Name] {
			return true
		}
	}
	return false
}

// implicitInput reports a parameter the framework binds from the request
// without an annotation: in Spring, simple values by name and objects field
// by field; in JAX-RS, the one unannotated parameter is the request body.
func implicitInput(f *fn, p param) bool {
	for _, a := range p.Ann {
		if !validationAnn[a] {
			return false
		}
	}
	if frameworkTypes[strings.TrimSuffix(p.T, "[]")] || numericType(p.T) || p.T == "" {
		return false
	}
	return springRoute(f) || jaxrsRoute(f)
}

// strutsAction: a Struts 2 action, whose fields with setters are filled
// from request parameters before its methods run.
func (e *engine) strutsAction(c *class) bool {
	for d := 0; c != nil && d < 6; d++ {
		if c.Super == "ActionSupport" {
			return true
		}
		for _, i := range c.Ifaces {
			if i == "Action" || i == "ModelDriven" {
				return true
			}
		}
		c = e.classNamed(c.Super, c.File)
	}
	return false
}

// actionFields are the fields of an action that a client sets through
// their setters.
func (e *engine) actionFields(fr *frame, c *class) map[string]val {
	out := map[string]val{}
	for _, f := range c.Fns {
		if !f.Public || len(f.Params) != 1 || !strings.HasPrefix(f.Name, "set") || len(f.Name) < 4 {
			continue
		}
		name := strings.ToLower(f.Name[3:4]) + f.Name[4:]
		fd := c.Fields[name]
		if fd == nil || numericType(fd.T) || fd.Static {
			continue
		}
		out[name] = val{t: e.origin(fr, f.Line, "the request parameter \""+name+"\""), typ: fd.T}
	}
	return out
}

// networkMessage reports the parameter of a socket handler that holds what
// a peer sent: Netty's channelRead(ctx, msg) and friends, and processors
// that take the connection and the decoded message (Channel, Command).
func networkMessage(f *fn, i int) bool {
	if i != 1 || len(f.Params) < 2 || f.Static {
		return false
	}
	first := f.Params[0].T
	switch f.Name {
	case "channelRead", "channelRead0", "messageReceived", "decode", "userEventTriggered":
		return first == "ChannelHandlerContext" && f.Name != "userEventTriggered"
	}
	return first == "Channel" && len(f.Params) == 2 && !numericType(f.Params[1].T) && f.Params[1].T != "Throwable"
}
