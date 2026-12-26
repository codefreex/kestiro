// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package access

import "strings"

// Libraries: what their objects are and what their functions give back.

var requestTypes = set("Request HttpServletRequest ServletRequest HttpRequest WebRequest NativeWebRequest NextRequest NextApiRequest IncomingMessage FastifyRequest ExpressRequest WP_REST_Request ServerRequestInterface ContainerRequestContext ServerRequest ServerHttpRequest Context HttpContext RequestEvent Ctx AuthRequest AuthenticatedRequest AuthedRequest CustomRequest RequestWithUser ApplicationCall RoutingContext ServerWebExchange IHttpContextAccessor")
var principalTypes = set("Principal Authentication ClaimsPrincipal UserDetails SecurityContext OAuth2User OidcUser Jwt JwtAuthenticationToken UserPrincipal CustomUserDetails UserDetailsImpl CurrentUser AuthenticatedUser JwtPayload IUserContext ICurrentUserService ICurrentUser UserInterface")
var responseTypes = set("Response HttpServletResponse HttpResponse NextApiResponse FastifyReply ServerResponse Reply Model ModelMap ModelAndView RedirectAttributes BindingResult ResponseWriter NextFunction BackgroundTasks")
var databaseTypes = set("PrismaClient PrismaService EntityManager DataSource Connection Session AsyncSession DbContext JdbcTemplate NamedParameterJdbcTemplate PDO mysqli Knex Pool Client Db Database SupabaseClient Firestore Sequelize IDbConnection SqlConnection MongoClient EntityManagerInterface ManagerRegistry DB DBTX Queries SessionFactory ObjectManager Tx SQLAlchemy Pgx SessionDep MongoTemplate DSLContext ISession IMongoDatabase")
var fileTypes = set("MultipartFile UploadFile IFormFile UploadedFile FileHeader Part FilePart File FormFile IFormFileCollection FileUpload FileItem")

// libraryType is the value of a parameter or field with a library's type.
func libraryType(base string) *val {
	switch {
	case requestTypes[base]:
		return &val{lib: "request"}
	case principalTypes[base]:
		return &val{id: idTrusted, from: place{name: base}}
	case databaseTypes[base]:
		return &val{lib: "db"}
	case base == "HttpSession" || base == "SessionInterface" || base == "ISession" || base == "SessionData":
		return &val{lib: "session"}
	case base == "UserManager" || base == "SignInManager":
		return &val{lib: "principal"}
	case base != "File" && fileTypes[base]:
		return &val{src: srcFile, key: "file", file: &upload{}}
	}
	return nil
}

// repositoryType names the records behind OrderRepository and orderService.
// The name of a service says less, so only data layers count.
func repositoryType(base string) string {
	base = strings.TrimPrefix(base, "_")
	for _, s := range []string{"Repository", "Repo", "Dao", "DAO", "Mapper", "Store", "Storage"} {
		if strings.HasSuffix(base, s) && len(base) > len(s) {
			if s == "Mapper" && strings.HasPrefix(base, "Object") {
				return ""
			}
			return resource(base)
		}
	}
	for _, s := range []string{"repository", "repo", "dao"} {
		if strings.HasSuffix(base, s) && len(base) > len(s) {
			return resource(base[:len(base)-len(s)])
		}
	}
	return ""
}

// repositoryOf names the records a repository class or interface keeps.
func (p *project) repositoryOf(c *class) string {
	for _, x := range p.lineage(c) {
		for _, b := range x.bases {
			i := strings.IndexByte(b, '<')
			if i < 0 {
				continue
			}
			switch lastName(b[:i]) {
			case "JpaRepository", "CrudRepository", "PagingAndSortingRepository", "MongoRepository", "ReactiveCrudRepository", "Repository", "BaseRepository", "GenericRepository", "R2dbcRepository", "ListCrudRepository", "PanacheRepository", "IRepository", "ServiceEntityRepository", "EntityRepository", "BaseMapper", "CRUDBase", "KotlinJdslJpqlExecutor", "CoroutineCrudRepository":
				inner := strings.Trim(b[i+1:], "<>")
				if j := strings.IndexByte(inner, ','); j > 0 {
					inner = inner[:j]
				}
				return resource(typeBase(inner))
			}
		}
	}
	// class CommentRepository extends ServiceEntityRepository
	if name, ok := strings.CutSuffix(c.name, "Repository"); ok && name != "" && p.isA(c, "ServiceEntityRepository", "EntityRepository", "ServiceDocumentRepository", "DocumentRepository") {
		return resource(name)
	}
	return ""
}

var modelBases = []string{"Model", "db.Model", "models.Model", "Base", "ApplicationRecord", "ActiveRecord", "Document", "Eloquent", "Authenticatable", "AbstractUser", "AbstractBaseUser", "BaseEntity", "SQLModel", "DeclarativeBase", "PanacheEntity", "EmbeddedDocument", "TimeStampedModel", "MappedAsDataclass", "IdentityUser", "PolymorphicModel", "DynamicDocument"}

// modelName is the resource a class stands for when its objects are stored.
func (p *project) modelName(c *class) string {
	if c == nil || c.iface {
		return ""
	}
	if hasDeco(c.decos, "Entity", "Table", "Document", "ORM\\Entity", "MappedSuperclass") != nil && c.file.lang != py {
		return resource(c.name)
	}
	if c.file.lang == rb && strings.HasPrefix(c.file.path, "app/models/") || strings.Contains(c.file.path, "/app/models/") && c.file.lang == rb {
		return resource(c.name)
	}
	for _, x := range p.lineage(c) {
		for _, b := range x.bases {
			b = strings.TrimPrefix(b, "::")
			for _, m := range modelBases {
				if b == m || lastName(b) == m && m != "Base" {
					if c.file.lang == py && lastName(b) == "Model" && !strings.Contains(b, ".") && b != "Model" {
						continue
					}
					if m == "Base" && p.ownBase(x) {
						continue
					}
					// SQLModel classes are tables only with table=True.
					if m == "SQLModel" {
						tab := false
						for _, y := range p.lineage(c) {
							for _, f := range y.fields {
								if f.name == "$table" || f.name == "__tablename__" {
									tab = true
								}
							}
						}
						if !tab {
							return ""
						}
					}
					return resource(c.name)
				}
			}
		}
	}
	for _, f := range c.fields {
		if f.name == "__tablename__" {
			return resource(c.name)
		}
	}
	return ""
}

// ownBase: the class called Base is written in the project and builds on
// nothing that stores records.
func (p *project) ownBase(c *class) bool {
	if c.file.lang != py {
		return false
	}
	b := p.class("Base", c.file)
	if b == nil || len(b.funcs) == 0 {
		return false
	}
	for _, x := range p.lineage(b) {
		for _, n := range x.bases {
			if n != "object" && lastName(n) != "ABC" {
				return false
			}
		}
	}
	return true
}

// libValue is what a name imported from a library stands for.
func libValue(lib string, e *ev, line int32) *val {
	if !strings.HasPrefix(lib, "mod:") {
		return nil
	}
	mod, name := lib[4:], ""
	if i := strings.IndexByte(mod, '#'); i >= 0 {
		mod, name = mod[:i], mod[i+1:]
	}
	switch mod {
	case "flask", "quart", "flask.globals":
		switch name {
		case "request":
			return e.request()
		case "session":
			return &val{lib: "session"}
		case "g":
			return &val{lib: "locals"}
		}
	case "flask_login", "flask_security", "flask_user":
		if name == "current_user" {
			return &val{id: idTrusted, from: e.at(line, "current_user")}
		}
	case "flask_jwt_extended", "flask_jwt":
		if name == "current_user" || name == "current_identity" {
			return &val{id: idTrusted, from: e.at(line, name)}
		}
	case "django.db.models":
		if name == "Q" || name == "F" {
			return &val{lib: lib}
		}
	case "django.db", "django.db.connection":
		if name == "connection" {
			return &val{lib: "db"}
		}
	case "django.contrib.auth.models":
		if name == "User" {
			return &val{lib: "model", model: "user"}
		}
	case "bottle", "sanic", "falcon":
		if name == "request" {
			return e.request()
		}
	case "process", "node:process":
		return &val{lib: "env"}
	case "typing", "pydantic":
		return &val{lib: lib}
	}
	return nil
}

func (e *ev) libMember(lib, name string, line int32) *val {
	sep := "#"
	if strings.Contains(lib, "#") {
		sep = "."
	}
	if name == "default" {
		return &val{lib: lib}
	}
	full := lib + sep + name
	if sep == "#" && e.file != nil && e.file.lang == golang {
		if v := e.p.goMember(strings.TrimPrefix(lib, "mod:"), name); v != nil {
			return v
		}
	}
	if v := libValue(full, e, line); v != nil {
		return v
	}
	if m, ok := strings.CutPrefix(full, "mod:net/http#Method"); ok { // http.MethodPost
		return text(strings.ToUpper(m))
	}
	if sep == "#" && modelImport(strings.TrimPrefix(lib, "mod:"), name) {
		return &val{lib: "model", model: resource(name)}
	}
	if (name == "environ" || name == "env") && (lib == "mod:os" || lib == "mod:process") {
		return &val{lib: "env"}
	}
	return &val{lib: full}
}

// libName is the library function a call reaches: "express#Router".
func libName(c *callSite) string {
	if c.recv != nil {
		if strings.HasPrefix(c.recv.lib, "mod:") {
			sep := "#"
			if strings.Contains(c.recv.lib, "#") {
				sep = "."
			}
			return c.recv.lib[4:] + sep + c.name
		}
		return ""
	}
	if c.fnv != nil && strings.HasPrefix(c.fnv.lib, "mod:") {
		return c.fnv.lib[4:]
	}
	return ""
}

var routerMakers = map[string]string{
	"express": "express", "express#Router": "express", "express#default": "express", "express-promise-router": "express", "polka": "express", "restify#createServer": "express", "router": "express", "find-my-way": "express",
	"koa": "koa", "koa-router": "koa", "@koa/router": "koa", "fastify": "fastify", "fastify#fastify": "fastify", "fastify#Fastify": "fastify",
	"hono#Hono": "hono", "hono/quick#Hono": "hono", "hono/tiny#Hono": "hono", "@hono/zod-openapi#OpenAPIHono": "hono", "itty-router#Router": "hono", "itty-router#AutoRouter": "hono", "elysia#Elysia": "hono", "hyper-express#Router": "express", "hyper-express#Server": "express",
	"flask#Flask": "flask", "flask#Blueprint": "flask", "quart#Quart": "flask", "quart#Blueprint": "flask", "sanic#Sanic": "flask", "sanic#Blueprint": "flask", "bottle#Bottle": "flask", "flask_openapi3#OpenAPI": "flask", "apiflask#APIFlask": "flask", "aiohttp.web#Application": "flask", "aiohttp.web#RouteTableDef": "flask", "apiflask#APIBlueprint": "flask",
	"fastapi#FastAPI": "fastapi", "fastapi#APIRouter": "fastapi", "fastapi.routing#APIRouter": "fastapi", "starlette.applications#Starlette": "fastapi", "ninja#NinjaAPI": "fastapi", "ninja#Router": "fastapi", "fastapi.applications#FastAPI": "fastapi", "litestar#Router": "fastapi",
	"rest_framework.routers#DefaultRouter": "drf", "rest_framework.routers#SimpleRouter": "drf", "rest_framework_nested.routers#NestedDefaultRouter": "drf", "rest_framework.routers.DefaultRouter": "drf",
}

func goRouter(full string) string {
	i := strings.LastIndexByte(full, '#')
	if i < 0 {
		return ""
	}
	mod, name := full[:i], full[i+1:]
	switch {
	case strings.HasSuffix(mod, "gin-gonic/gin") && (name == "Default" || name == "New"):
		return "gin"
	case strings.Contains(mod, "labstack/echo") && name == "New":
		return "echo"
	case strings.Contains(mod, "gofiber/fiber") && name == "New":
		return "fiber"
	case strings.Contains(mod, "go-chi/chi") && (name == "NewRouter" || name == "NewMux"), strings.Contains(mod, "gorilla/mux") && name == "NewRouter", mod == "net/http" && name == "NewServeMux", strings.Contains(mod, "julienschmidt/httprouter") && name == "New", strings.Contains(mod, "uptrace/bunrouter") && name == "New":
		return "chi"
	}
	return ""
}

// databases are the functions that open one.
func isDatabase(full string, p *project) bool {
	i := strings.IndexByte(full, '#')
	mod, name := full, ""
	if i >= 0 {
		mod, name = full[:i], full[i+1:]
	}
	switch mod {
	case "@prisma/client", "pg", "pg-promise", "mysql", "mysql2", "mysql2/promise", "better-sqlite3", "sqlite3", "sqlite", "knex", "@supabase/supabase-js", "@supabase/ssr", "@supabase/auth-helpers-nextjs", "sequelize", "@planetscale/database", "@neondatabase/serverless", "postgres", "monk", "nedb", "lowdb", "@libsql/client", "mongodb", "firebase-admin", "firebase-admin/firestore", "firebase/firestore", "drizzle-orm/node-postgres", "drizzle-orm/postgres-js", "drizzle-orm/neon-http", "drizzle-orm/libsql", "drizzle-orm/better-sqlite3", "drizzle-orm/mysql2", "@vercel/postgres", "kysely", "typeorm":
		switch name {
		case "", "default", "PrismaClient", "Pool", "Client", "createPool", "createConnection", "createClient", "createServerClient", "createServerComponentClient", "createRouteHandlerClient", "createMiddlewareClient", "Sequelize", "Database", "connect", "neon", "drizzle", "MongoClient", "getFirestore", "firestore", "Kysely", "DataSource", "getConnection", "getManager", "createBrowserClient", "Knex", "sql", "open":
			return true
		}
		return mod == "sqlite3" || mod == "firebase-admin" && name == "firestore"
	case "flask_sqlalchemy", "flask_pymongo", "pymongo", "motor.motor_asyncio", "sqlalchemy", "sqlalchemy.orm", "sqlalchemy.ext.asyncio", "psycopg2", "psycopg", "asyncpg", "mysql.connector", "pymysql", "MySQLdb", "aiosqlite", "sqlmodel", "peewee", "records", "databases", "mysql.connector.pooling", "flask_mysqldb":
		switch name {
		case "SQLAlchemy", "PyMongo", "MongoClient", "AsyncIOMotorClient", "create_engine", "sessionmaker", "Session", "scoped_session", "connect", "create_pool", "AsyncSession", "async_sessionmaker", "create_async_engine", "Database", "SqliteDatabase", "PostgresqlDatabase", "MySQL", "MySQLConnectionPool":
			return true
		}
	}
	if name == "Open" || name == "Connect" || name == "MustConnect" || name == "New" || name == "MustOpen" {
		return mod == "database/sql" || strings.HasSuffix(mod, "/gorm") || strings.HasSuffix(mod, "/sqlx") || strings.Contains(mod, "jackc/pgx") || strings.Contains(mod, "mongo-driver") || strings.Contains(mod, "/pgxpool")
	}
	return false
}

var queryNames = set("query execute exec raw queryraw queryrawunsafe executeraw executerawunsafe prepare queryrow queryrowcontext querycontext execcontext select get all run one any none many oneornone manyornone fetch fetchrow fetchval fetchone fetchall getresults getrow getvar getcol mysqliquery pgquery pgqueryparams mysqliprepare mysqlquery sqlitequery queryforobject queryforlist queryformap queryforrowset update createnativequery createquery createsqlquery findbysql text sql fromsqlraw fromsqlinterpolated executesqlraw executesqlrawasync executesqlinterpolated selectone selectall statement insert delete querysingle querysingleasync queryfirst queryfirstasync queryfirstordefault queryfirstordefaultasync querysingleordefault querysingleordefaultasync executescalar executescalarasync executeupdate executequery preparestatement prepareexecute unsafe each first namedexec namedquery mustexec batch selectcontext getcontext queryasync executeasync executemany pgexec multiquery querydb executestatement runquery dbquery querytyped executereader sqlcommand queryrowx queryx rawsql driverexecute selectrow selectfirst read prepared preparenamed bindparams addbatch")

// library handles functions of known libraries. Values, not checks.
func (e *ev) library(c *callSite) (*val, bool) {
	full, n := libName(c), plain(c.name)
	r := c.recv
	a0, a1 := argAt(c.args, 0), argAt(c.args, 1)
	if e.file.lang == cs { // var app = WebApplication.CreateBuilder(args).Build()
		if c.recvx != nil && lastName(dotted(c.recvx)) == "WebApplication" {
			if n == "create" {
				return e.makeRouter("aspnet", &callSite{x: c.x, name: c.name}), true
			}
			return &val{lib: "aspbuilder"}, true
		}
		if n == "build" && r != nil && r.lib == "aspbuilder" {
			return e.makeRouter("aspnet", &callSite{x: c.x, name: c.name}), true
		}
	}
	if full != "" {
		if k := routerMakers[full]; k != "" {
			return e.makeRouter(k, c), true
		}
		if k := goRouter(full); k != "" {
			return e.makeRouter(k, c), true
		}
		if v, ok := e.ormCall(c, full); ok {
			return v, true
		}
		if isDatabase(full, e.p) {
			return &val{lib: "db"}, true
		}
		if v, ok := e.frameworkCall(c, full); ok {
			return v, true
		}
	}
	if v, ok := e.sqlCall(c, n); ok {
		if e.file.lang == py && v != nil && v.op != nil && c.x != nil && c.x.x != nil && strings.HasPrefix(n, "execute") {
			if e.rows == nil {
				e.rows = map[string]*val{}
			}
			e.rows[dotted(c.x.x.x)] = v // cur.execute("SELECT ..."), then cur.fetchall()
		}
		return v, true
	}
	if e.file.lang == py && r != nil && r.op == nil && strings.HasPrefix(n, "fetch") && c.x != nil && c.x.x != nil && e.rows != nil {
		if v := e.rows[dotted(c.x.x.x)]; v != nil {
			return v.row1(n), true
		}
	}
	if e.file.lang == py && r != nil && r.op != nil && r.op.sql && r.field == "" && strings.HasPrefix(n, "fetch") { // conn.execute("SELECT ...").fetchone()
		return r.row1(n), true
	}
	if r != nil && r.lib == "db" {
		if v, ok := e.dbCall(c, n); ok {
			return v, true
		}
	}
	if r == nil && c.fnv != nil && c.fnv.lib == "db" { // knex("orders")
		if a0 != nil && a0.lit && a0.text != "" {
			return &val{lib: "model", model: resource(tableName(a0.text))}, true
		}
		if a0.record() != nil {
			return a0, true
		}
		return &val{lib: "db"}, true
	}
	if e.file.lang == golang {
		if v, ok := e.gormCall(c, n); ok {
			return v, true
		}
	}
	if v, ok := e.schemaCall(c, n); ok {
		return v, true
	}
	if v, ok := e.fileOut(c, n, full); ok {
		return v, true
	}
	if v, ok := e.modelText(c, n, full); ok {
		return v, true
	}
	if v, ok := e.payCall(c, n); ok {
		return v, true
	}
	if v, ok := e.runsText(c, n, full); ok {
		return v, true
	}
	if e.file.lang == php {
		if v, ok := e.wordpress(c, n); ok {
			return v, true
		}
	}
	_ = a1
	return nil, false
}

func tableName(s string) string {
	s = strings.Trim(s, "`\"[] ")
	if i := strings.IndexByte(s, ' '); i > 0 {
		s = s[:i]
	}
	return lastPart(s)
}

// ormCall handles model definitions and typed look-ups.
func (e *ev) ormCall(c *callSite, full string) (*val, bool) {
	i := strings.LastIndexAny(full, "#.")
	mod, name := full, ""
	if i >= 0 {
		mod, name = full[:i], full[i+1:]
	}
	a0 := argAt(c.args, 0)
	switch {
	case mod == "mongoose" && (name == "model") || name == "model" && strings.HasPrefix(mod, "mongoose"):
		if a0 != nil && a0.lit {
			r := resource(a0.text)
			if s := argAt(c.args, 1); s != nil && s.lib == "schema" {
				e.p.model(r).fromSchema(s, e.at(c.line(), a0.text))
			}
			return &val{lib: "model", model: r}, true
		}
	case strings.HasPrefix(mod, "mongoose") && name == "Schema":
		if a0 != nil && a0.obj != nil {
			return &val{lib: "schema", obj: a0.obj, line: c.line()}, true
		}
		return &val{lib: "schema"}, true
	case strings.HasPrefix(mod, "drizzle-orm/") && (strings.HasSuffix(name, "Table")):
		if a0 != nil && a0.lit {
			r := resource(a0.text)
			if s := argAt(c.args, 1); s != nil && s.obj != nil {
				e.p.model(r).fromSchema(&val{obj: s.obj}, e.at(c.line(), a0.text))
			}
			return &val{lib: "model", model: r}, true
		}
	case mod == "drizzle-orm":
		switch name {
		case "eq", "ne", "gt", "lt", "gte", "lte", "inArray", "like":
			if len(c.args) >= 2 {
				op := map[string]string{"ne": "!=", "gt": ">", "lt": "<", "gte": ">=", "lte": "<="}[name]
				if op == "" {
					op = "=="
				}
				return e.compare(op, c.args[0], c.args[1], c.line()), true
			}
		case "and", "or", "not":
			out := &val{}
			for _, a := range c.args {
				out.conds = append(out.conds, a.condsOrNil()...)
			}
			return out, true
		}
	case mod == "django.shortcuts" || mod == "rest_framework.generics" || mod == "flask_sqlalchemy" && name == "get_or_404":
		if name == "get_object_or_404" || name == "get_list_or_404" || name == "aget_object_or_404" {
			c.name = "get_object_or_404"
			return e.objectOr404(c)
		}
	case (mod == "sqlalchemy" || mod == "sqlmodel" || mod == "sqlalchemy.future" || mod == "sqlalchemy.sql") && (name == "select" || name == "update" || name == "delete" || name == "insert"):
		for _, a := range c.args {
			if m := e.modelOf(a); m != "" {
				k := map[string]opKind{"select": opList, "update": opUpdate, "delete": opDelete, "insert": opCreate}[name]
				return recordOf(e.newOp(k, m, c.line(), c.text()), c.line()), true
			}
		}
	case (mod == "sqlalchemy" || mod == "sqlmodel") && (name == "and_" || name == "or_"):
		out := &val{}
		for _, a := range c.args {
			out.conds = append(out.conds, a.condsOrNil()...)
		}
		return out, true
	case (mod == "django.db.models" || mod == "django.db.models.expressions") && name == "F":
		return &val{lib: "sqlexpr", line: c.line()}, true
	case mod == "django.db.models" && name == "Q":
		return &val{conds: e.condsOf(c)}, true
	case mod == "django.contrib.auth" && name == "get_user_model":
		return &val{lib: "model", model: "user"}, true
	case mod == "typeorm" && (name == "getRepository" || name == "getCustomRepository"):
		if m := e.modelOf(a0); m != "" {
			return &val{lib: "model", model: m}, true
		}
	case mod == "firebase/firestore" || mod == "firebase-admin/firestore":
		return e.firestore(c, name)
	case mod == "next/headers":
		switch name {
		case "cookies":
			return e.part(srcCookie, ""), true
		case "headers":
			return e.part(srcHeader, ""), true
		}
	}
	return nil, false
}

// firestore handles the functions of the modular client: doc(db, "x", id).
func (e *ev) firestore(c *callSite, name string) (*val, bool) {
	switch name {
	case "doc", "collection":
		var res string
		var id *val
		for _, a := range c.args {
			if a == nil || a.lib == "db" {
				continue
			}
			if a.op != nil {
				return a, true
			}
			if a.lit && len(a.parts) == 0 {
				for i, s := range strings.Split(a.text, "/") {
					if i%2 == 0 {
						res = resource(s)
					}
				}
				continue
			}
			if a.lit {
				res = resource(strings.Split(a.text, "/")[0])
				id = argAt(a.parts, len(a.parts)-1)
				continue
			}
			id = a
		}
		if res == "" {
			return nil, false
		}
		if name == "collection" && id == nil {
			return &val{lib: "model", model: res}, true
		}
		o := e.newOp(opRead, res, c.line(), c.text())
		e.drop(o)
		o.conds = []cond{{field: "id", v: id}}
		return recordOf(o, c.line()), true
	case "query":
		o := e.newOp(opList, "", c.line(), c.text())
		for _, a := range c.args {
			if a != nil && a.model != "" {
				o.res = a.model
			}
			o.conds = append(o.conds, a.condsOrNil()...)
		}
		return recordOf(o, c.line()), true
	case "where":
		return &val{conds: e.condsOf(c)}, true
	case "getDoc", "getDocs", "deleteDoc", "updateDoc", "setDoc", "addDoc", "onSnapshot":
		a := argAt(c.args, 0)
		if a == nil {
			return nil, true
		}
		k := map[string]opKind{"getDoc": opRead, "getDocs": opList, "onSnapshot": opList, "deleteDoc": opDelete, "updateDoc": opUpdate, "setDoc": opUpdate, "addDoc": opCreate}[name]
		if a.model != "" {
			o := e.newOp(k, a.model, c.line(), c.text())
			o.sets, o.all = setsOf(c.args[1:], nil, nil)
			return recordOf(o, c.line()), true
		}
		if a.op != nil {
			o := e.newOp(k, a.op.res, c.line(), c.text())
			o.conds = a.op.conds
			o.sets, o.all = setsOf(c.args[1:], nil, nil)
			return recordOf(o, c.line()), true
		}
		return nil, true
	case "runTransaction":
		return nil, false
	case "getFirestore", "initializeFirestore":
		return &val{lib: "db"}, true
	}
	return nil, false
}

// modelOf names the records behind a class or model value.
func (e *ev) modelOf(v *val) string {
	switch {
	case v == nil:
		return ""
	case v.cls != nil:
		if m := e.p.modelName(v.cls); m != "" {
			return m
		}
		return resource(v.cls.name)
	case v.model != "":
		return v.model
	case v.typ != "" && v.obj != nil && v.obj.cls != nil:
		return e.p.modelName(v.obj.cls)
	}
	return ""
}

// sqlCall handles statements given as text.
func (e *ev) sqlCall(c *callSite, n string) (*val, bool) {
	for i, a := range c.args {
		if i > 2 {
			break
		}
		if a != nil && a.op != nil && a.op.sql && a.field == "" && (n == "execute" || n == "query" || n == "exec" || n == "scalars" || n == "scalar" || n == "fetchall" || n == "fetchone" || n == "getresults" || n == "getrow" || n == "getvar") {
			// execute(text("..."), {...}), $wpdb->get_row($wpdb->prepare(...))
			o := a.op
			o.facts = e.facts
			o.tx, o.lock = o.tx || e.tx > 0, o.lock || e.lk > 0
			e.bindAll(o, c.args[i+1:])
			return a, true
		}
		if a.isAI() && a.op == nil && a.obj == nil && (isSQL(a) || i == 0) && (c.recv != nil && c.recv.lib == "db" || n == "execute" || n == "executesql" || n == "query" || n == "raw" || n == "exec" || n == "queryraw" || n == "queryrawunsafe" || n == "executerawunsafe" || n == "text" || n == "readsqlquery" || n == "readsql") {
			e.sink("sql", a, c.line(), c.name)
			if !isSQL(a) {
				return &val{ai: true, line: c.line()}, true
			}
		}
		if !isSQL(a) {
			if a != nil && a.lit && startsTx.MatchString(a.text) {
				e.tx++ // until the end of the handler
				if hasAny(strings.ToLower(a.text), "lock", "serializable") {
					e.lk++
				}
			}
			continue
		}
		db := c.recv != nil && (c.recv.lib == "db" || c.recv.op != nil || c.recv.model != "")
		if !db && !queryNames[n] && !hasAny(n, "query", "sql", "execute") {
			return nil, false
		}
		rest := append([]*val{}, c.args[i+1:]...)
		if c.named != nil {
			o := &object{}
			for _, k := range c.order {
				o.set(k, c.named[k])
			}
			rest = append(rest, &val{obj: o})
		}
		var cbs []*closure
		vals := rest[:0:0]
		for _, x := range rest {
			if x != nil && x.fn != nil {
				cbs = append(cbs, x.fn)
				continue
			}
			vals = append(vals, x)
		}
		if i < len(c.argx) { // def run_query(sql, args): cursor.execute(sql, args)
			e.spot = e.asker(c.argx[i])
		}
		v := e.sqlOp(a, vals, c.line(), c.text())
		e.spot = place{}
		if v == nil {
			return nil, false
		}
		if out := i - 1; out >= 0 && out < len(c.argx) && e.file.lang == golang && c.argx[out] != nil &&
			(c.argx[out].op == xUn && c.argx[out].name == "&" || i == 1 && (n == "get" || n == "select")) { // db.Get(&order, "SELECT ...")
			e.assignOut(c.argx[out], v, c.s)
			return &val{err: true, neg: v.op.found(), parts: nil}, true
		}
		for _, k := range cbs {
			e.queryBack(k, v)
		}
		return v, true
	}
	return nil, false
}

// phpStatement handles the functions of the mysqli and pg extensions that work
// on a statement or a result.
func (e *ev) phpStatement(c *callSite) (*val, bool) {
	a := argAt(c.args, 0)
	if e.file.lang != php || c.recv != nil || a == nil || a.op == nil {
		return nil, false
	}
	switch c.name {
	case "mysqli_stmt_bind_param":
		if len(c.args) > 2 {
			e.bindAll(a.op, c.args[2:])
		}
		return nil, true
	case "mysqli_stmt_execute", "mysqli_stmt_get_result", "mysqli_stmt_store_result", "mysqli_fetch_all", "pg_fetch_all":
		a.op.facts = e.facts
		return a, true
	case "mysqli_fetch_assoc", "mysqli_fetch_array", "mysqli_fetch_object", "mysqli_fetch_row", "pg_fetch_assoc", "pg_fetch_array", "pg_fetch_object", "pg_fetch_row":
		return a, true
	case "mysqli_num_rows", "pg_num_rows", "mysqli_stmt_num_rows":
		pos, neg := a.truthy()
		return &val{pos: pos, neg: neg, parts: []*val{a}}, true
	}
	return nil, false
}

// queryBack runs the callback of a query: (err, rows) or (row).
func (e *ev) queryBack(k *closure, v *val) {
	base := e.facts
	args := []*val{v}
	if len(k.fn.params) >= 2 || len(k.fn.params) == 1 && hasAny(plain(k.fn.params[0].name), "err") {
		pos, neg := v.truthy()
		_ = pos
		args = []*val{{err: true, neg: nil, pos: neg}, v}
	}
	e.run(k, nil, args, nil)
	e.dead, e.facts = false, base
}

// assignOut stores a result in a variable given by address.
func (e *ev) assignOut(x *expr, v *val, s *scope) string {
	if x != nil && x.op == xUn && x.name == "&" {
		x = x.x
	}
	if x == nil || x.op != xIdent && x.op != xMember {
		return ""
	}
	typ := ""
	if old := e.eval(x, s); old != nil {
		typ = old.typ
		if typ == "" && len(old.list) > 0 && old.list[0] != nil {
			typ = old.list[0].typ
		}
		if typ == "" && old.cls != nil {
			typ = old.cls.name
		}
		if old.op != nil && v.op != nil && v.op.res == "" {
			v.op.res = old.op.res
		}
	}
	w := *v
	w.typ = typ
	save := e.cond
	e.cond = 0
	e.assign(x, &w, s, false)
	e.cond = save
	return typ
}

// dbCall handles methods of a database handle.
func (e *ev) dbCall(c *callSite, n string) (*val, bool) {
	line := c.line()
	a0 := argAt(c.args, 0)
	n = strings.TrimSuffix(n, "andflush") // MikroORM: persistAndFlush(order)
	rest := func() *callSite {
		cc := *c
		cc.args = c.args[1:]
		if len(c.argx) > 0 {
			cc.argx = c.argx[1:]
		}
		return &cc
	}
	switch n {
	case "from", "table", "collection", "into", "collectiongroup", "getcollection", "repository", "getrepository", "gettreerepository", "withschema", "entity", "set", "createqueryfor", "selectfrom", "updatetable", "insertinto", "deletefrom", "getmongorepository":
		if a0 != nil && a0.lit && a0.text != "" && len(a0.parts) == 0 {
			m := &val{lib: "model", model: resource(tableName(a0.text))}
			switch n {
			case "updatetable", "deletefrom", "insertinto", "selectfrom":
				k := map[string]opKind{"updatetable": opUpdate, "deletefrom": opDelete, "insertinto": opCreate, "selectfrom": opList}[n]
				return recordOf(e.newOp(k, m.model, line, c.text()), line), true
			}
			return m, true
		}
		if m := e.modelOf(a0); m != "" {
			return &val{lib: "model", model: m}, true
		}
		if n == "from" {
			return &val{lib: "db"}, true
		}
	case "model", "define": // sequelize.define("Order", {...}), mongoose
		if a0 != nil && a0.lit && a0.text != "" {
			r := resource(a0.text)
			if s := argAt(c.args, 1); s != nil && s.obj != nil {
				e.p.model(r).fromSchema(s, e.at(line, a0.text))
			}
			return &val{lib: "model", model: r}, true
		}
		if m := e.modelOf(a0); m != "" {
			return &val{lib: "model", model: m}, true
		}
		if a0 != nil && a0.op != nil && a0.field == "" && a0.op.fresh && a0.op.kind == opCreate && len(a0.op.sets) == 0 { // Model(&Article{})
			return &val{lib: "model", model: a0.op.res}, true
		}
	case "query", "scalars", "scalar", "select", "createquerybuilder":
		for _, a := range c.args {
			if m := e.modelOf(a); m != "" {
				return recordOf(e.newOp(opList, m, line, c.text()), line), true
			}
			if a != nil && a.op != nil && a.field == "" {
				a.op.facts = e.facts
				if n == "scalar" {
					a.op.kind = opRead
				}
				return a, true
			}
		}
		if n == "query" || n == "select" || n == "createquerybuilder" {
			return &val{lib: "db"}, true
		}
	case "execute":
		if a0 != nil && a0.op != nil && a0.field == "" {
			a0.op.facts, a0.op.tx, a0.op.lock = e.facts, a0.op.tx || e.tx > 0, a0.op.lock || e.lk > 0
			return a0, true
		}
	case "insert", "update", "delete", "remove", "get", "find", "findone", "first", "findfirst", "findoneby", "findby", "findoneorfail", "findonebyorfail", "save", "create", "merge", "add", "persist", "refresh", "getreference", "load", "count", "exists", "upsert", "findandcount", "softdelete", "findasync", "addasync", "getone", "refreshentity", "deleteby", "addall", "findoneorthrow", "entry", "updaterange", "removerange", "attach", "expunge", "bulksaveobjects", "saveorupdate", "increment", "decrement", "getref", "getor404", "firstor404", "oneor404":
		if m := e.modelOf(a0); m != "" && (a0.op == nil) && a0.obj == nil {
			if n == "increment" || n == "decrement" {
				o := e.newOp(opUpdate, m, line, c.text())
				o.atomic = true
				cc := rest()
				if len(cc.args) >= 2 {
					o.conds = objConds(cc.args[0], 0)
					f := ""
					if cc.args[1] != nil {
						f = cc.args[1].text
					}
					o.sets = []cond{{field: f, v: argAt(cc.args, 2), op: n}}
				}
				return recordOf(o, line), true
			}
			vb, ok := verbOf(c.name)
			if !ok {
				return recordOf(e.newOp(opRead, m, line, c.text()), line), true
			}
			cc := rest()
			cc.model = m
			if len(cc.args) == 0 && len(cc.order) == 0 { // delete(Order).where(...), update(orders).set()
				return recordOf(e.newOp(vb.kind, m, line, c.text()), line), true
			}
			return e.runVerb(cc, vb, nil, m), true
		}
		if a0 != nil && a0.op != nil && a0.field == "" {
			switch n {
			case "delete", "remove":
				o := e.newOp(opDelete, a0.op.res, line, c.text())
				o.base = a0.op
				return nil, true
			case "refresh", "expunge", "attach", "refreshentity":
				return a0, true
			}
			return e.keepRecord(a0, c), true
		}
	case "addobject":
	case "commit", "savechanges", "savechangesasync", "flush", "close", "rollback", "ping", "connect", "disconnect", "end", "release", "starttransaction", "committransaction", "savechangesandwait":
		return nil, true
	case "transaction", "begintransaction", "withtransaction", "begin", "atomic", "beginasync", "begintransactionasync", "tx", "beginnested", "executetransaction":
		if len(c.callbacks()) > 0 {
			return nil, false
		}
		e.tx++ // until the end of the handler
		if hardLock(c.x) {
			e.lk++
		}
		return &val{lib: "db", list: nil}, true
	case "cursor", "session", "getconnection", "client", "db", "acquire", "connection", "getclient", "getdatabase", "getfirestore", "raw", "schema", "prepare", "unscoped", "withcontext", "debug", "scopes", "context", "createcommand", "opensession", "getsession", "extends", "getmanager", "createqueryrunner":
		return &val{lib: "db"}, true
	case "getuser", "getsession2":
	}
	return nil, false
}

// gormCall handles GORM, where the variable that is filled names the table.
func (e *ev) gormCall(c *callSite, n string) (*val, bool) {
	r := c.recv
	if r == nil || !(r.lib == "db" || r.op != nil && r.field == "" || r.typ == "*gorm.DB" || r.typ == "gorm.DB") {
		return nil, false
	}
	line := c.line()
	var o *dataOp
	if r.op != nil {
		o = r.op
	}
	need := func(k opKind) *dataOp {
		if o == nil {
			o = e.newOp(k, "", line, c.text())
		}
		return o
	}
	out := func(x *expr) string {
		if x != nil && x.op == xUn && x.name == "&" {
			x = x.x
		}
		if x == nil {
			return ""
		}
		if x.op == xNew {
			return typeBase(dotted(x.x))
		}
		if x.op == xCall || x.op == xObj || x.op == xTyped {
			return typeBase(x.name + dotted(x.x))
		}
		v := e.eval(x, c.s)
		if v == nil {
			return ""
		}
		if v.op != nil {
			return "=" + v.op.res
		}
		if v.typ != "" {
			return typeBase(v.typ)
		}
		if v.cls != nil {
			return v.cls.name
		}
		return ""
	}
	name := func(k int) {
		if k < len(c.argx) && o.res == "" {
			t := out(c.argx[k])
			if strings.HasPrefix(t, "=") {
				o.res = t[1:]
			} else {
				o.res = resource(t)
			}
		}
	}
	switch n {
	case "where", "not", "or":
		need(opList)
		cc := *c
		o.conds = append(o.conds, e.condsOf(&cc)...)
		if len(c.args) == 1 && c.args[0] != nil && c.args[0].obj != nil {
			_ = cc
		}
		return recordOf(o, line), true
	case "model":
		need(opList)
		if a := argAt(c.args, 0); a != nil && a.op != nil {
			u := e.changeOf(a.op, line, c.text())
			return recordOf(u, line), true
		}
		name(0)
		return recordOf(o, line), true
	case "preload", "joins", "order", "limit", "offset", "select", "omit", "unscoped", "clauses", "session", "table", "debug", "group", "distinct", "set", "withcontext":
		need(opList)
		if n == "clauses" {
			o.lock = o.lock || hardLock(c.x)
			o.tx = o.tx || o.lock || lockWord(c.x)
		}
		if n == "table" {
			if a := argAt(c.args, 0); a != nil && a.lit {
				o.res = resource(tableName(a.text))
			}
		}
		return recordOf(o, line), true
	case "first", "find", "take", "last", "scan", "firstorcreate", "firstorinit":
		if len(c.argx) == 0 || c.argx[0] == nil || c.argx[0].op != xUn && !(c.args[0] != nil && c.args[0].typ != "") {
			return nil, false
		}
		if n == "scan" && o != nil && o.sql && (len(c.argx) > 1 || len(o.cols) == 1) { // database/sql: one variable per column
			return nil, false
		}
		need(opRead)
		o.kind = opRead
		if n == "find" {
			o.kind = opList
		}
		o.facts, o.line = e.facts, line
		name(0)
		if len(c.args) > 1 {
			cc := *c
			cc.args = c.args[1:]
			o.conds = append(o.conds, e.condsOf(&cc)...)
		}
		v := recordOf(o, line)
		e.assignOut(c.argx[0], v, c.s)
		return v, true
	case "create", "save", "delete", "updates", "update", "updatecolumn", "updatecolumns":
		a := argAt(c.args, 0)
		if n == "update" || n == "updates" || strings.HasPrefix(n, "updatecolumn") {
			need(opUpdate)
			o.kind, o.facts, o.line, o.via = opUpdate, e.facts, line, c.text()
			if len(c.args) == 2 && a != nil && a.lit {
				o.sets = append(o.sets, cond{field: a.text, v: c.args[1]})
				o.atomic = o.atomic || c.args[1] != nil && c.args[1].lib == "sqlexpr"
			} else {
				s, all := setsOf(c.args, nil, nil)
				o.sets = append(o.sets, s...)
				if all != nil {
					o.all = all
				}
			}
			return recordOf(o, line), true
		}
		if n == "delete" {
			if a != nil && a.op != nil {
				d := e.newOp(opDelete, a.op.res, line, c.text())
				d.base = a.op
				return recordOf(d, line), true
			}
			need(opDelete)
			o.kind, o.facts, o.line, o.via = opDelete, e.facts, line, c.text()
			name(0)
			if len(c.args) > 1 {
				cc := *c
				cc.args = c.args[1:]
				o.conds = append(o.conds, e.condsOf(&cc)...)
			}
			return recordOf(o, line), true
		}
		if a != nil && a.op != nil {
			return e.keepRecord(a, c), true
		}
		need(opCreate)
		o.kind, o.facts, o.line, o.via = opCreate, e.facts, line, c.text()
		name(0)
		o.sets, o.all = setsOf(c.args, nil, nil)
		if o.res == "" && a != nil && a.typ != "" {
			o.res = resource(typeBase(a.typ))
		}
		if n == "save" && a != nil && a.whole {
			o.entity = true
		}
		return recordOf(o, line), true
	case "begin":
		e.tx++
		return &val{lib: "db"}, true
	case "expr":
		return sqlExpr(c), true
	}
	return nil, false
}

// sqlExpr is gorm.Expr("balance + ?", amount): the database works it out.
func sqlExpr(c *callSite) *val {
	t := textOf(argAt(c.args, 0))
	return &val{lib: "sqlexpr", parts: c.args, plus: strings.Contains(t, "+") && !strings.Contains(t, "-"), minus: strings.Contains(t, "-"), line: c.line()}
}

// schemaCall reads validation schemas: zod, joi, yup, valibot, marshmallow.
func (e *ev) schemaCall(c *callSite, n string) (*val, bool) {
	full := libName(c)
	mod := full
	if i := strings.IndexByte(mod, '#'); i >= 0 {
		mod = mod[:i]
	}
	r := c.recv
	isLib := mod == "zod" || mod == "joi" || mod == "@hapi/joi" || mod == "yup" || mod == "valibot" || mod == "superstruct" || mod == "zod/v4" || mod == "@hono/zod-openapi"
	switch {
	case isLib && r != nil:
		v := &val{lib: "schema", text: n, line: c.line()}
		if a := argAt(c.args, 0); a != nil && a.obj != nil && (n == "object" || n == "strictobject" || n == "looseobject" || n == "keys") {
			v.obj, v.limit = a.obj, n != "looseobject"
		} else if n == "array" || n == "optional" {
			if a := argAt(c.args, 0); a != nil && a.lib == "schema" {
				return a, true
			}
		}
		return v, true
	case r != nil && r.lib == "schema":
		c2 := *r
		switch n {
		case "parse", "safeparse", "parseasync", "safeparseasync", "validate", "validateasync", "validatesync", "attempt", "cast":
			a := argAt(c.args, 0)
			w := wholeIn(a)
			if w == nil {
				if a == nil {
					return nil, true
				}
				return a, true
			}
			out := &val{src: w.src, whole: true, limit: r.limit, line: c.line()}
			if r.obj != nil {
				out.keys = append([]string{}, r.obj.order...)
				for _, k := range r.obj.order {
					if s := r.obj.fields[k]; s != nil && s.lib == "schema" && hasAny(s.text, "min", "positive", "nonnegative", "gte", "gt", "enum", "literal", "greater", "natural") {
						e.facts = e.facts.and(facts{{k: fRange, key: k}})
					}
				}
			} else {
				out.limit = false
			}
			if n == "parse" || n == "parseasync" || n == "cast" || n == "validateasync" {
				return out, true
			}
			return &val{obj: &object{fields: map[string]*val{"data": out, "value": out, "error": {err: true}, "success": nil}, order: []string{"data", "value", "error", "success"}}}, true
		case "extend", "merge", "append", "keys", "concat", "augment", "safeextend":
			o := &object{}
			for _, s := range []*val{r, argAt(c.args, 0)} {
				if s != nil && s.obj != nil {
					for _, k := range s.obj.order {
						o.set(k, s.obj.fields[k])
					}
				}
			}
			c2.obj = o
			return &c2, true
		case "passthrough", "unknown", "loose", "catchall":
			c2.limit = false
			return &c2, true
		case "pick", "omit":
			a := argAt(c.args, 0)
			if a != nil && a.obj != nil && r.obj != nil {
				o := &object{}
				for _, k := range r.obj.order {
					if (a.obj.get(k) != nil) == (n == "pick") {
						o.set(k, r.obj.fields[k])
					}
				}
				c2.obj = o
			}
			return &c2, true
		default:
			c2.text += "|" + n
			return &c2, true
		}
	}
	return nil, false
}

// fileOut follows files that are written.
func (e *ev) fileOut(c *callSite, n, full string) (*val, bool) {
	a0, a1 := argAt(c.args, 0), argAt(c.args, 1)
	line := c.line()
	r := c.recv
	isFile := func(v *val) bool {
		return v != nil && v.find(func(x *val) bool { return x.file != nil || x.src&srcFile != 0 }) != nil
	}
	switch n {
	case "startstandaloneserver", "expressmiddleware", "apolloserver", "createyoga", "createhandler", "startserverandcreatenexthandler", "startserverandcreatelambdahandler", "makehandler", "graphqlserver", "graphqlhttp", "expressgraphql":
		for _, a := range c.args { // what resolvers get as their context
			if a != nil && a.fn != nil && strings.HasSuffix(n, "http") { // graphqlHTTP((req) => ({ schema, rootValue, context }))
				if v := e.run(a.fn, nil, []*val{e.request()}, nil); v != nil && v.obj != nil {
					e.p.gqlContext, e.p.gqlOptions = a.fn, true
					a = v
				}
			}
			if o := a.objGet("rootValue"); o != nil && o.obj != nil && len(e.p.gqlRoots) < 20 {
				e.p.gqlRoots = append(e.p.gqlRoots, o.obj)
			}
			if f := a.objGet("context"); f != nil && f.fn != nil && f.fn.fn != nil {
				e.p.gqlContext = f.fn
			}
		}
	case "frombuffer", "fromfile", "filetypefrombuffer", "filetypefromstream", "filetypefromblob", "filetypefromfile", "detectcontenttype", "mimecontenttype", "finfofile", "finfobuffer", "exifimagetype", "getimagesize":
		for _, a := range c.args {
			if isFile(a) {
				u := &upload{line: c.line()}
				if x := a.find(func(x *val) bool { return x.file != nil }); x != nil {
					u = x.file
				}
				return &val{src: srcFile, key: realType, file: u, line: c.line()}, true
			}
		}
	case "moveuploadedfile", "rename", "renamesync", "copyfile", "copyfilesync", "copy", "cp", "move", "mv", "copyfileobj", "movefile", "saveuploadedfile", "copyinputstreamtofile", "copytofile", "transferto", "putfileas":
		if a0 != nil && a1 != nil && (isFile(a0) || isFile(a1)) {
			f, p := a0, a1
			if n == "saveuploadedfile" || !isFile(a0) {
				if !isFile(a0) {
					f, p = a1, a0
				}
			}
			if n == "copy" && e.file.lang == golang || n == "copyfileobj" && p.lib != "out" && f.lib == "out" { // io.Copy(dst, src)
				f, p = a1, a0
			}
			if p != nil && p.lib == "out" {
				p = argAt(p.parts, 0)
			}
			e.stored(f, p, line, c.text())
			if n == "saveuploadedfile" {
				return &val{err: true}, true
			}
			return &val{}, true
		}
	case "writefile", "writefilesync", "fileputcontents", "write", "writeallbytes", "writeallbytesasync", "outputfile", "writebytes", "save", "put", "putobject", "upload", "savefile", "storefile":
		if r != nil && r.lib == "out" && a0 != nil {
			if isFile(a0) {
				e.stored(a0, argAt(r.parts, 0), line, "write()")
			} else if q := a0.request(); q != nil && a0.id == 0 {
				e.storedText(a0, argAt(r.parts, 0), line, "write()")
			}
			return &val{}, true
		}
		if a0 != nil && a1 != nil && (r == nil || r.op == nil && r.model == "") {
			if isFile(a1) {
				e.stored(a1, a0, line, c.text())
				return &val{}, true
			}
			if (n == "writefile" || n == "writefilesync" || n == "fileputcontents" || n == "writeallbytes" || n == "writeallbytesasync") && a1.request() != nil {
				e.storedText(a1, a0, line, c.text())
				return &val{}, true
			}
		}
	case "open", "create", "createwritestream", "openfile", "openwrite", "aiofilesopen", "filestream", "fileoutputstream", "fopen", "bufferedoutputstream", "newfile":
		if r != nil && (r.op != nil || r.model != "" || r.lib == "db" || r.src != 0 || r.router != nil) {
			return nil, false
		}
		if n == "create" && !hasAny(full, "os#") && !hasAny(plain(dotted(c.recvx)), "file") {
			return nil, false
		}
		if a0 == nil {
			return nil, false
		}
		if n == "bufferedoutputstream" && a0.lib == "out" {
			return a0, true
		}
		if n == "open" && a0.file != nil && a0.lib == "" && len(a0.parts) == 0 && len(c.args) == 1 && a0.key != "file name" {
			return a0, true // reading the upload itself
		}
		if n == "open" || n == "fopen" {
			mode := ""
			if a1 != nil {
				mode = a1.text
			}
			if m := c.named["mode"]; m != nil {
				mode = m.text
			}
			if !strings.ContainsAny(mode, "wax+") {
				return nil, false
			}
		}
		v := &val{lib: "out", parts: []*val{a0}, line: line}
		for _, k := range c.callbacks() { // File.open(path, "wb") { |f| ... }
			e.run(k, nil, []*val{v}, nil)
			e.dead = false
		}
		return v, true
	case "pipe", "pipeline", "pump", "pipeto":
		if n == "pipe" && a0 != nil && a0.lib == "out" && isFile(r) {
			e.stored(r, argAt(a0.parts, 0), line, "pipe()")
			return a0, true
		}
		if n != "pipe" && a1 != nil && a1.lib == "out" && isFile(a0) {
			e.stored(a0, argAt(a1.parts, 0), line, c.text())
			return a1, true
		}
	case "join", "resolve", "combine", "get", "of", "path", "file", "basename", "secure_filename", "securefilename", "normalize", "joinpath", "extname", "ext", "pathinfo", "getextension", "getfileextension", "splitext", "getfilename", "filenameutilsgetextension", "wpuniquefilename", "sanitizefilename", "parsepath":
		switch n {
		case "join", "resolve", "combine", "joinpath":
			if n == "join" && r != nil && r.lit || r != nil && r.src != 0 {
				return nil, false
			}
			if n == "join" && r != nil && r.lib == "" && len(r.list)+len(r.parts) > 0 && len(c.args) == 1 && a0 != nil && a0.lit {
				return nil, false // [a, b].join(",") is text, not a path
			}
			var vs []*val
			for i, a := range c.args {
				if i > 0 {
					vs = append(vs, text("/"))
				}
				vs = append(vs, a)
			}
			if len(vs) > 0 && (full != "" || r != nil) && !(n == "resolve" && len(c.args) == 1 && a0 != nil && a0.fn != nil) && (r == nil || r.op == nil) {
				return concat(vs...), true
			}
		case "get", "of":
			if rn := dotted(c.recvx); (rn == "Paths" || rn == "Path") && a0 != nil {
				var vs []*val
				for i, a := range c.args {
					if i > 0 {
						vs = append(vs, text("/"))
					}
					vs = append(vs, a)
				}
				return concat(vs...), true
			}
		case "path", "file":
			if r == nil && a0 != nil && a1 != nil && e.file.lang == java || c.x != nil && c.x.op == xNew && a0 != nil && a1 != nil {
				return concat(a0, text("/"), a1), true
			}
		case "extname", "ext", "getextension", "getfileextension", "splitext", "filenameutilsgetextension", "pathinfo":
			if a0 != nil && a0.find(func(x *val) bool { return x.src&srcFile != 0 }) != nil {
				f := a0.find(func(x *val) bool { return x.src&srcFile != 0 })
				if n == "pathinfo" && a1 == nil && len(c.argx) < 2 {
					return &val{obj: &object{fields: map[string]*val{"extension": {src: srcFile, key: "file extension", file: f.file}, "filename": {src: srcFile, key: "file name", file: f.file}, "basename": {src: srcFile, key: "file name", file: f.file}}, order: []string{"extension", "filename", "basename"}}}, true
				}
				return &val{src: srcFile, key: "file extension", file: f.file, line: line}, true
			}
		case "basename", "securefilename", "normalize", "getfilename", "sanitizefilename", "wpuniquefilename":
			for _, a := range c.args {
				if a != nil && a.request() != nil {
					return a, true
				}
			}
			return a0, true
		}
	}
	return nil, false
}

// storedText notes a file whose name and content are both request fields.
func (e *ev) storedText(data, p *val, line int32, via string) {
	if e.quiet || p.request() == nil || data.request() == nil {
		return
	}
	if data.obj != nil && !data.whole { // a report the program puts together
		return
	}
	ev := e.add(evUpload, line, via, p, data)
	ev.up = &upload{line: line, nameKept: true}
}

var aiMods = []string{"openai", "@anthropic-ai/sdk", "anthropic", "ai", "@ai-sdk/", "langchain", "@langchain/", "langchain_openai", "langchain_community", "langchain_core", "google.generativeai", "@google/generative-ai", "@google/genai", "google.genai", "cohere", "cohere-ai", "groq", "groq-sdk", "mistralai", "@mistralai/mistralai", "litellm", "ollama", "replicate", "llama_index", "llamaindex", "transformers", "huggingface_hub", "together", "langgraph", "dspy", "instructor", "semantic_kernel", "github.com/sashabaranov/go-openai", "haystack"}

func aiModule(full string) bool {
	for _, m := range aiMods {
		if rest, ok := strings.CutPrefix(full, m); ok && (rest == "" || rest[0] == '#' || rest[0] == '.' || rest[0] == '/' || m[len(m)-1] == '/') {
			return true
		}
	}
	return false
}

// usesAI reports whether the project calls language models at all.
func (p *project) usesAI() bool {
	if p.ai == 0 {
		p.ai = -1
		for m := range p.used {
			if aiModule(m) {
				p.ai = 1
			}
		}
	}
	return p.ai > 0
}

// modelText marks text written by a language model, and text looked up for
// a prompt.
func (e *ev) modelText(c *callSite, n, full string) (*val, bool) {
	if !e.p.usesAI() {
		return nil, false
	}
	line := c.line()
	r := c.recv
	path := strings.ToLower(dotted(c.x.x))
	if v, ok := e.docStore(c, n, full, line); ok {
		return v, true
	}
	if e.byName(c, n, strings.ReplaceAll(path, "()", "")) {
		e.ask(c, line)
		return &val{ai: true, line: line, from: e.at(line, c.name)}, true
	}
	switch {
	case hasAny(path, "completions.create", "responses.create", "messages.create", "chatcompletion.create", "completion.create", "generatecontent", "generate_content", "completions.parse", "createchatcompletion") ||
		full == "ai#generateText" || full == "ai#streamText" || full == "ai#generateObject" || full == "ollama#chat" || full == "ollama#generate" || full == "litellm#completion" || full == "litellm#acompletion" ||
		(n == "invoke" || n == "ainvoke" || n == "predict" || n == "call" || n == "run" || n == "arun" || n == "generate" || n == "complete" || n == "chat" || n == "stream") && r != nil && (r.lib == "llm" || hasAny(lastWord(c.recvx), "llm", "chain", "agent", "chatmodel", "gpt", "qa", "openai", "claude", "chatbot")) && r.op == nil && r.router == nil:
		e.ask(c, line)
		return &val{ai: true, line: line, from: e.at(line, c.name)}, true
	case hasAny(n, "similaritysearch", "getrelevantdocuments", "getrelevantdocs", "maxmarginalrelevance", "retrievedocuments", "querytext", "hybridsearch", "nearvector", "neartext") || (n == "query" || n == "search" || n == "invoke" || n == "retrieve" || n == "querypoints") && hasAny(lastWord(c.recvx), "retriever", "vectorstore", "vectordb", "chroma", "pinecone", "qdrant", "weaviate", "faiss", "milvus", "vector", "embedding") || n == "query" && r != nil && (r.lib == "vector" || hasAny(lastWord(c.recvx), "collection", "index")) && r.model == "":
		return &val{doc: true, line: line, from: e.at(line, c.name)}, true
	case n == "adddocuments" || n == "addtexts" || n == "fromdocuments" || n == "fromtexts" || n == "aadddocuments" || n == "insertnodes" || (n == "add" || n == "upsert" || n == "insert" || n == "addpoints") && hasAny(lastWord(c.recvx), "vectorstore", "vectordb", "chroma", "pinecone", "qdrant", "weaviate", "faiss", "milvus", "vector", "store", "index", "collection", "kb", "knowledge"):
		var vs []*val
		vs = append(vs, c.args...)
		for _, k := range c.order {
			vs = append(vs, c.named[k])
		}
		e.add(evStoreDoc, line, c.text(), derive(vs...), vs...)
		return nil, true
	case aiModule(full) && r == nil, aiModule(full) && len(c.name) > 0 && c.name[0] >= 'A' && c.name[0] <= 'Z':
		if hasAny(plain(c.name), "vector", "chroma", "pinecone", "faiss", "qdrant", "weaviate") {
			return &val{lib: "vector"}, true
		}
		if hasAny(plain(c.name), "loader", "reader", "crawler", "scraper") { // WebBaseLoader(address): the pages say what their author wants
			vs := append([]*val(nil), c.args...)
			for _, k := range c.order {
				vs = append(vs, c.named[k])
			}
			return derive(vs...), true
		}
		return &val{lib: "llm", parts: nil}, true
	}
	return nil, false
}

var docMods = []string{"chromadb", "@pinecone-database/pinecone", "pinecone", "@qdrant/js-client-rest", "qdrant_client", "weaviate", "weaviate-client", "weaviate-ts-client", "@zilliz/milvus2-sdk-node", "pymilvus", "@upstash/vector", "upstash_vector", "lancedb", "@lancedb/lancedb", "vectordb"}

// docStore follows the clients of document stores: the client, its
// collections and indexes, what is added and what is looked up.
func (e *ev) docStore(c *callSite, n, full string, line int32) (*val, bool) {
	from := func(lib string) bool {
		for _, m := range docMods {
			if rest, ok := strings.CutPrefix(lib, m); ok && (rest == "" || strings.ContainsRune("#./", rune(rest[0]))) {
				return true
			}
		}
		return false
	}
	r := c.recv
	if r == nil || r.lib != "vector" {
		if !from(full) && (r == nil || !from(strings.TrimPrefix(r.lib, "mod:"))) {
			return nil, false
		}
		return &val{lib: "vector"}, true
	}
	switch n {
	case "add", "upsert", "insert", "adddocuments", "addtexts", "addpoints", "insertmany", "upload", "uploadcollection", "uploadpoints", "upserttexts", "upsertrecords":
		vs := append([]*val(nil), c.args...)
		for _, k := range c.order {
			vs = append(vs, c.named[k])
		}
		e.add(evStoreDoc, line, c.text(), derive(vs...), vs...)
		return nil, true
	case "query", "search", "querypoints", "similaritysearch", "get", "fetch", "neartext", "nearvector", "hybrid", "searchrecords", "scroll":
		return &val{doc: true, line: line, from: e.at(line, c.name)}, true
	}
	return r, true
}

// byName: a call that asks a language model in PHP, Ruby, Java, Kotlin or C#.
func (e *ev) byName(c *callSite, n, path string) bool {
	switch e.file.lang {
	case php:
		return hasAny(path, "chat.create", "responses.create", "messages.create", "completions.create") || n == "astext" || n == "asstructured" || n == "generatecontent"
	case rb:
		return (n == "chat" || n == "messages" || n == "completions") && c.named["parameters"] != nil || n == "ask" && hasAny(path, "chat", "rubyllm", "llm")
	case java, kt:
		t := typeBase(ifNil(c.recv).typ)
		return hasAny(path, "completions.create", "responses.create", "messages.create", "createchatcompletion", "generatecontent") ||
			(n == "content" || n == "entity" || n == "chatresponse") && strings.Contains(path, ".prompt") && strings.Contains(path, ".call") ||
			(n == "generate" || n == "chat" || n == "call") && hasAny(t, "ChatLanguageModel", "ChatModel", "ChatClient", "LanguageModel", "OpenAiClient")
	case cs:
		t := typeBase(ifNil(c.recv).typ)
		return hasAny(n, "completechat", "getchatcompletions", "invokeprompt", "getchatmessagecontent", "generatecontentasync", "getcompletions") || n == "getresponseasync" && hasAny(t, "ChatClient") || n == "getclaudemessageasync"
	}
	return false
}

func ifNil(v *val) *val {
	if v == nil {
		return &val{}
	}
	return v
}

// ask notes what a prompt is made of.
func (e *ev) ask(c *callSite, line int32) {
	if e.quiet {
		return
	}
	vs := append([]*val{}, c.args...)
	for _, k := range c.order {
		vs = append(vs, c.named[k])
	}
	v := derive(vs...)
	e.asked = append(e.asked, asked{v: v, at: e.at(line, c.text())})
}

func lastWord(x *expr) string {
	return plain(lastName(dotted(x)))
}

// payCall notes the amount a payment service is asked to take.
func (e *ev) payCall(c *callSite, n string) (*val, bool) {
	path := strings.ToLower(dotted(c.x.x))
	if !hasAny(path, "stripe", "paymentintent", "razorpay", "paypal", "braintree", "checkout.session", "square", "charge", "mollie", "paystack", "midtrans", "adyen", "sessioncreate") {
		return nil, false
	}
	if hasAny(path+" "+n, "refund") && !hasAny(path+" "+n, "webhook", "construct") {
		for _, v := range append(append([]*val{}, c.args...), &val{obj: namedArgs(c)}) {
			if a := amountIn(v, 0); a != nil {
				e.add(evRefund, c.line(), c.text(), a)
				return &val{lib: "payment"}, true
			}
		}
		return nil, false
	}
	if !hasAny(n, "create", "charge", "sale", "order", "pay", "new", "initialize", "capture") || hasAny(n, "customer", "refund", "webhook", "construct") {
		return nil, false
	}
	if hasAny(path, "customer", "refund", "accounts", "products.create", "webhook", "setupintent", "subscription", "ephemeral") {
		return nil, false
	}
	var vs []*val
	vs = append(vs, c.args...)
	if len(c.order) > 0 {
		vs = append(vs, &val{obj: namedArgs(c)})
	}
	for _, v := range vs {
		if a := amountIn(v, 0); a != nil {
			e.add(evPay, c.line(), c.text(), a)
			return &val{lib: "payment"}, true
		}
	}
	if a := argAt(c.args, 0); a != nil && a.obj == nil && a.request() != nil && (priceField(a.request().key) || a.request().whole) {
		e.add(evPay, c.line(), c.text(), a)
	}
	return &val{lib: "payment"}, true
}

// namedArgs are the named arguments of a call as one object.
func namedArgs(c *callSite) *object {
	o := &object{}
	for _, k := range c.order {
		o.set(k, c.named[k])
	}
	return o
}

// amountIn finds the amount in the options of a payment call.
func amountIn(v *val, depth int) *val {
	if v == nil || depth > 6 {
		return nil
	}
	if v.obj != nil {
		for _, k := range v.obj.order {
			n := plain(k)
			if n == "amount" || n == "unitamount" || n == "price" || n == "total" || n == "value" || n == "unitamountdecimal" || n == "amounttotal" {
				if w := v.obj.fields[k]; w != nil && w.obj == nil {
					return w
				}
			}
		}
		for _, k := range v.obj.order {
			if w := amountIn(v.obj.fields[k], depth+1); w != nil {
				return w
			}
		}
	}
	for _, p := range append(append([]*val{}, v.list...), v.parts...) {
		if w := amountIn(p, depth+1); w != nil {
			return w
		}
	}
	return nil
}

// runsText notes text that is run as code or as a command.
func (e *ev) runsText(c *callSite, n, full string) (*val, bool) {
	kind := ""
	r := c.recv
	switch n {
	case "eval", "exec":
		if r == nil && (e.file.lang == py || e.file.lang == js && n == "eval" || e.file.lang == php && n == "eval" || e.file.lang == rb && n == "eval") {
			kind = "code"
		} else if n == "exec" && (e.file.lang == java || e.file.lang == kt) && hasAny(strings.ToLower(dotted(c.x.x)), "runtime") {
			kind = "shell"
		} else if n == "exec" && (strings.HasPrefix(full, "child_process") || r == nil && (e.file.lang == php || e.file.lang == js)) {
			kind = "shell"
		}
	case "execsync", "spawnsync", "shellexec", "popen", "execfile", "execa", "execacommand", "createsubprocessshell":
		kind = "shell"
	case "spawn", "system", "run", "call", "checkoutput", "checkcall", "passthru", "command":
		if strings.HasPrefix(full, "child_process") || strings.HasPrefix(full, "subprocess") || strings.HasPrefix(full, "os#system") || r == nil && (n == "system" || n == "passthru") || strings.HasPrefix(full, "os/exec") {
			kind = "shell"
		}
	case "start", "processbuilder":
		if e.file.lang == cs && n == "start" && hasAny(strings.ToLower(dotted(c.x.x)), "process.start") || c.x.op == xNew && n == "processbuilder" {
			kind = "shell"
		}
	case "runinnewcontext", "runincontext", "runinthiscontext", "function", "instanceeval", "classeval":
		if n != "function" || c.x.op == xNew {
			kind = "code"
		}
	}
	if kind == "" {
		return nil, false
	}
	v := derive(c.args...)
	if v.isAI() {
		e.sink(kind, v, c.line(), c.name)
	}
	return derive(c.args...), true
}
