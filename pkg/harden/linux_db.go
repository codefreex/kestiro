// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package harden

import (
	"fmt"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/codefreex/kestiro/pkg/core"
)

const (
	idRedis    = "linux.redis_login"
	idPostgres = "linux.postgresql_login"
	idMySQL    = "linux.mysql_login"
	idMongo    = "linux.mongodb_login"
	idElastic  = "linux.elasticsearch_login"
)

func redisConfigs(sys System) []string {
	return globAll(sys, "/etc/redis/redis.conf", "/etc/redis.conf", "/etc/redis/redis-server.conf", "/etc/valkey/valkey.conf", "/etc/valkey/default.conf")
}

func mysqlConfigs(sys System) []string {
	return globAll(sys, "/etc/my.cnf", "/etc/mysql/my.cnf", "/etc/my.cnf.d/*.cnf", "/etc/mysql/conf.d/*.cnf", "/etc/mysql/mysql.conf.d/*.cnf", "/etc/mysql/mariadb.conf.d/*.cnf")
}

// localOnly says whether every address in a list is this machine.
func localOnly(addrs []string) bool {
	for _, a := range addrs {
		switch a = strings.TrimPrefix(strings.Trim(a, `"', `), "-"); a {
		case "", "127.0.0.1", "::1", "localhost":
		default:
			if !strings.HasPrefix(a, "127.") && !strings.HasPrefix(a, "/") {
				return false
			}
		}
	}
	return true
}

// skipGrant matches the MySQL setting that turns off every login.
var skipGrant = regexp.MustCompile(`(?mi)^[ \t]*skip[-_]grant[-_]tables[ \t]*(?:=[ \t]*(?:1|on|true)[ \t]*)?$`)

func databaseChecks(h *linuxFacts) []Check {
	return []Check{redisCheck(h), postgresCheck(h), mysqlCheck(h), mongoCheck(h), elasticCheck(h)}
}

func redisCheck(h *linuxFacts) Check {
	c := Check{ID: idRedis, Title: "Redis needs a password or is local only", Severity: core.SevCritical, Expected: "protected-mode yes, and a password when other machines connect",
		Fix:    "In the Redis settings set \"protected-mode yes\", \"bind 127.0.0.1 -::1\" and a long \"requirepass\", then restart Redis.",
		ByName: "Redis restarts, and other machines that use it without a password are refused."}
	files := redisConfigs(h.sys)
	if len(files) == 0 {
		return notUsed("Redis is not installed.", c)[0]
	}
	unread := false
	for _, f := range files {
		b, err := h.sys.ReadFile(f)
		if err != nil {
			unread = true
			continue
		}
		bind, protected, login := []string(nil), true, false
		for _, l := range strings.Split(string(b), "\n") {
			k, v := splitDirective(strings.TrimSpace(l))
			switch strings.ToLower(k) {
			case "bind":
				bind = strings.Fields(v)
			case "protected-mode":
				protected = firstField(v) != "no"
			case "requirepass", "aclfile":
				login = strings.Trim(v, `"'`) != ""
			case "user":
				login = login || strings.Contains(v, ">") || strings.Contains(v, "#")
			}
		}
		if !protected && !login && (len(bind) == 0 || !localOnly(bind)) {
			c.Items = append(c.Items, f+": protected-mode no, no password")
		}
	}
	if result(&c, "Protected", "Anyone who can reach the port reads and changes all data, and can often run commands on this machine."); unread && c.Status == StatusPass {
		c.Status, c.Current, c.Detail = StatusUnknown, "", "The Redis settings can only be read as root. Run with sudo."
	}
	return c
}

func postgresCheck(h *linuxFacts) Check {
	c := Check{ID: idPostgres, Title: "PostgreSQL asks everyone for a login", Severity: core.SevHigh, Expected: "No \"trust\" rule in pg_hba.conf",
		Fix:    "In the file listed replace \"trust\" with \"scram-sha-256\" (network) or \"peer\" (local), set passwords first, then run: sudo systemctl reload postgresql",
		ByName: "Programs that connect without a password are refused, so set the passwords in PostgreSQL first."}
	files := postgresRules(h.sys)
	if len(files) == 0 {
		if !h.sys.IsRoot() && exists(h.sys, "/var/lib/pgsql") {
			c.Status, c.Detail = StatusUnknown, "The PostgreSQL settings can only be read as root. Run with sudo."
			return c
		}
		return notUsed("PostgreSQL is not installed.", c)[0]
	}
	read, network := 0, false
	for _, f := range files {
		b, err := h.sys.ReadFile(f)
		if err != nil {
			continue
		}
		read++
		for i, l := range strings.Split(string(b), "\n") {
			l, _, _ = strings.Cut(l, "#")
			w := strings.Fields(l)
			if len(w) < 4 {
				continue
			}
			method, addr := w[3], ""
			if w[0] != "local" {
				if len(w) < 5 {
					continue
				}
				addr, method = w[3], w[4]
				if strings.Count(addr, ".") == 3 && !strings.Contains(addr, "/") && len(w) > 5 {
					method = w[5] // address and mask in two columns
				}
			}
			if method != "trust" {
				continue
			}
			c.Items = append(c.Items, fmt.Sprintf("%s:%d %s", f, i+1, strings.Join(w, " ")))
			if addr != "" && !strings.HasPrefix(addr, "127.") && addr != "::1/128" && addr != "localhost" && addr != "samehost" {
				network = true
			}
		}
	}
	if read == 0 {
		c.Status, c.Detail = StatusUnknown, "The PostgreSQL settings can only be read as root. Run with sudo."
		return c
	}
	result(&c, "Every rule asks for a login", "\"trust\" lets anyone who matches the rule in as any database user, without a password.")
	if network {
		c.Severity = core.SevCritical
	}
	return c
}

func mysqlCheck(h *linuxFacts) Check {
	c := Check{ID: idMySQL, Title: "MySQL and MariaDB ask everyone for a login", Severity: core.SevCritical, Expected: "skip-grant-tables is not set",
		Fix:    "Remove \"skip-grant-tables\" from the file listed and restart the database.",
		ByName: "The database restarts, and programs that connect without a password are refused."}
	files := mysqlConfigs(h.sys)
	if len(files) == 0 {
		return notUsed("MySQL and MariaDB are not installed.", c)[0]
	}
	for _, f := range files {
		if skipGrant.MatchString(h.read(f)) {
			c.Items = append(c.Items, f+": skip-grant-tables")
		}
	}
	result(&c, "Logins are checked", "The database lets everyone in with every right. It is meant for resetting a lost password, for a few minutes.")
	return c
}

// yamlAt reads a value such as "security.authorization", written nested or
// with dots.
func yamlAt(text, key string) (any, bool) {
	var m map[string]any
	if yaml.Unmarshal([]byte(text), &m) != nil {
		return nil, false
	}
	var find func(m map[string]any, key string) (any, bool)
	find = func(m map[string]any, key string) (any, bool) {
		if v, ok := m[key]; ok {
			return v, true
		}
		for k, v := range m {
			if sub, ok := v.(map[string]any); ok && strings.HasPrefix(key, k+".") {
				if v, ok := find(sub, key[len(k)+1:]); ok {
					return v, true
				}
			}
		}
		return nil, false
	}
	return find(m, key)
}

func mongoCheck(h *linuxFacts) Check {
	c := Check{ID: idMongo, Title: "MongoDB asks everyone for a login", Severity: core.SevMedium, Expected: "security.authorization: enabled",
		Fix:    "Create an administrator in the mongo shell, set \"security: { authorization: enabled }\" in /etc/mongod.conf and restart MongoDB.",
		ByName: "MongoDB restarts, and programs that connect without a login are refused, so create an administrator first."}
	if !exists(h.sys, "/etc/mongod.conf") {
		return notUsed("MongoDB is not installed.", c)[0]
	}
	t := h.read("/etc/mongod.conf")
	if v, _ := yamlAt(t, "security.authorization"); fmt.Sprint(v) == "enabled" {
		c.Status, c.Current = StatusPass, "authorization: enabled"
		return c
	}
	if v, ok := yamlAt(t, "security.keyFile"); ok && fmt.Sprint(v) != "" { // turns logins on too
		c.Status, c.Current = StatusPass, "keyFile is set"
		return c
	}
	c.AutoFix = true
	c.Status, c.Current, c.Detail = StatusFail, "authorization is off", "Everyone who can reach the port reads and changes all data."
	if v, ok := yamlAt(t, "net.bindIp"); ok && !localOnly(strings.Split(fmt.Sprint(v), ",")) {
		c.Severity, c.Current = core.SevCritical, fmt.Sprintf("authorization is off, and bindIp is %v", v)
	}
	return c
}

func elasticCheck(h *linuxFacts) Check {
	const f = "/etc/elasticsearch/elasticsearch.yml"
	c := Check{ID: idElastic, Title: "Elasticsearch asks everyone for a login", Severity: core.SevHigh, Expected: "xpack.security.enabled: true",
		Fix:    "Set \"xpack.security.enabled: true\" in " + f + ", restart Elasticsearch and set passwords with elasticsearch-reset-password.",
		ByName: "Elasticsearch restarts, and programs that connect without a login are refused."}
	if !exists(h.sys, f) {
		return notUsed("Elasticsearch is not installed.", c)[0]
	}
	b, err := h.sys.ReadFile(f)
	if err != nil {
		c.Status, c.Detail = StatusUnknown, "The Elasticsearch settings can only be read as root. Run with sudo."
		return c
	}
	v, ok := yamlAt(string(b), "xpack.security.enabled")
	switch {
	case ok && fmt.Sprint(v) == "false":
		c.AutoFix = true
		c.Status, c.Current, c.Detail = StatusFail, "xpack.security.enabled: false", "Everyone who can reach the port reads and changes all data."
	case ok:
		c.Status, c.Current = StatusPass, fmt.Sprintf("xpack.security.enabled: %v", v)
	default:
		c.Status, c.Current = StatusPass, "Logins are on (default since version 8)"
	}
	return c
}
