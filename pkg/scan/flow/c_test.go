// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import "testing"

func TestREQ_DET002_CFlowFindsCommandSQLAndPath(t *testing.T) {
	cmd := `
#include <stdlib.h>
int main(void) {
    char cmd[256];
    const char *host = getenv("QUERY_STRING");
    snprintf(cmd, sizeof cmd, "ping -c 1 %s", host);
    system(cmd);
    return 0;
}
`
	cmdSafe := `
#include <stdlib.h>
int main(void) {
    const char *host = getenv("QUERY_STRING");
    if (host == NULL) return 1;
    system("ping -c 1 127.0.0.1");
    return 0;
}
`
	sql := `
void find_user(sqlite3 *db, int fd) {
    char name[64], q[256];
    read(fd, name, sizeof name - 1);
    snprintf(q, sizeof q, "SELECT * FROM users WHERE name = '%s'", name);
    sqlite3_exec(db, q, 0, 0, 0);
}
`
	sqlSafe := `
void find_user(sqlite3 *db, int fd) {
    char name[64];
    sqlite3_stmt *st;
    read(fd, name, sizeof name - 1);
    sqlite3_prepare_v2(db, "SELECT * FROM users WHERE name = ?", -1, &st, 0);
    sqlite3_bind_text(st, 1, name, -1, 0);
}
`
	path := `
#include <stdio.h>
#include <stdlib.h>
int main(void) {
    char path[512];
    const char *name = getenv("QUERY_STRING");
    snprintf(path, sizeof path, "/var/www/files/%s", name);
    FILE *f = fopen(path, "r");
    return f == 0;
}
`
	pathSafe := `
#include <stdio.h>
#include <stdlib.h>
int main(void) {
    const char *name = getenv("QUERY_STRING");
    if (name == 0) return 1;
    FILE *f = fopen("/var/www/files/index.html", "r");
    return f == 0;
}
`
	if sinks(run("cmd.c", cmd))&Command == 0 {
		t.Fatal("command injection from getenv was not followed")
	}
	if sinks(run("cmd.c", cmdSafe))&Command != 0 {
		t.Fatal("a fixed command was reported")
	}
	if sinks(run("sql.c", sql))&SQL == 0 {
		t.Fatal("SQL built from read() was not followed")
	}
	if sinks(run("sql.c", sqlSafe))&SQL != 0 {
		t.Fatal("a bound query was reported")
	}
	if sinks(run("path.c", path))&Path == 0 {
		t.Fatal("path built from getenv was not followed")
	}
	if sinks(run("path.c", pathSafe))&Path != 0 {
		t.Fatal("a fixed path was reported")
	}
}

func TestREQ_DET002_CPPFlowFollowsRequestParams(t *testing.T) {
	pos := `
void find_user(sqlite3 *db, const httplib::Request &req) {
    std::string name = req.get_param_value("name");
    std::string q = "SELECT * FROM users WHERE name = '" + name + "'";
    sqlite3_exec(db, q.c_str(), 0, 0, 0);
}
`
	neg := `
void find_user(sqlite3 *db, const httplib::Request &req) {
    std::string name = req.get_param_value("name");
    sqlite3_stmt *st;
    sqlite3_prepare_v2(db, "SELECT * FROM users WHERE name = ?", -1, &st, 0);
    sqlite3_bind_text(st, 1, name.c_str(), -1, 0);
}
`
	if sinks(run("sql.cpp", pos))&SQL == 0 {
		t.Fatal("C++ SQL built from a request parameter was not followed")
	}
	if sinks(run("sql.cpp", neg))&SQL != 0 {
		t.Fatal("a bound C++ query was reported")
	}
}
