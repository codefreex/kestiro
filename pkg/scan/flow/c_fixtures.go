// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

func init() {
	addFixtures("c", []RuleFixture{
		{Slug: "command-injection", Sink: Command,
			Pos: "int main(void) {\n    char cmd[256];\n    const char *host = getenv(\"QUERY_STRING\");\n    snprintf(cmd, sizeof cmd, \"ping -c 1 %s\", host);\n    system(cmd);\n    return 0;\n}\n",
			Neg: "int main(void) {\n    const char *host = getenv(\"QUERY_STRING\");\n    if (host == 0) return 1;\n    system(\"ping -c 1 127.0.0.1\");\n    return 0;\n}\n"},
		{Slug: "sql-injection", Sink: SQL,
			Pos: "void find_user(sqlite3 *db, int fd) {\n    char name[64], q[256];\n    read(fd, name, sizeof name - 1);\n    snprintf(q, sizeof q, \"SELECT * FROM users WHERE name = '%s'\", name);\n    sqlite3_exec(db, q, 0, 0, 0);\n}\n",
			Neg: "void find_user(sqlite3 *db, int fd) {\n    char name[64];\n    sqlite3_stmt *st;\n    read(fd, name, sizeof name - 1);\n    sqlite3_prepare_v2(db, \"SELECT * FROM users WHERE name = ?\", -1, &st, 0);\n    sqlite3_bind_text(st, 1, name, -1, 0);\n}\n"},
		{Slug: "path-traversal", Sink: Path,
			Pos: "int main(void) {\n    char path[512];\n    const char *name = getenv(\"QUERY_STRING\");\n    snprintf(path, sizeof path, \"/var/www/files/%s\", name);\n    FILE *f = fopen(path, \"r\");\n    return f == 0;\n}\n",
			Neg: "int main(void) {\n    const char *name = getenv(\"QUERY_STRING\");\n    if (name == 0) return 1;\n    FILE *f = fopen(\"/var/www/files/index.html\", \"r\");\n    return f == 0;\n}\n"},
	})
	addFixtures("cpp", []RuleFixture{
		{Slug: "command-injection", Sink: Command,
			Pos: "int main() {\n    std::string host;\n    std::getline(std::cin, host);\n    std::system((\"ping -c 1 \" + host).c_str());\n}\n",
			Neg: "int main() {\n    std::string host;\n    std::getline(std::cin, host);\n    std::system(\"ping -c 1 127.0.0.1\");\n}\n"},
		{Slug: "sql-injection", Sink: SQL,
			Pos: "void find_user(sqlite3 *db, const httplib::Request &req) {\n    std::string name = req.get_param_value(\"name\");\n    std::string q = \"SELECT * FROM users WHERE name = '\" + name + \"'\";\n    sqlite3_exec(db, q.c_str(), 0, 0, 0);\n}\n",
			Neg: "void find_user(sqlite3 *db, const httplib::Request &req) {\n    std::string name = req.get_param_value(\"name\");\n    sqlite3_stmt *st;\n    sqlite3_prepare_v2(db, \"SELECT * FROM users WHERE name = ?\", -1, &st, 0);\n    sqlite3_bind_text(st, 1, name.c_str(), -1, 0);\n}\n"},
		{Slug: "path-traversal", Sink: Path,
			Pos: "void download(const httplib::Request &req) {\n    std::string name = req.get_param_value(\"file\");\n    std::ifstream in(\"/srv/files/\" + name);\n}\n",
			Neg: "void download(const httplib::Request &req) {\n    std::string name = req.get_param_value(\"file\");\n    std::ifstream in(\"/srv/files/index.html\");\n}\n"},
	})
}
