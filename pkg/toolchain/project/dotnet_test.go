// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package project

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// "dotnet test" in a library's folder runs nothing and succeeds, so the
// tests must be started from where they are.
func TestDotnetTestsAreRunWhereTheyAre(t *testing.T) {
	lib := `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>`
	tests := `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup><ItemGroup>` +
		`<PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.11.1" /><ProjectReference Include="..\..\src\Lib\Lib.csproj" /></ItemGroup></Project>`
	for _, c := range []struct {
		name  string
		files map[string]string
		file  string
		dir   string
		test  string
		fetch string
	}{
		{"solution", map[string]string{"All.sln": "", "src/Lib/Lib.csproj": lib, "test/Lib.Tests/Lib.Tests.csproj": tests}, "src/Lib/A.cs", "", "dotnet test --no-restore", "dotnet restore"},
		{"two solutions", map[string]string{"A.sln": "", "B.sln": `"src\Lib\Lib.csproj"`, "src/Lib/Lib.csproj": lib, "test/Lib.Tests/Lib.Tests.csproj": tests}, "src/Lib/A.cs", "",
			"dotnet test --no-restore B.sln", "dotnet restore 'B.sln'"},
		{"solution beside its project", map[string]string{"App.sln": "", "Lib.csproj": lib}, "A.cs", "", "dotnet test --no-restore App.sln", "dotnet restore 'App.sln'"},
		{"no solution", map[string]string{"src/Lib/Lib.csproj": lib, "src/Lib.Tests/Lib.Tests.csproj": strings.ReplaceAll(tests, `..\..\src\Lib`, `..\Lib`)}, "src/Lib/A.cs", "src/Lib.Tests",
			"dotnet test --no-restore", "dotnet restore 'Lib.Tests'"},
	} {
		root := t.TempDir()
		c.files[c.file] = ""
		for n, body := range c.files {
			p := filepath.Join(root, filepath.FromSlash(n))
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		p := Detect(root, c.file)
		if p.Dir != c.dir || strings.Join(p.Test, " ") != c.test || strings.ReplaceAll(p.Fetch, "'", "") != strings.ReplaceAll(c.fetch, "'", "") {
			t.Errorf("%s: dir %q (want %q)\ntest %q\nfetch %q (want %q)", c.name, p.Dir, c.dir, p.Test, p.Fetch, c.fetch)
		}
	}
}
