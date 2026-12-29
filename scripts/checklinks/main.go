// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

// Command checklinks looks for links and pictures in Markdown files that lead
// nowhere: a file that is not there (also when only the upper and lower case
// differs, which GitHub does not forgive), or a heading that does not exist.
// It asks nobody on the internet.
//
//	go run ./scripts/checklinks [folder]
package main

import (
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

func main() {
	root := "."
	if len(os.Args) > 1 {
		root = os.Args[1]
	}
	files, problems, err := check(root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "checklinks:", err)
		os.Exit(1)
	}
	for _, p := range problems {
		fmt.Fprintln(os.Stderr, p)
	}
	if len(problems) > 0 {
		os.Exit(1)
	}
	fmt.Printf("checklinks: %d Markdown files, every link and picture is there\n", files)
}

var (
	skip = []string{".git", "node_modules", "testdata", "dist", "vendor"}

	fence      = regexp.MustCompile("^ {0,3}(```+|~~~+)")
	inlineCode = regexp.MustCompile("`+[^`]*`+")
	// [text](target), ![text](target "title"), [name]: target, and the HTML that a README uses.
	inlineLink = regexp.MustCompile(`\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)`)
	defined    = regexp.MustCompile(`^ {0,3}\[[^\]]+\]:\s+<?(\S+?)>?(?:\s|$)`)
	attribute  = regexp.MustCompile(`\b(?:href|src|srcset)="([^"]*)"`)
	heading    = regexp.MustCompile(`^ {0,3}#{1,6}\s+(.*?)\s*#*\s*$`)
	named      = regexp.MustCompile(`\b(?:id|name)="([^"]+)"`)
	linkText   = regexp.MustCompile(`!?\[([^\]]*)\]\([^)]*\)`)
	outside    = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*:|^//`)
)

// check returns how many files it read and what is wrong in them.
func check(root string) (int, []string, error) {
	// Every path as it is written, for a comparison that minds the case.
	there := map[string]bool{".": true}
	var pages []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && p != root && slices.Contains(skip, d.Name()) {
			return filepath.SkipDir
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		there[rel] = true
		if !d.IsDir() && strings.EqualFold(path.Ext(rel), ".md") {
			pages = append(pages, rel)
		}
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	anchors := map[string]map[string]bool{}
	texts := map[string][]string{}
	for _, page := range pages {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(page)))
		if err != nil {
			return 0, nil, err
		}
		texts[page] = prose(string(b))
		anchors[page] = headings(texts[page])
	}
	var problems []string
	for _, page := range pages {
		for i, line := range texts[page] {
			for _, target := range targets(line) {
				if why := wrong(page, target, there, anchors); why != "" {
					problems = append(problems, fmt.Sprintf("%s:%d: %s: %s", page, i+1, target, why))
				}
			}
		}
	}
	return len(pages), problems, nil
}

// prose returns the lines of a page with its code blocks left empty.
func prose(text string) []string {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	end := ""
	for i, line := range lines {
		m := fence.FindStringSubmatch(line)
		switch {
		case end == "" && m != nil:
			end = m[1]
		case end == "":
			continue
		case m != nil && strings.HasPrefix(m[1], end) && strings.TrimSpace(line) == m[1]:
			end = ""
		}
		lines[i] = ""
	}
	return lines
}

func targets(line string) []string {
	line = inlineCode.ReplaceAllString(line, "")
	var out []string
	for _, re := range []*regexp.Regexp{inlineLink, defined} {
		for _, m := range re.FindAllStringSubmatch(line, -1) {
			out = append(out, m[1])
		}
	}
	for _, m := range attribute.FindAllStringSubmatch(line, -1) {
		out = append(out, m[1])
	}
	return out
}

func wrong(page, target string, there map[string]bool, anchors map[string]map[string]bool) string {
	if outside.MatchString(target) {
		return ""
	}
	file, anchor, _ := strings.Cut(target, "#")
	file, err := url.PathUnescape(file)
	if err != nil {
		return "not a valid address"
	}
	dest := page
	if file != "" {
		if strings.HasPrefix(file, "/") {
			return "write the way from this file, not from the top"
		}
		dest = path.Join(path.Dir(page), file)
		if strings.HasPrefix(dest, "../") || dest == ".." {
			return "leads out of the repository"
		}
		if !there[dest] {
			return "no such file"
		}
	}
	if known, isPage := anchors[dest]; anchor != "" && isPage && !known[anchor] {
		return "no such heading in " + dest
	}
	return ""
}

// headings returns the anchors that GitHub gives the headings of a page.
func headings(lines []string) map[string]bool {
	out := map[string]bool{}
	seen := map[string]int{}
	for _, line := range lines {
		for _, m := range named.FindAllStringSubmatch(line, -1) {
			out[m[1]] = true
		}
		m := heading.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		var b strings.Builder
		for _, r := range strings.ToLower(linkText.ReplaceAllString(m[1], "$1")) {
			switch {
			case unicode.IsLetter(r), unicode.IsDigit(r), r == '-', r == '_':
				b.WriteRune(r)
			case r == ' ':
				b.WriteByte('-')
			}
		}
		name := b.String()
		n := seen[name]
		seen[name]++
		if n > 0 {
			name = fmt.Sprintf("%s-%d", name, n)
		}
		out[name] = true
	}
	return out
}
