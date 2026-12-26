// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package owners

import (
	"bufio"
	"bytes"
	"context"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/safegit"
)

// Author is a person in the Git history of a file.
type Author struct {
	Name  string
	Email string
	Lines int
	Last  time.Time
}

const gitTimeout = 20 * time.Second

// automatic are the names and addresses of programs that commit.
func automatic(name, email string) bool {
	n, e := strings.ToLower(name), strings.ToLower(email)
	return strings.HasSuffix(n, "[bot]") || strings.Contains(e, "[bot]") || strings.HasPrefix(e, "noreply@") ||
		n == "github actions" || n == "dependabot" || n == "renovate" || n == "kestiro" || e == "not.committed.yet"
}

// Wrote finds who wrote most of the given lines of a file, or most of the
// file when it has no lines. It answers nil when Git does not know the file.
// Nothing the project names is started (safegit).
func Wrote(ctx context.Context, root, file string, from, to int) *Author {
	file = filepath.ToSlash(file)
	if root == "" || file == "" || filepath.IsAbs(file) || strings.HasPrefix(file, "../") || strings.HasPrefix(file, "-") {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, gitTimeout)
	defer cancel()
	args := []string{"blame", "--no-textconv", "--line-porcelain", "-w"}
	if from > 0 {
		to = max(from, min(to, from+400))
		// The lines around it belong to the same piece of code.
		args = append(args, "-L", strconv.Itoa(max(1, from-3))+",+"+strconv.Itoa(to-max(1, from-3)+4))
	}
	out, err := safegit.Output(ctx, root, nil, append(args, "--", file)...)
	if err != nil && from > 0 {
		// The file is shorter now, or the lines moved.
		out, err = safegit.Output(ctx, root, nil, "blame", "--no-textconv", "--line-porcelain", "-w", "--", file)
	}
	if err != nil {
		return nil
	}
	return most(out)
}

func most(porcelain []byte) *Author {
	by := map[string]*Author{}
	var name, email string
	var at time.Time
	sc := bufio.NewScanner(bytes.NewReader(porcelain))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		l := sc.Text()
		switch {
		case strings.HasPrefix(l, "\t"):
			if email == "" || automatic(name, email) {
				continue
			}
			k := strings.ToLower(email)
			a := by[k]
			if a == nil {
				a = &Author{Email: email}
				by[k] = a
			}
			a.Lines++
			if !at.Before(a.Last) {
				a.Last, a.Name = at, name
			}
		case strings.HasPrefix(l, "author "):
			name = strings.TrimSpace(l[7:])
		case strings.HasPrefix(l, "author-mail "):
			email = strings.Trim(strings.TrimSpace(l[12:]), "<>")
		case strings.HasPrefix(l, "author-time "):
			n, _ := strconv.ParseInt(strings.TrimSpace(l[12:]), 10, 64)
			at = time.Unix(n, 0).UTC()
		}
	}
	list := make([]*Author, 0, len(by))
	for _, a := range by {
		list = append(list, a)
	}
	if len(list) == 0 {
		return nil
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Lines != list[j].Lines {
			return list[i].Lines > list[j].Lines
		}
		if !list[i].Last.Equal(list[j].Last) {
			return list[i].Last.After(list[j].Last)
		}
		return list[i].Email < list[j].Email
	})
	return list[0]
}
