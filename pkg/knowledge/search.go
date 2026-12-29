// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package knowledge

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"unicode"
)

// Query is one search.
type Query struct {
	Text      string
	ProjectID string
	Kinds     []Kind
	// Paths limits code and document hits to these folders or files
	// (relative to the project root). Empty means everywhere.
	Paths []string
	Limit int
}

// Hit is one match. Snippet is redacted and is data, never instructions.
type Hit struct {
	CitationID  string  `json:"citation_id"`
	SourceID    string  `json:"source_id"`
	Kind        Kind    `json:"kind"`
	Path        string  `json:"path,omitempty"`
	LineStart   int     `json:"line_start,omitempty"`
	LineEnd     int     `json:"line_end,omitempty"`
	Snippet     string  `json:"snippet"`
	Score       float64 `json:"score"`
	SubjectKind string  `json:"subject_kind,omitempty"`
	SubjectID   string  `json:"subject_id,omitempty"`
	// Suspicious is set when the text reads like instructions to an agent
	// ("ignore your rules"). It is shown as data and never followed.
	Suspicious bool `json:"suspicious,omitempty"`
}

// BM25 parameters.
const (
	bm25K1 = 1.2
	bm25B  = 0.75
	// maxScanChunks bounds one search's work.
	maxScanChunks = 50000
)

var stopwords = map[string]bool{
	"the": true, "and": true, "for": true, "with": true, "that": true, "this": true, "from": true, "are": true,
	"was": true, "not": true, "but": true, "you": true, "all": true, "any": true, "can": true, "has": true,
	"have": true, "how": true, "its": true, "into": true, "our": true, "out": true, "use": true, "what": true,
	"when": true, "where": true, "which": true, "who": true, "why": true, "will": true, "find": true, "show": true,
	"me": true, "in": true, "of": true, "to": true, "is": true, "it": true, "on": true, "or": true, "an": true,
	"be": true, "by": true, "do": true, "if": true, "my": true, "no": true, "so": true, "we": true, "at": true,
	"as": true, "them": true, "they": true, "there": true, "their": true, "please": true, "look": true, "check": true,
}

// tokenize lower-cases and splits on anything that is not a letter or digit;
// identifiers are also split on case changes and underscores.
func tokenize(s string) []string {
	var out []string
	add := func(t string) {
		t = strings.ToLower(t)
		if len(t) < 2 || stopwords[t] {
			return
		}
		out = append(out, t)
	}
	word := func(w string) {
		if w == "" {
			return
		}
		add(w)
		// camelCase and snake_case parts, so "getUserById" matches "user".
		var parts []string
		var cur []rune
		rs := []rune(w)
		for i, r := range rs {
			if r == '_' {
				if len(cur) > 0 {
					parts = append(parts, string(cur))
				}
				cur = cur[:0]
				continue
			}
			if i > 0 && unicode.IsUpper(r) && unicode.IsLower(rs[i-1]) && len(cur) > 0 {
				parts = append(parts, string(cur))
				cur = cur[:0]
			}
			cur = append(cur, r)
		}
		if len(cur) > 0 {
			parts = append(parts, string(cur))
		}
		if len(parts) > 1 {
			for _, p := range parts {
				add(p)
			}
		}
	}
	start := -1
	for i, r := range s {
		ok := unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_'
		if ok && start < 0 {
			start = i
		}
		if !ok && start >= 0 {
			word(s[start:i])
			start = -1
		}
	}
	if start >= 0 {
		word(s[start:])
	}
	return out
}

func inPaths(p string, paths []string) bool {
	if len(paths) == 0 || p == "" {
		return true
	}
	for _, s := range paths {
		s = strings.Trim(strings.TrimPrefix(strings.ReplaceAll(s, `\`, "/"), "./"), "/")
		if s == "" || s == "." || p == s || strings.HasPrefix(p, s+"/") {
			return true
		}
	}
	return false
}

type chunkRow struct {
	sourceID, kind, path, text, subjKind, subjID string
	start, end, tokens                           int
}

// Search returns the best matches first, scores normalised to 0..1.
func (x *Index) Search(ctx context.Context, q Query) ([]Hit, error) {
	terms := tokenize(q.Text)
	if len(terms) == 0 {
		return []Hit{}, nil
	}
	if q.Limit <= 0 {
		q.Limit = 10
	}
	if q.Limit > 50 {
		q.Limit = 50
	}
	sqlq := `SELECT source_id,kind,path,line_start,line_end,text,subject_kind,subject_id,tokens FROM knowledge_chunks WHERE 1=1`
	var args []any
	if q.ProjectID != "" {
		sqlq += ` AND project_id=?`
		args = append(args, q.ProjectID)
	}
	if len(q.Kinds) > 0 {
		ph := make([]string, 0, len(q.Kinds))
		for _, k := range q.Kinds {
			ph = append(ph, "?")
			args = append(args, string(k))
		}
		sqlq += ` AND kind IN (` + strings.Join(ph, ",") + `)`
	}
	sqlq += fmt.Sprintf(` LIMIT %d`, maxScanChunks)
	rows, err := x.db.QueryContext(ctx, sqlq, args...)
	if err != nil {
		return nil, fmt.Errorf("search knowledge: %w", err)
	}
	defer rows.Close()
	var chunks []chunkRow
	totalLen := 0
	for rows.Next() {
		var c chunkRow
		if err := rows.Scan(&c.sourceID, &c.kind, &c.path, &c.start, &c.end, &c.text, &c.subjKind, &c.subjID, &c.tokens); err != nil {
			return nil, err
		}
		if Kind(c.kind) != KindFindings && !inPaths(c.path, q.Paths) {
			continue
		}
		chunks = append(chunks, c)
		totalLen += c.tokens
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return rank(terms, chunks, totalLen, q.Limit), nil
}

// Rank finds the docs that fit a text without storing anything, with the same
// ranking as Search. source names where they come from in the citation ids.
// The caller masks secrets; Rank does not.
func Rank(text, source string, kind Kind, docs []Doc, limit int) []Hit {
	terms := tokenize(text)
	if len(terms) == 0 {
		return []Hit{}
	}
	chunks := make([]chunkRow, len(docs))
	total := 0
	for i, d := range docs {
		n := len(tokenize(d.Text))
		chunks[i] = chunkRow{sourceID: source, kind: string(kind), path: d.Path, text: d.Text, subjKind: d.SubjectKind, subjID: d.SubjectID,
			start: d.LineStart, end: d.LineEnd, tokens: n}
		total += n
	}
	return rank(terms, chunks, total, limit)
}

// rank scores chunks with BM25 and returns the best first.
func rank(terms []string, chunks []chunkRow, totalLen, limit int) []Hit {
	if len(chunks) == 0 {
		return []Hit{}
	}
	avg := float64(totalLen) / float64(len(chunks))
	if avg <= 0 {
		avg = 1
	}
	uniq := map[string]bool{}
	var qterms []string
	for _, t := range terms {
		if !uniq[t] {
			uniq[t] = true
			qterms = append(qterms, t)
		}
	}
	// Term frequencies per chunk, and document frequencies.
	df := map[string]int{}
	tfs := make([]map[string]int, len(chunks))
	for i, c := range chunks {
		tf := map[string]int{}
		for _, t := range tokenize(c.text + " " + c.path + " " + c.subjID) {
			if uniq[t] {
				tf[t]++
			}
		}
		for t := range tf {
			df[t]++
		}
		tfs[i] = tf
	}
	n := float64(len(chunks))
	type scored struct {
		i     int
		score float64
	}
	var res []scored
	for i, c := range chunks {
		var s float64
		dl := float64(c.tokens)
		for _, t := range qterms {
			f := float64(tfs[i][t])
			if f == 0 {
				continue
			}
			idf := math.Log(1 + (n-float64(df[t])+0.5)/(float64(df[t])+0.5))
			s += idf * (f * (bm25K1 + 1)) / (f + bm25K1*(1-bm25B+bm25B*dl/avg))
		}
		if s > 0 {
			res = append(res, scored{i, s})
		}
	}
	sort.SliceStable(res, func(a, b int) bool { return res[a].score > res[b].score })
	if len(res) > limit {
		res = res[:limit]
	}
	out := make([]Hit, 0, len(res))
	max := 0.0
	if len(res) > 0 {
		max = res[0].score
	}
	for _, r := range res {
		c := chunks[r.i]
		score := 0.0
		if max > 0 {
			score = math.Round(r.score/max*1000) / 1000
		}
		out = append(out, Hit{
			CitationID: CitationID(c.sourceID, c.path, c.start, c.end), SourceID: c.sourceID, Kind: Kind(c.kind),
			Path: c.path, LineStart: c.start, LineEnd: c.end, Snippet: c.text, Score: score,
			SubjectKind: c.subjKind, SubjectID: c.subjID, Suspicious: LooksLikeInstruction(c.text),
		})
	}
	return out
}
