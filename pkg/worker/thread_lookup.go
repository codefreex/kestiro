// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package worker

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/codefreex/kestiro/pkg/knowledge"
	"github.com/codefreex/kestiro/pkg/worker/wire"
)

// What the lookup before the first answer may read and give to the model.
const (
	lookUpPlaces    = 6
	lookUpFiles     = 5000
	lookUpFileBytes = 256 << 10
	lookUpBytes     = 32 << 20
	lookUpTime      = 20 * time.Second
)

// lookUp finds the parts of the repository that fit the person's question,
// with the same ranking as a thread on a person's own computer, and returns
// them as untrusted text to put after the question. The model did not ask for
// it, so it does not count as one of its tool uses.
func (t *threadRun) lookUp(ctx context.Context) (string, error) {
	if strings.TrimSpace(t.task.Question) == "" {
		return "", nil
	}
	started := time.Now()
	list, _, err := t.repo.files(ctx, "")
	if err != nil {
		return "", ctx.Err() // a repository that cannot be listed has nothing to look up
	}
	var docs []knowledge.Doc
	files, read := 0, 0
	for _, p := range list {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if files >= lookUpFiles || read >= lookUpBytes || time.Since(started) > lookUpTime {
			break
		}
		if knowledge.SkipFile(p) {
			continue
		}
		text, err := t.repo.text(p)
		if err != nil || len(text) > lookUpFileBytes {
			continue
		}
		files++
		read += len(text)
		docs = append(docs, knowledge.ChunkText(p, text)...)
	}
	hits := knowledge.Rank(t.task.Question, t.commit, knowledge.KindCode, docs, lookUpPlaces)
	if len(hits) == 0 {
		return "", nil
	}
	// A whole file is masked, not only the part that is shown, so a secret
	// that starts above the part stays hidden too.
	shown := map[string][]string{}
	var places strings.Builder
	for i := range hits {
		h := &hits[i]
		if _, ok := shown[h.Path]; !ok {
			text, err := t.repo.text(h.Path)
			if err != nil {
				return "", ctx.Err()
			}
			m, err := mask(ctx, text)
			if err != nil {
				return "", err
			}
			shown[h.Path] = splitForShow(m.text)
		}
		lines := shown[h.Path]
		from, to := min(h.LineStart-1, len(lines)), min(h.LineEnd, len(lines))
		for n, line := range lines[from:to] {
			lines[from+n] = clip(line, maxLineShown)
		}
		h.Snippet = t.events.clean(strings.Join(lines[from:to], "\n"))
		h.CitationID = fmt.Sprintf("place %d", i+1)
		fmt.Fprintf(&places, "%s:%d-%d\n", h.Path, h.LineStart, h.LineEnd)
		t.noteInstructions(h.Path, h.Snippet)
	}
	t.events.add(wire.ThreadEvent{Kind: wire.EventToolRun, Tool: wire.ToolLookUp, State: "done",
		Text: "Looked up the code that fits the question: " + count(len(hits), "place"), Detail: places.String(), DurationMS: time.Since(started).Milliseconds()})
	return "\n\nParts of the repository that may fit the question, looked up for you (read the files before you rely on them):\n" +
		knowledge.WrapUntrusted("repository text", knowledge.HitItems(hits)), nil
}
