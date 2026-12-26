// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package api

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/codefreex/kestiro/pkg/missions"
	"github.com/codefreex/kestiro/pkg/redact"
	"github.com/codefreex/kestiro/pkg/skills"
)

// ThreadContextItem is one thing the person picked in the composer's @ menu
// and sent with a message: a file of the project, a finding or a skill.
type ThreadContextItem struct {
	// Kind is file, finding or skill.
	Kind string `json:"kind"`
	// Ref is the file's path from the project root, the finding's id
	// (KST-12) or uid, or the skill's id.
	Ref string `json:"ref"`
}

// maxThreadContext caps the items one message can carry.
const maxThreadContext = 20

// ThreadContextMarker starts the block the server adds to a message for
// its attached context. The console shows the block's items as chips.
const ThreadContextMarker = "Attached context:"

// threadContext checks the items against the project and returns the block
// added to the message (empty when there are none) and the skills to pin
// on a new thread. Only paths, finding titles and the names of skills the
// person turned on are added; file contents are never inlined, so a file is
// read by the thread's tools and stays data. A later message carries the
// text of a skill too, fenced as text that is not trusted.
func (m *missionsAPI) threadContext(ctx context.Context, projectID string, items []ThreadContextItem, later bool) (string, []missions.SkillRef, *Problem) {
	if len(items) == 0 {
		return "", nil, nil
	}
	if len(items) > maxThreadContext {
		return "", nil, invalidField("context", "Attach at most 20 items to one message.")
	}
	root, _, err := projectRoots{m.s}.Root(ctx, projectID)
	if err != nil {
		return "", nil, invalidField("scope.project_id", "Choose a project that is on this computer.")
	}
	st := &skills.Store{DB: m.s.o.DB, Home: m.s.o.Home, Now: m.s.o.Now}
	var lines, extra []string
	var pins []missions.SkillRef
	seen := map[string]bool{}
	for _, it := range items {
		ref := strings.TrimSpace(it.Ref)
		key := it.Kind + "\x00" + ref
		if ref == "" || seen[key] {
			continue
		}
		seen[key] = true
		switch it.Kind {
		case "file":
			rel := cleanRel(ref)
			if rel == "" || rel == "." || !fs.ValidPath(rel) {
				return "", nil, invalidField("context", ref+" is not a path inside the project.")
			}
			fi, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
			if err != nil || !fi.Mode().IsRegular() {
				return "", nil, invalidField("context", rel+" is not a file in this project.")
			}
			lines = append(lines, "- File: "+rel)
		case "finding":
			f, err := m.s.fnd.Get(ctx, projectID, ref)
			if err != nil {
				return "", nil, invalidField("context", "There is no finding "+ref+" in this project.")
			}
			lines = append(lines, "- Finding: "+f.ID+", "+oneLine(f.Title))
		case "skill":
			sk, err := st.Get(ctx, ref)
			if err != nil {
				return "", nil, invalidField("context", "There is no skill "+ref+".")
			}
			if !sk.Enabled {
				return "", nil, invalidField("context", "The skill "+sk.Meta.Name+" is turned off. Turn it on in Skills first.")
			}
			name := sk.Meta.Name
			if name == "" {
				name = sk.ID
			}
			lines = append(lines, "- Skill: "+oneLine(name)+" ("+sk.ID+")")
			pins = append(pins, missions.SkillRef{ID: sk.ID, Version: sk.Version()})
			// A new thread reads the text of its pinned skills by itself. A
			// later message has to bring it along, fenced the same way.
			if later {
				pin := missions.SkillRef{ID: sk.ID, Version: sk.Version()}
				_, body, err := st.Load(ctx, pin.ID, pin.Version)
				if err != nil {
					return "", nil, invalidField("context", "The skill "+oneLine(name)+" cannot be used: "+redact.String(err.Error()))
				}
				extra = append(extra, missions.Playbook(pin, oneLine(name), body))
			}
		default:
			return "", nil, invalidField("context", "Attach a file, a finding or a skill.")
		}
	}
	if len(lines) == 0 {
		return "", pins, nil
	}
	out := "\n\n" + ThreadContextMarker + "\n" + strings.Join(lines, "\n")
	if len(extra) > 0 {
		out += "\n\n" + strings.Join(extra, "\n\n")
	}
	return out, pins, nil
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
