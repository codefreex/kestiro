// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/autonomy"
	"github.com/codefreex/kestiro/pkg/codehost/githubapi"
	"github.com/codefreex/kestiro/pkg/codehost/review"
	"github.com/codefreex/kestiro/pkg/core"
	"github.com/codefreex/kestiro/pkg/github"
)

type reviewCommentsOpts struct {
	sarif, baseline, diff string
	repo, commit, apiURL  string
	payloadOut, level     string
	pr, max               int
	post                  bool
}

// reviewCommentsResult is the --json summary.
type reviewCommentsResult struct {
	Repository      string                `json:"repository,omitempty"`
	PullRequest     int                   `json:"pull_request,omitempty"`
	CommitID        string                `json:"commit_id,omitempty"`
	AutomationLevel string                `json:"automation_level"`
	Summary         *review.Summary       `json:"summary"`
	PayloadFile     string                `json:"payload_file,omitempty"`
	Payload         *review.Payload       `json:"payload,omitempty"`
	Posted          bool                  `json:"posted"`
	NotPosted       string                `json:"not_posted,omitempty"`
	Review          *githubapi.PostResult `json:"review,omitempty"`
}

// newReviewCommentsCmd builds `kestiro findings review-comments`: one pull
// request review from a SARIF report, with an inline comment per new finding
// on the changed lines. Posting is an outward action, so it needs --post and
// an automation level of at least "Act and tell me".
func newReviewCommentsCmd(app *App) *cobra.Command {
	var o reviewCommentsOpts
	cmd := &cobra.Command{
		Use:   "review-comments",
		Short: "Turn a SARIF report into one pull request review with inline comments",
		Long: `Build one GitHub pull request review from a SARIF report: an inline comment for each new finding
on a line the pull request adds, most severe first, at most --max comments (the rest are counted in
the review's summary). Findings already in --baseline are left out.

Text from the report is made safe before it is posted: links, images, HTML, @mentions and issue
references are removed or defused, and each comment is kept short.

By default nothing is posted: the review is printed, or written to --payload-out. Posting a review is
an outward action, so it needs --post and an automation level of "Act and tell me" or higher
(--level). Below that, Kestiro refuses to post (exit code 3) and still writes --payload-out. When it
posts, it replaces its own earlier review on the same pull request.

The repository and pull request come from the flags, else from the GitHub Actions environment
(GITHUB_REPOSITORY and the pull_request event), else from the git remote. The changed lines come
from --diff, else from GitHub. The token is read from GH_TOKEN or GITHUB_TOKEN (or the key saved with
kestiro fix connect-github) and is never printed.`,
		Example: `  kestiro findings review-comments --sarif kestiro.sarif --diff pr.diff --payload-out review.json
  kestiro findings review-comments --sarif kestiro.sarif --repo acme/app --pr 42
  kestiro findings review-comments --sarif kestiro.sarif --pr 42 --post --level "act and tell me"`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runReviewComments(cmd.Context(), app, o)
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&o.sarif, "sarif", "", "SARIF 2.1.0 report to turn into a review (required)")
	fl.IntVar(&o.pr, "pr", 0, "pull request number (default: from the GitHub Actions pull_request event)")
	fl.StringVar(&o.repo, "repo", "", "repository as owner/name (default: GITHUB_REPOSITORY, then the git remote)")
	fl.StringVar(&o.diff, "diff", "", "unified diff of the pull request (default: read the changed files from GitHub)")
	fl.StringVar(&o.baseline, "baseline", "", "SARIF report of findings that already existed; they get no comment")
	fl.IntVar(&o.max, "max", review.DefaultMax, "most inline comments in the review; the worst findings are kept")
	fl.StringVar(&o.commit, "commit", "", "head commit of the pull request (default: from the event or from GitHub)")
	fl.StringVar(&o.payloadOut, "payload-out", "", "write the review as JSON to this file")
	fl.BoolVar(&o.post, "post", false, `post the review to the pull request (needs the automation level "Act and tell me" or higher)`)
	fl.StringVar(&o.level, "level", "suggest", `automation level: watch only, suggest, ask first, act and tell me or fully automatic`)
	fl.StringVar(&o.apiURL, "api-url", "", "GitHub API address (default: GITHUB_API_URL, then https://api.github.com)")
	return cmd
}

func runReviewComments(ctx context.Context, app *App, o reviewCommentsOpts) error {
	if strings.TrimSpace(o.sarif) == "" {
		return core.Usage("--sarif is required: give the SARIF report to turn into a review")
	}
	level, err := autonomy.ParseLevel(o.level)
	if err != nil {
		return core.Usage("--level: %v", err)
	}
	if o.max < 1 || o.max > review.MaxComments {
		return core.Usage("--max must be between 1 and %d", review.MaxComments)
	}
	items, err := readSARIFItems(o.sarif)
	if err != nil {
		return err
	}
	var baseline []review.Item
	if o.baseline != "" {
		if baseline, err = readSARIFItems(o.baseline); err != nil {
			return err
		}
	}

	ev := readPullEvent(os.Getenv("GITHUB_EVENT_PATH"))
	owner, repo, fromGitRemote, err := reviewRepo(app, o.repo, ev)
	if err != nil {
		return err
	}
	pr := o.pr
	if pr == 0 {
		pr = ev.Number
	}
	if pr < 0 {
		return core.Usage("--pr must be a pull request number")
	}

	// GitHub is needed to read the changed lines (no --diff) or to post. A
	// post the automation level does not allow is refused below without
	// contacting GitHub.
	allowedToPost := o.post && level >= autonomy.ActAndTell
	needAPI := o.diff == "" || allowedToPost
	var client *githubapi.Client
	if needAPI {
		if app.Offline {
			return core.Usage("--offline is set, but this needs GitHub; give --diff and leave out --post")
		}
		if owner == "" {
			return core.Usage("say which repository the pull request is in with --repo owner/name")
		}
		if pr == 0 {
			return core.Usage("say which pull request to review with --pr")
		}
		apiURL := o.apiURL
		if apiURL == "" {
			apiURL = strings.TrimSpace(os.Getenv("GITHUB_API_URL"))
		}
		if apiURL == "" && fromGitRemote.Host != "" && !fromGitRemote.OnGitHubCom() {
			return core.Usage("the git remote is on %s, not github.com; give that server's API address with --api-url (for example %s)",
				fromGitRemote.Host, fromGitRemote.APIBase())
		}
		token, terr := reviewToken(ctx, app)
		if terr != nil {
			if o.diff == "" {
				return core.Usage("a GitHub token is needed to read the pull request's changes: set GH_TOKEN or GITHUB_TOKEN, or give --diff")
			}
			return core.Usage("a GitHub token is needed to post the review: set GH_TOKEN or GITHUB_TOKEN")
		}
		if client, err = githubapi.New(apiURL, token, nil); err != nil {
			return core.Usage("--api-url: %v", err)
		}
	}

	var ch *review.Changes
	if o.diff != "" {
		b, err := os.ReadFile(o.diff)
		if err != nil {
			return core.Usage("cannot read the diff %s: %v", o.diff, err)
		}
		if ch, err = review.ParseUnifiedDiff(bytes.NewReader(b)); err != nil {
			return core.Usage("%s: %v", o.diff, err)
		}
	} else {
		files, err := client.ListPullFiles(ctx, owner, repo, pr)
		if err != nil {
			return err
		}
		ch = review.FromPRFiles(files)
	}

	commit := strings.TrimSpace(o.commit)
	if commit == "" && ev.Number == pr && ev.HeadSHA != "" {
		commit = ev.HeadSHA
	}
	if commit == "" && client != nil {
		pull, err := client.GetPull(ctx, owner, repo, pr)
		if err != nil {
			return err
		}
		commit = pull.Head.SHA
	}

	payload, sum := review.Build(items, ch, review.Options{CommitID: commit, Max: o.max, Baseline: baseline})
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("encode the review: %w", err)
	}
	raw = append(raw, '\n')
	if o.payloadOut != "" {
		if err := fndWriteFile(o.payloadOut, raw); err != nil {
			return err
		}
	}

	res := reviewCommentsResult{
		CommitID: commit, AutomationLevel: level.Label(), Summary: sum, PayloadFile: o.payloadOut,
	}
	if owner != "" {
		res.Repository = owner + "/" + repo
	}
	if pr > 0 {
		res.PullRequest = pr
	}

	if !o.post {
		if o.payloadOut == "" {
			if !app.JSON {
				if _, err := app.Out.Write(raw); err != nil {
					return err
				}
				app.Infof("%s", reviewSummaryLine(sum))
				app.Infof("Nothing was posted. To post it, add --post with the automation level %q.", autonomy.ActAndTell.Label())
				return nil
			}
			res.Payload = payload
		}
		res.NotPosted = "--post was not given"
		return app.Print(res, func(w io.Writer) {
			fmt.Fprintln(w, reviewSummaryLine(sum))
			fmt.Fprintf(w, "Wrote the review to %s. Nothing was posted; to post it, add --post with the automation level %q.\n",
				o.payloadOut, autonomy.ActAndTell.Label())
		})
	}

	// Posting is an outward action: explicit --post AND "Act and tell me".
	if level < autonomy.ActAndTell {
		msg := fmt.Sprintf("Kestiro did not post the review: posting comments on a pull request is an outward action, and the automation level is %q. Posting needs %q or higher.",
			level.Label(), autonomy.ActAndTell.Label())
		if o.payloadOut != "" {
			msg += " The review was saved to " + o.payloadOut + "."
		}
		res.NotPosted = msg
		if app.JSON {
			if o.payloadOut == "" {
				res.Payload = payload
			}
			if err := app.Print(res, nil); err != nil {
				return err
			}
		} else {
			fmt.Fprintln(app.Err, reviewSummaryLine(sum))
		}
		return core.Refused("%s", msg)
	}

	posted, err := client.PostReview(ctx, owner, repo, pr, payload)
	if err != nil {
		return err
	}
	res.Posted = true
	res.Review = posted
	return app.Print(res, func(w io.Writer) {
		fmt.Fprintln(w, reviewSummaryLine(sum))
		where := fmt.Sprintf("%s/%s pull request %d", owner, repo, pr)
		fmt.Fprintf(w, "Posted the review to %s with %d inline comments.", where, posted.Comments)
		if posted.HTMLURL != "" {
			fmt.Fprintf(w, " %s", posted.HTMLURL)
		}
		fmt.Fprintln(w)
		if n := len(posted.Replaced); n > 0 {
			fmt.Fprintf(w, "Replaced %d earlier Kestiro review(s) and removed %d of their comments.\n", n, posted.DeletedComments)
		}
		for _, note := range posted.Notes {
			fmt.Fprintf(w, "Note: %s\n", note)
		}
	})
}

func reviewSummaryLine(s *review.Summary) string {
	line := fmt.Sprintf("Review: %d new finding(s) on changed lines, %d as inline comments", s.OnChangedLines, s.Commented)
	if s.OverLimit > 0 {
		line += fmt.Sprintf(" (%d more over the limit)", s.OverLimit)
	}
	line += fmt.Sprintf("; %d outside the changed lines", s.OutsideChangedLines)
	if s.InBaseline > 0 {
		line += fmt.Sprintf("; %d already in the baseline", s.InBaseline)
	}
	if s.Suppressed > 0 {
		line += fmt.Sprintf("; %d suppressed or fixed", s.Suppressed)
	}
	return line + "."
}

func readSARIFItems(path string) ([]review.Item, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, core.Usage("cannot read %s: %v", path, err)
	}
	items, err := review.ReadSARIF(b)
	if err != nil {
		return nil, core.Usage("%s is not a SARIF 2.1.0 report: %v", path, err)
	}
	return items, nil
}

// pullEvent is the part of a GitHub Actions pull_request event Kestiro reads.
type pullEvent struct {
	Number  int
	HeadSHA string
	Repo    string // owner/name
}

func readPullEvent(path string) pullEvent {
	if path == "" {
		return pullEvent{}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return pullEvent{}
	}
	var ev struct {
		Number      int `json:"number"`
		PullRequest *struct {
			Number int `json:"number"`
			Head   struct {
				SHA string `json:"sha"`
			} `json:"head"`
			Base struct {
				Repo struct {
					FullName string `json:"full_name"`
				} `json:"repo"`
			} `json:"base"`
		} `json:"pull_request"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
	}
	if json.Unmarshal(b, &ev) != nil || ev.PullRequest == nil {
		return pullEvent{}
	}
	out := pullEvent{Number: ev.PullRequest.Number, HeadSHA: ev.PullRequest.Head.SHA, Repo: ev.PullRequest.Base.Repo.FullName}
	if out.Number == 0 {
		out.Number = ev.Number
	}
	if out.Repo == "" {
		out.Repo = ev.Repository.FullName
	}
	return out
}

// reviewRepo picks owner/name from --repo, GITHUB_REPOSITORY, the event or
// the project's git remote "origin". It also returns the parsed remote when
// that was the source, so callers know its host.
func reviewRepo(app *App, flag string, ev pullEvent) (owner, repo string, remote github.Remote, err error) {
	for _, cand := range []string{flag, os.Getenv("GITHUB_REPOSITORY"), ev.Repo} {
		cand = strings.TrimSpace(cand)
		if cand == "" {
			continue
		}
		o, r, ok := strings.Cut(cand, "/")
		if !ok || o == "" || r == "" || strings.Contains(r, "/") {
			return "", "", remote, core.Usage("%q is not a repository; use owner/name", cand)
		}
		return o, r, remote, nil
	}
	if url := gitOriginURL(app.Project()); url != "" {
		if rm, ok := github.ParseRemote(url); ok {
			return rm.Owner, rm.Repo, rm, nil
		}
	}
	return "", "", remote, nil
}

// gitOriginURL reads the "origin" remote's URL from .git/config, or "".
func gitOriginURL(dir string) string {
	f, err := os.Open(filepath.Join(dir, ".git", "config"))
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	in := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			in = strings.EqualFold(strings.ReplaceAll(line, " ", ""), `[remote"origin"]`)
			continue
		}
		if !in {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && strings.EqualFold(strings.TrimSpace(k), "url") {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// reviewToken finds a GitHub token: GH_TOKEN, GITHUB_TOKEN, then the key
// store. The token is never printed.
func reviewToken(ctx context.Context, app *App) (string, error) {
	tok, _, err := github.Token(nil, os.Getenv)
	if err == nil {
		return tok, nil
	}
	if !errors.Is(err, github.ErrNoToken) {
		return "", err
	}
	cfg, cerr := loadUserConfig(app)
	if cerr != nil {
		return "", err
	}
	ks, kerr := openKeyStore(ctx, cfg)
	if kerr != nil {
		return "", err
	}
	tok, _, err = github.Token(ks, os.Getenv)
	return tok, err
}
