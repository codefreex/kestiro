// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package rollout

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Each test server follows the published interface of the platform: the same
// paths, methods, fields and refusals. It also serves the app itself, so the
// whole way is tested: a good version goes live, a bad one goes back.

type platform struct {
	t    *testing.T
	mu   sync.Mutex
	mux  *http.ServeMux
	srv  *httptest.Server
	auth string
	// weights has the share of each version, and bad the versions that fail.
	weights map[string]float64
	bad     map[string]bool
	calls   []string
}

func newPlatform(t *testing.T, auth, live string) *platform {
	p := &platform{t: t, mux: http.NewServeMux(), auth: auth, weights: map[string]float64{live: 100}, bad: map[string]bool{"bad": true}}
	p.srv = httptest.NewServer(p.mux)
	t.Cleanup(p.srv.Close)
	return p
}

// on adds an answer. fn runs under the lock and gives the status and body.
func (p *platform) on(pattern string, fn func(r *http.Request, in map[string]any) (int, any)) {
	p.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); !strings.HasPrefix(got, p.auth) {
			w.WriteHeader(401)
			_, _ = io.WriteString(w, `{"message":"bad token"}`)
			return
		}
		in := map[string]any{}
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			if err := json.Unmarshal(b, &in); err != nil {
				p.t.Errorf("%s %s: the body is not JSON", r.Method, r.URL.Path)
			}
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if r.Method != http.MethodGet {
			p.calls = append(p.calls, r.Method+" "+r.URL.Path)
		}
		status, out := fn(r, in)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if out != nil {
			_ = json.NewEncoder(w).Encode(out)
		}
	})
}

// app serves one version.
func (p *platform) app(w http.ResponseWriter, version string) {
	p.mu.Lock()
	bad := p.bad[version]
	p.mu.Unlock()
	if bad {
		w.WriteHeader(500)
	}
	_, _ = io.WriteString(w, version)
}

type m = map[string]any

func roll(t *testing.T, tg Target, public string) (Record, error) {
	t.Helper()
	o := quick(t)
	o.Hold, o.Public, o.Ready = 300*time.Millisecond, public, 10*time.Second
	rec := Record{ID: "rol_test0001"}
	err := Run(context.Background(), tg, o, &rec)
	return rec, err
}

// both runs a good and a bad rollout. make gives a platform with the version
// "old" live, and the target for the version.
func both(t *testing.T, make func(t *testing.T, version string) (*platform, Target, string)) {
	t.Run("a good version goes live", func(t *testing.T) {
		p, tg, public := make(t, "good")
		rec, err := roll(t, tg, public)
		if err != nil {
			t.Fatal(err)
		}
		if p.weights["good"] != 100 || p.weights["old"] != 0 || rec.Status != StatusDone {
			t.Fatalf("%v %+v", p.weights, rec)
		}
		// Later, with a new Target that knows only the record.
		tg.Recall(rec.State)
		if err := Back(context.Background(), tg); err != nil || p.weights["old"] != 100 || p.weights["good"] != 0 {
			t.Fatalf("undo: %v %v", err, p.weights)
		}
	})
	t.Run("a bad version goes back", func(t *testing.T) {
		p, tg, public := make(t, "bad")
		began := time.Now()
		rec, err := roll(t, tg, public)
		if err == nil || rec.Status != StatusTakenBack {
			t.Fatalf("%v %+v", err, rec)
		}
		if p.weights["old"] != 100 || p.weights["bad"] != 0 || time.Since(began) > 2*time.Minute {
			t.Fatalf("%v after %s", p.weights, time.Since(began))
		}
	})
}

func TestREQ_FIX011_Cloudflare(t *testing.T) {
	both(t, func(t *testing.T, version string) (*platform, Target, string) {
		p := newPlatform(t, "Bearer tok", "old")
		const path = "/accounts/acc/workers/scripts/shop/deployments"
		p.on("GET "+path, func(*http.Request, m) (int, any) {
			var vs []m
			for _, v := range slices.Sorted(maps.Keys(p.weights)) {
				if p.weights[v] > 0 {
					vs = append(vs, m{"version_id": v, "percentage": p.weights[v]})
				}
			}
			return 200, m{"success": true, "result": m{"deployments": []m{{"id": "d1", "strategy": "percentage", "versions": vs}, {"id": "d0", "versions": []m{{"version_id": "older", "percentage": 100}}}}}}
		})
		p.on("POST "+path, func(r *http.Request, in m) (int, any) {
			vs, _ := in["versions"].([]any)
			sum, next := 0.0, map[string]float64{}
			for _, v := range vs {
				e := v.(m)
				next[e["version_id"].(string)] = e["percentage"].(float64)
				sum += e["percentage"].(float64)
			}
			if in["strategy"] != "percentage" || sum != 100 || len(vs) == 0 || len(vs) > 2 {
				return 400, m{"success": false, "errors": []m{{"code": 10021, "message": "percentages must sum to 100"}}}
			}
			p.weights = next
			return 200, m{"success": true, "result": m{"id": "d2"}}
		})
		p.mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) {
			v := strings.TrimSuffix(strings.TrimPrefix(r.Header.Get("Cloudflare-Workers-Version-Overrides"), `shop="`), `"`)
			p.app(w, v)
		})
		c, err := NewCloudflare("tok", "acc", "shop", version, p.srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		c.API.base = p.srv.URL
		return p, c, ""
	})
}

func TestREQ_FIX011_CloudRun(t *testing.T) {
	for _, image := range []bool{false, true} {
		t.Run(fmt.Sprint("image ", image), func(t *testing.T) {
			both(t, func(t *testing.T, version string) (*platform, Target, string) {
				p := newPlatform(t, "Bearer tok", "old")
				const path = "/v2/projects/pr/locations/europe-west1/services/shop"
				created, busy, ready := "old", 0, "old"
				tags := map[string]string{}
				full := func(s string) string { return "projects/pr/locations/europe-west1/services/shop/revisions/" + s }
				p.on("GET "+path, func(*http.Request, m) (int, any) {
					if busy > 0 {
						if busy--; busy == 0 {
							ready = created
						}
					}
					var st []m
					for _, v := range slices.Sorted(maps.Keys(p.weights)) {
						st = append(st, m{"type": crRevision, "revision": v, "percent": p.weights[v]})
					}
					for tag, v := range tags {
						st = append(st, m{"type": crRevision, "revision": v, "tag": tag, "uri": p.srv.URL + "/at/" + v})
					}
					return 200, m{"uri": p.srv.URL, "latestReadyRevision": full(ready), "latestCreatedRevision": full(created), "reconciling": busy > 0,
						"terminalCondition": m{"type": "Ready", "state": "CONDITION_SUCCEEDED"}, "traffic": []m{{"type": crLatest, "percent": 100}}, "trafficStatuses": st,
						"template": m{"revision": "old", "containers": []any{m{"image": "img:old", "ports": []any{m{"containerPort": 8080}}}, m{"image": "sidecar"}}}}
				})
				p.on("PATCH "+path, func(r *http.Request, in m) (int, any) {
					mask := strings.Split(r.URL.Query().Get("updateMask"), ",")
					if slices.Contains(mask, "template") {
						c := in["template"].(m)["containers"].([]any)
						if c[1].(m)["image"] != "sidecar" || in["template"].(m)["revision"] != nil {
							return 400, m{"error": m{"code": 400, "message": "revision name already exists"}}
						}
						created, busy = strings.TrimPrefix(c[0].(m)["image"].(string), "img:"), 2
					}
					next, sum := map[string]float64{}, 0.0
					clear(tags)
					for _, x := range in["traffic"].([]any) {
						e := x.(m)
						v, _ := e["revision"].(string)
						pc, _ := e["percent"].(float64)
						next[v] += pc
						sum += pc
						if tag, _ := e["tag"].(string); tag != "" {
							tags[tag] = v
						}
					}
					if sum != 100 {
						return 400, m{"error": m{"code": 400, "message": "traffic must add up to 100"}}
					}
					p.weights = next
					return 200, m{"name": "operations/1"}
				})
				p.mux.HandleFunc("/at/{v}/", func(w http.ResponseWriter, r *http.Request) { p.app(w, r.PathValue("v")) })
				rev, img := version, ""
				if image {
					rev, img = "", "img:"+version
				}
				c, err := NewCloudRun("tok", "pr", "europe-west1", "shop", rev, img)
				if err != nil {
					t.Fatal(err)
				}
				c.API.base = p.srv.URL
				return p, c, ""
			})
		})
	}
}

func TestREQ_FIX011_Lambda(t *testing.T) {
	names := map[string]string{"1": "old", "2": "good", "3": "bad"}
	num := map[string]string{"old": "1", "good": "2", "bad": "3"}
	both(t, func(t *testing.T, version string) (*platform, Target, string) {
		p := newPlatform(t, "AWS4-HMAC-SHA256 Credential=AKID/", "old")
		const path = "/2015-03-31/functions/shop/aliases/live"
		rev := 1
		state := func() m {
			out, w := m{"RevisionId": strconv.Itoa(rev)}, m{}
			for v, s := range p.weights {
				if s >= 50 && out["FunctionVersion"] == nil {
					out["FunctionVersion"] = num[v]
				} else if s > 0 {
					w[num[v]] = s / 100
				}
			}
			if len(w) > 0 {
				out["RoutingConfig"] = m{"AdditionalVersionWeights": w}
			}
			return out
		}
		p.on("GET "+path, func(*http.Request, m) (int, any) { return 200, state() })
		p.on("PUT "+path, func(_ *http.Request, in m) (int, any) {
			if r, ok := in["RevisionId"]; ok && r != strconv.Itoa(rev) {
				return 412, m{"Message": "The RevisionId provided does not match"}
			}
			rev++
			rest := 100.0
			next := map[string]float64{}
			for v, w := range in["RoutingConfig"].(m)["AdditionalVersionWeights"].(m) {
				next[names[v]] = 100 * w.(float64)
				rest -= 100 * w.(float64)
			}
			next[names[in["FunctionVersion"].(string)]] = rest
			p.weights = next
			return 200, state()
		})
		p.on("GET /2015-03-31/functions/shop/configuration", func(r *http.Request, _ m) (int, any) {
			return 200, m{"State": "Active", "Version": r.URL.Query().Get("Qualifier")}
		})
		p.mux.HandleFunc("POST /{$}", func(w http.ResponseWriter, r *http.Request) { // CloudWatch
			_ = r.ParseForm()
			sum := 60.0
			if r.Form.Get("Dimensions.member.3.Value") != num[version] || r.Form.Get("Dimensions.member.2.Value") != "shop:live" {
				t.Errorf("wrong dimensions %v", r.Form)
			}
			if r.Form.Get("MetricName") == "Errors" {
				if sum = 0; version == "bad" {
					sum = 30
				}
			}
			fmt.Fprintf(w, `<GetMetricStatisticsResponse xmlns="http://monitoring.amazonaws.com/doc/2010-08-01/"><GetMetricStatisticsResult><Datapoints><member><Sum>%g</Sum></member><member><Sum>%g</Sum></member></Datapoints></GetMetricStatisticsResult></GetMetricStatisticsResponse>`, sum/2, sum/2)
		})
		l, err := NewLambda(AWSKeys{ID: "AKID", Secret: "secret"}, "eu-central-1", "shop", "live", num[version], "")
		if err != nil {
			t.Fatal(err)
		}
		l.API.base, l.cloudwatch = p.srv.URL, p.srv.URL
		return p, l, ""
	})
}

func TestREQ_FIX011_Vercel(t *testing.T) {
	for _, stages := range [][]int{nil, {20, 60, 100}} {
		t.Run(fmt.Sprint("stages ", stages), func(t *testing.T) {
			both(t, func(t *testing.T, version string) (*platform, Target, string) {
				p := newPlatform(t, "Bearer tok", "old")
				at, canary, st := -1, "", ""
				var list []m
				for i, s := range stages {
					list = append(list, m{"index": i, "targetPercentage": s, "requireApproval": true, "duration": nil})
				}
				team := func(fn func(*http.Request, m) (int, any)) func(*http.Request, m) (int, any) {
					return func(r *http.Request, in m) (int, any) {
						if r.URL.Query().Get("teamId") != "team_1" {
							return 403, m{"error": m{"code": "forbidden", "message": "Not authorized"}}
						}
						return fn(r, in)
					}
				}
				live := func() string {
					if st == "ACTIVE" {
						return "old"
					}
					return slices.MaxFunc(slices.Collect(maps.Keys(p.weights)), func(a, b string) int { return int(p.weights[a] - p.weights[b]) })
				}
				host := strings.TrimPrefix(p.srv.URL, "http://")
				p.on("GET /v9/projects/shop", team(func(*http.Request, m) (int, any) {
					return 200, m{"id": "prj_1", "targets": m{"production": m{"id": live(), "url": host + "/at/" + live()}}}
				}))
				p.on("GET /v13/deployments/{id}", team(func(r *http.Request, _ m) (int, any) {
					return 200, m{"id": r.PathValue("id"), "url": host + "/at/" + r.PathValue("id"), "readyState": "READY"}
				}))
				p.on("GET /v1/projects/prj_1/rolling-release/config", team(func(*http.Request, m) (int, any) {
					if stages == nil {
						return 200, m{"rollingRelease": nil}
					}
					return 200, m{"rollingRelease": m{"target": "production", "stages": list}}
				}))
				p.on("GET /v1/projects/prj_1/rolling-release", team(func(*http.Request, m) (int, any) {
					if st == "" {
						return 200, m{"rollingRelease": nil}
					}
					return 200, m{"rollingRelease": m{"state": st, "canaryDeployment": m{"id": canary}, "activeStage": list[at], "stages": list}}
				}))
				set := func(n int) {
					at = n
					p.weights = map[string]float64{"old": float64(100 - stages[n]), canary: float64(stages[n])}
				}
				p.on("POST /v1/projects/prj_1/rolling-release/start", team(func(_ *http.Request, in m) (int, any) {
					canary, st = in["canaryDeploymentId"].(string), "ACTIVE"
					set(0)
					return 200, m{}
				}))
				p.on("POST /v1/projects/prj_1/rolling-release/approve-stage", team(func(_ *http.Request, in m) (int, any) {
					n := int(in["nextStageIndex"].(float64))
					if in["canaryDeploymentId"] != canary || n != at+1 {
						return 400, m{"error": m{"message": "wrong stage"}}
					}
					set(n)
					return 200, m{}
				}))
				p.on("POST /v1/projects/prj_1/rolling-release/complete", team(func(*http.Request, m) (int, any) {
					set(len(stages) - 1)
					st = "COMPLETE"
					return 200, m{}
				}))
				p.on("POST /v10/projects/prj_1/promote/{id}", team(func(r *http.Request, _ m) (int, any) {
					p.weights = map[string]float64{r.PathValue("id"): 100}
					return 201, nil
				}))
				p.on("POST /v1/projects/prj_1/rollback/{id}", team(func(r *http.Request, _ m) (int, any) {
					p.weights = map[string]float64{r.PathValue("id"): 100}
					if st == "ACTIVE" {
						st = "ABORTED"
					}
					return 201, nil
				}))
				p.mux.HandleFunc("/at/{v}/", func(w http.ResponseWriter, r *http.Request) { p.app(w, r.PathValue("v")) })
				p.mux.HandleFunc("/{$}", func(w http.ResponseWriter, r *http.Request) {
					switch {
					case r.URL.Query().Get("vcrrForceCanary") == "true":
						p.app(w, version)
					case r.URL.Query().Get("vcrrForceStable") == "true":
						p.app(w, "old")
					default:
						t.Error("a request without a version")
					}
				})
				v, err := NewVercel("tok", "shop", "team_1", version, p.srv.URL, "")
				if err != nil {
					t.Fatal(err)
				}
				v.API.base = p.srv.URL
				return p, plainHTTP{v}, ""
			})
		})
	}
}

// plainHTTP reaches deployments of the test server without TLS.
type plainHTTP struct{ *Vercel }

func (v plainHTTP) Reach(ctx context.Context) (old, new *Address, err error) {
	old, new, err = v.Vercel.Reach(ctx)
	for _, a := range []*Address{old, new} {
		a.URL = "http://" + strings.TrimPrefix(strings.TrimPrefix(a.URL, "https://"), "http://")
	}
	return old, new, err
}

func TestREQ_FIX011_Netlify(t *testing.T) {
	both(t, func(t *testing.T, version string) (*platform, Target, string) {
		p := newPlatform(t, "Bearer tok", "old")
		live := "old"
		at := func(id string) m { return m{"id": id, "state": "ready", "deploy_ssl_url": p.srv.URL + "/at/" + id} }
		p.on("GET /sites/shop", func(*http.Request, m) (int, any) { return 200, m{"id": "s1", "published_deploy": at(live)} })
		p.on("GET /sites/shop/deploys/{id}", func(r *http.Request, _ m) (int, any) { return 200, at(r.PathValue("id")) })
		p.on("POST /sites/shop/deploys/{id}/restore", func(r *http.Request, _ m) (int, any) {
			live = r.PathValue("id")
			p.weights = map[string]float64{live: 100}
			return 201, at(live)
		})
		p.mux.HandleFunc("/at/{v}/", func(w http.ResponseWriter, r *http.Request) { p.app(w, r.PathValue("v")) })
		n, err := NewNetlify("tok", "shop", version)
		if err != nil {
			t.Fatal(err)
		}
		n.API.base = p.srv.URL
		return p, n, ""
	})
}

func TestREQ_FIX011_Render(t *testing.T) {
	both(t, func(t *testing.T, version string) (*platform, Target, string) {
		p := newPlatform(t, "Bearer tok", "old")
		type dep struct {
			id, commit, status string
			left               int
		}
		list := []*dep{{id: "dep-1", commit: "old", status: "live"}}
		show := func(d *dep) m { return m{"id": d.id, "status": d.status, "commit": m{"id": d.commit}} }
		add := func(commit string) *dep {
			d := &dep{id: fmt.Sprint("dep-", len(list)+1), commit: commit, status: "build_in_progress", left: 2}
			list = append(list, d)
			return d
		}
		step := func() {
			for _, d := range list {
				if d.left > 0 {
					if d.left--; d.left == 0 {
						for _, o := range list {
							if o.status == "live" {
								o.status = "deactivated"
							}
						}
						d.status = "live"
						p.weights = map[string]float64{d.commit: 100}
					}
				}
			}
		}
		p.on("GET /services/srv-1/deploys", func(*http.Request, m) (int, any) {
			var out []m
			for _, d := range slices.Backward(list) {
				out = append(out, m{"deploy": show(d), "cursor": d.id})
			}
			return 200, out
		})
		p.on("GET /services/srv-1/deploys/{id}", func(r *http.Request, _ m) (int, any) {
			step()
			for _, d := range list {
				if d.id == r.PathValue("id") {
					return 200, show(d)
				}
			}
			return 404, m{"message": "not found"}
		})
		p.on("POST /services/srv-1/deploys", func(_ *http.Request, in m) (int, any) { return 201, show(add(in["commitId"].(string))) })
		p.on("POST /services/srv-1/rollback", func(_ *http.Request, in m) (int, any) {
			for _, d := range list {
				if d.id == in["deployId"] {
					return 201, show(add(d.commit))
				}
			}
			return 404, m{"message": "deploy not found"}
		})
		p.mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
			p.mu.Lock()
			live := slices.Collect(maps.Keys(p.weights))[0]
			p.mu.Unlock()
			p.app(w, live)
		})
		r, err := NewRender("tok", "srv-1", version, "", p.srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		r.API.base = p.srv.URL
		return p, r, ""
	})
}

func TestREQ_FIX011_Heroku(t *testing.T) {
	both(t, func(t *testing.T, version string) (*platform, Target, string) {
		p := newPlatform(t, "Bearer tok", "old")
		type rel struct{ slug string }
		list := []rel{{"older"}, {"old"}}
		show := func(i int) m {
			return m{"id": fmt.Sprint("r", i+1), "version": i + 1, "current": i == len(list)-1, "status": "succeeded", "slug": m{"id": list[i].slug}}
		}
		check := func(fn func(*http.Request, m) (int, any)) func(*http.Request, m) (int, any) {
			return func(r *http.Request, in m) (int, any) {
				if r.Header.Get("Accept") != "application/vnd.heroku+json; version=3" {
					return 406, m{"id": "not_acceptable", "message": "name the version"}
				}
				return fn(r, in)
			}
		}
		p.on("GET /apps/shop", check(func(*http.Request, m) (int, any) { return 200, m{"name": "shop", "web_url": p.srv.URL + "/"} }))
		p.on("GET /apps/shop/releases", check(func(r *http.Request, _ m) (int, any) {
			var out []m
			for i := range slices.Backward(list) {
				out = append(out, show(i))
			}
			return 206, out
		}))
		p.on("GET /apps/shop/releases/{id}", check(func(r *http.Request, _ m) (int, any) {
			i, _ := strconv.Atoi(strings.TrimPrefix(r.PathValue("id"), "r"))
			return 200, show(i - 1)
		}))
		p.on("GET /apps/shop/dynos", check(func(*http.Request, m) (int, any) {
			return 200, []m{{"name": "web.1", "type": "web", "state": "up", "release": m{"version": len(list)}}}
		}))
		p.on("POST /apps/shop/releases", check(func(_ *http.Request, in m) (int, any) {
			slug, _ := in["slug"].(string)
			if id, ok := in["release"].(string); ok {
				i, _ := strconv.Atoi(strings.TrimPrefix(id, "r"))
				slug = list[i-1].slug
			}
			list = append(list, rel{slug})
			p.weights = map[string]float64{slug: 100}
			return 201, show(len(list) - 1)
		}))
		p.mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
			p.mu.Lock()
			live := list[len(list)-1].slug
			p.mu.Unlock()
			p.app(w, live)
		})
		h, err := NewHeroku("tok", "shop", version, "", "")
		if err != nil {
			t.Fatal(err)
		}
		h.API.base = p.srv.URL
		return p, h, ""
	})
}

// The example from the AWS documentation for Signature Version 4.
func TestSignAWS(t *testing.T) {
	r, _ := http.NewRequest(http.MethodGet, "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08", nil)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	now := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	signAWS(r, nil, AWSKeys{ID: "AKIDEXAMPLE", Secret: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}, "us-east-1", "iam", now)
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
	if got := r.Header.Get("Authorization"); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestPlatformErrorsHideTheToken(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(403)
		_, _ = io.WriteString(w, `{"errors":[{"message":"no permission"}]}`)
	}))
	c, _ := NewCloudflare("tok-very-secret", "a", "b", "c", "")
	c.API.base = s.URL
	_, _, err := c.Versions(context.Background())
	if err == nil || !strings.Contains(err.Error(), "does not accept the token") || !strings.Contains(err.Error(), "no permission") {
		t.Fatal(err)
	}
	s.Close()
	c.API.base = "http://127.0.0.1:1"
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, _, err = c.Versions(ctx); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatal(err)
	}
	if _, err := NewCloudflare("", "a", "b", "c", ""); err == nil {
		t.Fatal("no token was accepted")
	}
}

func TestPrometheus(t *testing.T) {
	body := ""
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("query") != "errors" || r.URL.Path != "/api/v1/query" || r.Header.Get("X-Scope-Orgid") != "7" {
			t.Errorf("%s %v", r.URL.Path, r.Form)
		}
		_, _ = io.WriteString(w, body)
	}))
	defer s.Close()
	p := Prometheus{URL: s.URL, Query: "errors", Max: 0.05, Header: http.Header{"X-Scope-Orgid": {"7"}}}
	for in, want := range map[string]string{
		`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"0.01"]},{"metric":{},"value":[1,"0.2"]}]}}`: "the value is 0.2, the limit is 0.05",
		`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"0.05"]}]}}`:                                 "",
		`{"status":"success","data":{"resultType":"vector","result":[]}}`:                                                                 "",
		`{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"NaN"]}]}}`:                                  "",
		`{"status":"success","data":{"resultType":"scalar","result":[1,"3"]}}`:                                                            "the value is 3, the limit is 0.05",
		`{"status":"error","error":"parse error"}`:                                                                                        "refuses the query: parse error",
		`{"status":"success","data":{"resultType":"matrix","result":[]}}`:                                                                 "not a range",
	} {
		body = in
		got := ""
		if err := p.Check(context.Background()); err != nil {
			got = err.Error()
		}
		if want == "" && got != "" || !strings.Contains(got, want) {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
}
