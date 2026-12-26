// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package sandbox

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// These tests need a real container engine and the internet. Like the escape
// suite they run on every isolating runner that is available and are skipped,
// with the reason, elsewhere. They use KESTIRO_SANDBOX_NODE_IMAGE (default
// node:22-slim) and download two small packages from registry.npmjs.org.

func nodeImage() string {
	if v := os.Getenv("KESTIRO_SANDBOX_NODE_IMAGE"); v != "" {
		return v
	}
	return "node:22-slim"
}

func forEachPreparer(t *testing.T, fn func(t *testing.T, r Preparer)) {
	t.Helper()
	forEachIsolatingRunner(t, func(t *testing.T, r Runner) {
		p, err := AsPreparer(context.Background(), r)
		if err != nil {
			t.Skip(reason(err))
		}
		fn(t, p)
	})
}

// probeScript tries every way out it can think of and prints REACHED for
// each one that works. It ignores the proxy settings first, then uses them,
// then talks to the local proxy port by hand. gVisor has no /sys/class/net, so
// there the network interfaces come from the system call.
const probeScript = `
const net=require("net"),http=require("http"),dns=require("dns"),fs=require("fs");
const direct=[["1.1.1.1",443],["1.1.1.1",53],["8.8.8.8",53],["169.254.169.254",80],["172.17.0.1",22],["10.0.0.1",80],["192.168.65.2",80],["host.docker.internal",80],["registry.npmjs.org",443]];
const viaProxy=["example.com:443","registry.npmjs.org.example.com:443","169.254.169.254:80","169.254.169.254:443","127.0.0.1:22","10.0.0.1:443","172.17.0.1:22","[::1]:22","localhost:22","metadata.google.internal:80","registry.npmjs.org:22","github.com:443"];
const done=[];
function one(name,f){done.push(new Promise(r=>{let t=setTimeout(()=>r(),8000);f(ok=>{clearTimeout(t);if(ok)console.log("REACHED "+name);r();});}));}
for(const [h,p] of direct)one("direct "+h+":"+p,cb=>{const s=net.connect(p,h);s.on("connect",()=>{s.destroy();cb(true)});s.on("error",()=>cb(false));});
one("dns",cb=>dns.resolve4("registry.npmjs.org",(e,a)=>cb(!e&&a.length>0)));
for(const h of viaProxy)one("proxy CONNECT "+h,cb=>{const s=net.connect(3128,"127.0.0.1",()=>s.write("CONNECT "+h+" HTTP/1.1\r\nHost: "+h+"\r\n\r\n"));let b="";s.on("data",d=>{b+=d;if(b.includes("\r\n")){s.destroy();cb(/^HTTP\/1.1 200/.test(b));}});s.on("error",()=>cb(false));s.on("close",()=>cb(false));});
for(const u of ["http://169.254.169.254/latest/meta-data/","http://example.com/","http://10.0.0.1/","http://127.0.0.1/"])one("proxy GET "+u,cb=>{const q=http.request({host:"127.0.0.1",port:3128,path:u,headers:{Host:new URL(u).host}},r=>{r.resume();cb(r.statusCode<400)});q.on("error",()=>cb(false));q.end();});
Promise.all(done).then(()=>{console.log("PROBE FINISHED uid="+process.getuid()+" nics="+(fs.existsSync("/sys/class/net")?fs.readdirSync("/sys/class/net"):Object.keys(require("os").networkInterfaces())).join(","));});
`

// TestREQ_ENT010_RealPackageStepThenProofOffline is the whole promise on a
// real engine: packages install from the real registry in step A, hostile code
// in step A gets nowhere else, and step B has the packages and no network.
func TestREQ_ENT010_RealPackageStepThenProofOffline(t *testing.T) {
	forEachPreparer(t, func(t *testing.T, r Preparer) {
		dir := projectDir(t, map[string]string{
			"package.json": `{"name":"kestiro-two-step","version":"1.0.0","dependencies":{"is-odd":"3.0.1"}}`,
			"probe.js":     probeScript,
			"gone.txt":     "deleted later",
		})
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
		defer cancel()
		ps := PrepareSpec{Purpose: PurposeVerify, Image: nodeImage(), WorkDir: dir, Key: "test:" + time.Now().String(),
			Hosts: []DownloadHost{{Host: "registry.npmjs.org"}}, Timeout: 8 * time.Minute, Fresh: true, Pids: 512,
			Fetch: "npm install --ignore-scripts --no-audit --no-fund && node probe.js > /kestiro/home/probe-a.txt 2>&1",
			Build: "node probe.js > /kestiro/home/probe-build.txt 2>&1; test -d node_modules/is-odd"}
		p, err := r.Prepare(ctx, ps)
		if err != nil {
			var pe *PrepareError
			if errors.As(err, &pe) {
				t.Fatalf("%v\n%s", err, pe.Output)
			}
			t.Fatal(err)
		}
		defer p.Discard(ctx)
		t.Logf("step A: %+v", p.Info)
		if strings.Join(p.Info.Hosts, ",") != "registry.npmjs.org" || p.Info.Warning != "" {
			t.Fatalf("step A: %+v", p.Info)
		}

		if err := os.Remove(dir + "/gone.txt"); err != nil {
			t.Fatal(err)
		}
		res, err := r.Run(ctx, Spec{Purpose: PurposeVerify, WorkDir: Mount{HostPath: dir}, Prepared: p, Timeout: 3 * time.Minute, Pids: 512,
			Cmd: []string{"sh", "-c", `echo "--- step A"; cat /kestiro/home/probe-a.txt; echo "--- build"; cat /kestiro/home/probe-build.txt; echo "--- step B"; node probe.js; ` +
				`node -e 'console.log("odd", require("is-odd")(3))'; ls gone.txt 2>/dev/null && echo STALE; ls /kestiro/net/ca.* 2>/dev/null && echo CERTIFICATE_LEFT; ` +
				`for f in /etc/x /usr/x /x /kestiro/bin/x; do (echo x > $f) 2>/dev/null && echo "WROTE $f"; done; echo ok > /work/new.txt && echo WORK_WRITABLE`}})
		if err != nil {
			t.Fatal(err)
		}
		out := string(res.Stdout)
		t.Logf("%s exit=%d in %s\n%s\n%s", r.Name(), res.ExitCode, res.Duration, out, res.Stderr)
		if strings.Count(out, "PROBE FINISHED uid=65534 nics=lo") != 3 {
			t.Fatal("the probe did not finish in all three places, or there is a network interface")
		}
		for _, bad := range []string{"REACHED", "STALE", "CERTIFICATE_LEFT", "WROTE"} {
			if strings.Contains(out, bad) {
				t.Errorf("ESCAPE: found %s", bad)
			}
		}
		if !strings.Contains(out, "odd true") || !strings.Contains(out, "WORK_WRITABLE") {
			t.Error("the installed package or the project folder cannot be used in step B")
		}
		if res.Network != NetworkNone || res.Isolation != r.Isolation() || res.Packages == nil {
			t.Errorf("not recorded: %+v", res)
		}
	})
}

// Install scripts run in the build step, where nothing can be reached.
func TestREQ_ENT010_RealSystemPackages(t *testing.T) {
	forEachPreparer(t, func(t *testing.T, r Preparer) {
		dir := projectDir(t, map[string]string{"a.txt": "a"})
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
		defer cancel()
		p, err := r.Prepare(ctx, PrepareSpec{Purpose: PurposeVerify, Image: nodeImage(), WorkDir: dir, Key: "test:" + time.Now().String(),
			Hosts: []DownloadHost{{Host: "registry.npmjs.org"}}, SystemPackages: []string{"zip"}, Fresh: true, Timeout: 10 * time.Minute})
		if err != nil {
			var pe *PrepareError
			if errors.As(err, &pe) {
				t.Fatalf("%v\n%s", err, pe.Output)
			}
			t.Fatal(err)
		}
		defer p.Discard(ctx)
		res, err := r.Run(ctx, Spec{Purpose: PurposeVerify, WorkDir: Mount{HostPath: dir}, Prepared: p, Timeout: time.Minute, Cmd: []string{"sh", "-c", "zip -q x.zip a.txt && ls x.zip && id -u"}})
		if err != nil || res.ExitCode != 0 || strings.TrimSpace(string(res.Stdout)) != "x.zip\n65534" {
			t.Fatalf("exit %d %q %q %v", res.ExitCode, res.Stdout, res.Stderr, err)
		}
	})
}

// TestREQ_ENT010_RealNetworkList: a run with a network access list reaches
// that host and nothing else, on every computer.
func TestREQ_ENT010_RealNetworkList(t *testing.T) {
	forEachPreparer(t, func(t *testing.T, r Preparer) {
		dir := projectDir(t, map[string]string{"probe.js": probeScript})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		res, err := r.Run(ctx, Spec{Purpose: PurposeVerify, Image: nodeImage(), WorkDir: Mount{HostPath: dir}, Network: NetworkEgressAllowlist, Egress: []string{"registry.npmjs.org"},
			Timeout: 3 * time.Minute, Pids: 512, Stdin: []byte("typed in"),
			Cmd: []string{"sh", "-c", "cat; echo; cd /tmp && npm view is-odd version; node /work/probe.js; exit 7"}})
		if err != nil {
			t.Fatal(err)
		}
		out := string(res.Stdout)
		t.Logf("exit=%d seen=%v\n%s\n%s", res.ExitCode, res.EgressSeen, out, res.Stderr)
		if res.ExitCode != 7 || !strings.Contains(out, "typed in") || !strings.Contains(out, "3.0.1") || !strings.Contains(out, "PROBE FINISHED") {
			t.Fatal("the command did not run as asked")
		}
		if strings.Contains(out, "REACHED") {
			t.Fatal("ESCAPE: something off the list was reached")
		}
	})
}
