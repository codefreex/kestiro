// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package cli

import (
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/codefreex/kestiro/pkg/core"
)

func rolloutKubernetes(app *App) *cobra.Command {
	var f rolloutFlags
	var image, ns, kctx, ctr, port string
	cmd := &cobra.Command{
		Use:   "kubernetes <deployment>",
		Short: "Put a new image of a Kubernetes deployment live",
		Long: `Put a new image of a Kubernetes deployment live, using kubectl and its access.

Kestiro starts a few pods with the new image next to the ones that run, under
the name of the deployment with "-kestiro-new" at the end. The services send
them traffic by the number of pods, so with 3 pods the smallest step is 25%.
Only at the last step does the deployment itself get the new image. Until then
it is not touched, and going back only removes the extra pods.

Requests go to one pod of each version over a kubectl connection. The path and
the port come from the readiness check of the container unless you name them.`,
		Example: `  kestiro rollout kubernetes shop --namespace prod --image registry.example.com/shop:1.5`,
	}
	fl := cmd.Flags()
	fl.StringVar(&image, "image", "", "the new image")
	fl.StringVarP(&ns, "namespace", "n", "default", "namespace of the deployment")
	fl.StringVar(&kctx, "context", "", "kubectl context (default: the one in use)")
	fl.StringVar(&ctr, "container", "", "container to change, when there is more than one")
	fl.StringVar(&port, "port", "", "port of the container for the requests")
	f.add(cmd, true, time.Minute, 3*time.Minute)
	return rolloutFor(app, cmd, &f, "kubernetes", "deployment", []string{"image"}, func() rolloutSpec {
		return rolloutSpec{"image": image, "namespace": ns, "context": kctx, "container": ctr, "port": port}
	})
}

func rolloutServers(app *App) *cobra.Command {
	var f rolloutFlags
	var servers []string
	var folder, from, release, restart, check, addr string
	cmd := &cobra.Command{
		Use:   "servers",
		Short: "Put a new release on your own servers, a part of them at a time",
		Long: `Put a new release on your own servers. Kestiro copies it to every server, then
switches the first ones over, watches them, and goes on to the rest.

Each server needs a folder with this layout, which many deploy tools use too:

  /srv/shop/releases/<name>/     one folder for each release
  /srv/shop/current              a link to the release that is live

The switch is a change of the link in one step, followed by your restart
command. Kestiro uses the ssh program with your own keys and settings, and
needs no password. The servers run Linux or macOS. The name "local" means this machine.

The steps are rounded to whole servers. With one server there is one step.`,
		Example: `  kestiro rollout servers --server deploy@web1 --server deploy@web2 --server deploy@web3 --folder /srv/shop --from ./dist --restart "sudo systemctl restart shop" --url http://{host}:8080 --path /health`,
	}
	fl := cmd.Flags()
	fl.StringSliceVar(&servers, "server", nil, "server as ssh knows it, for example deploy@web1 or web1:2222 (repeat for more)")
	fl.StringVar(&folder, "folder", "", "folder of the app on the servers")
	fl.StringVar(&from, "from", "", "folder or .tar.gz file with the new release")
	fl.StringVar(&release, "release", "", "name of the new release (default: the time)")
	fl.StringVar(&restart, "restart", "", "command that makes the app use the new release")
	fl.StringVar(&check, "check", "", "command that must succeed on each changed server")
	fl.StringVar(&addr, "url", "", "address of the app on one server, with {host}")
	f.add(cmd, true, time.Minute, 2*time.Minute)
	rolloutFor(app, cmd, &f, "servers", "", []string{"server", "folder", "from"}, func() rolloutSpec {
		return rolloutSpec{"server": strings.Join(servers, ","), "folder": folder, "from": from, "release": release, "restart": restart, "check": check, "url": addr}
	})
	run := cmd.RunE
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if addr != "" {
			if err := webAddress("--url", addr); err != nil {
				return err
			}
			if len(servers) > 1 && !strings.Contains(addr, "{host}") {
				return core.Usage("--url needs {host} where the name of the server goes, for example http://{host}:8080")
			}
		}
		return run(cmd, args)
	}
	return cmd
}

func siteFlag(cmd *cobra.Command, f *rolloutFlags) {
	cmd.Flags().StringVar(&f.site, "site", "", "address of the live site, for example https://example.com")
}

// orEnv takes the value of a flag, or else of an environment variable.
func orEnv(v, name string) string {
	if v == "" {
		return os.Getenv(name)
	}
	return v
}

func rolloutVercel(app *App) *cobra.Command {
	var f rolloutFlags
	var team, dep string
	cmd := &cobra.Command{
		Use:   "vercel <project>",
		Short: "Put a Vercel deployment live",
		Long: `Put a finished Vercel deployment live. Kestiro first tries it on its own
address. When the project has rolling releases on, it goes through the stages
that are set there; add --site so that both versions can be compared at each
stage. Otherwise all traffic moves at once. Going back uses Vercel's instant
rollback, after which new deployments no longer go live by themselves until you
turn that on again in Vercel.

The token comes from VERCEL_TOKEN. For protected deployments, also set
VERCEL_AUTOMATION_BYPASS_SECRET.`,
		Example: `  kestiro rollout vercel shop --deployment shop-git-main-acme.vercel.app --site https://shop.example.com --path /`,
	}
	cmd.Flags().StringVar(&team, "team", "", "id of the team, when the project belongs to one (default: VERCEL_ORG_ID)")
	cmd.Flags().StringVar(&dep, "deployment", "", "id or address of the deployment")
	siteFlag(cmd, &f)
	f.add(cmd, false, time.Minute, 5*time.Minute)
	return rolloutFor(app, cmd, &f, "vercel", "project", []string{"deployment"}, func() rolloutSpec {
		return rolloutSpec{"team": orEnv(team, "VERCEL_ORG_ID"), "deployment": dep}
	})
}

func rolloutNetlify(app *App) *cobra.Command {
	var f rolloutFlags
	var dep string
	cmd := &cobra.Command{
		Use:   "netlify <site>",
		Short: "Publish a Netlify deploy",
		Long: `Publish a finished Netlify deploy, for example a preview or a draft. Kestiro
first tries it on its own address and compares it with the published one. Then
all traffic moves at once, and Kestiro keeps watching. Going back publishes the
deploy from before.

The token comes from NETLIFY_AUTH_TOKEN.`,
		Example: `  kestiro rollout netlify shop.netlify.app --deploy 65f0c2d9a1b2c3d4e5f60718`,
	}
	cmd.Flags().StringVar(&dep, "deploy", "", "id of the deploy")
	f.add(cmd, false, time.Minute, 5*time.Minute)
	return rolloutFor(app, cmd, &f, "netlify", "site-id", []string{"deploy"}, func() rolloutSpec { return rolloutSpec{"deploy": dep} })
}

func rolloutCloudflare(app *App) *cobra.Command {
	var f rolloutFlags
	var account, version string
	cmd := &cobra.Command{
		Use:   "cloudflare <worker>",
		Short: "Put a new version of a Cloudflare Worker live in steps",
		Long: `Move traffic to an uploaded version of a Cloudflare Worker in steps. Upload it
first with "wrangler versions upload", which shows its id. With --site Kestiro
sends requests to each version and compares them.

The token comes from CLOUDFLARE_API_TOKEN and needs the permission to edit
Workers scripts.`,
		Example: `  kestiro rollout cloudflare shop --version 095f00a7-23a7-43b7-a227-e4c97cab5f22 --site https://shop.example.com`,
	}
	cmd.Flags().StringVar(&account, "account", "", "id of the account (default: CLOUDFLARE_ACCOUNT_ID)")
	cmd.Flags().StringVar(&version, "version", "", "id of the new version")
	siteFlag(cmd, &f)
	f.add(cmd, true, time.Minute, 2*time.Minute)
	return rolloutFor(app, cmd, &f, "cloudflare", "script", []string{"account", "version"}, func() rolloutSpec {
		return rolloutSpec{"account": orEnv(account, "CLOUDFLARE_ACCOUNT_ID"), "version": version}
	})
}

func rolloutCloudRun(app *App) *cobra.Command {
	var f rolloutFlags
	var project, region, revision, image string
	cmd := &cobra.Command{
		Use:   "cloud-run <service>",
		Short: "Put a new revision of a Google Cloud Run service live in steps",
		Long: `Move traffic to a new revision of a Cloud Run service in steps. Name a revision
that is already there, or an image from which Kestiro makes one. The new
revision gets an address of its own and is tried there before anyone is sent
to it.

Kestiro uses the sign-in of gcloud, or a token in GOOGLE_OAUTH_ACCESS_TOKEN.`,
		Example: `  kestiro rollout cloud-run shop --project acme --region europe-west1 --image europe-docker.pkg.dev/acme/web/shop:1.5 --path /health`,
	}
	fl := cmd.Flags()
	fl.StringVar(&project, "project", "", "id of the project")
	fl.StringVar(&region, "region", "", "region of the service")
	fl.StringVar(&revision, "revision", "", "name of the new revision")
	fl.StringVar(&image, "image", "", "image to make a new revision from")
	f.add(cmd, true, time.Minute, 5*time.Minute)
	return rolloutFor(app, cmd, &f, "cloud-run", "service", []string{"project", "region"}, func() rolloutSpec {
		return rolloutSpec{"project": project, "region": region, "revision": revision, "image": image}
	})
}

func rolloutLambda(app *App) *cobra.Command {
	var f rolloutFlags
	var region, alias, version string
	cmd := &cobra.Command{
		Use:   "lambda <function>",
		Short: "Put a new version of an AWS Lambda function live in steps",
		Long: `Move the traffic of an alias to another published version of a Lambda function
in steps. Kestiro watches the errors that AWS counts for the new version. They
arrive about a minute late, so keep --hold at 2 minutes or more. With --site it
also sends requests to the address of the alias.

The keys come from AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and
AWS_SESSION_TOKEN.`,
		Example: `  kestiro rollout lambda shop --alias live --version 12 --region eu-central-1 --hold 3m`,
	}
	fl := cmd.Flags()
	fl.StringVar(&region, "region", "", "AWS region (default: AWS_REGION)")
	fl.StringVar(&alias, "alias", "", "alias that your callers use")
	fl.StringVar(&version, "version", "", "number of the new version")
	siteFlag(cmd, &f)
	f.add(cmd, true, 2*time.Minute, 2*time.Minute)
	return rolloutFor(app, cmd, &f, "lambda", "function", []string{"region", "alias", "version"}, func() rolloutSpec {
		return rolloutSpec{"region": orEnv(region, "AWS_REGION"), "alias": alias, "version": version}
	})
}

func rolloutRender(app *App) *cobra.Command {
	var f rolloutFlags
	var commit, image string
	cmd := &cobra.Command{
		Use:   "render <service>",
		Short: "Deploy a commit or image on Render and watch it",
		Long: `Deploy a commit or an image on Render. Render builds it and sends traffic to it
only after its own health check. Then Kestiro watches the live site and goes
back to the deploy from before when something is wrong.

The key comes from RENDER_API_KEY.`,
		Example: `  kestiro rollout render srv-cq1abc2def3 --commit 3f2a9c1 --site https://shop.onrender.com --path /health`,
	}
	cmd.Flags().StringVar(&commit, "commit", "", "commit to deploy")
	cmd.Flags().StringVar(&image, "image", "", "image to deploy, for services that run an image")
	siteFlag(cmd, &f)
	f.add(cmd, false, time.Minute, 20*time.Minute)
	return rolloutFor(app, cmd, &f, "render", "service", nil, func() rolloutSpec { return rolloutSpec{"commit": commit, "image": image} })
}

func rolloutHeroku(app *App) *cobra.Command {
	var f rolloutFlags
	var slug, image string
	cmd := &cobra.Command{
		Use:   "heroku <app>",
		Short: "Release a slug or image on Heroku and watch it",
		Long: `Release a finished slug or image on Heroku, for example the one that your
staging app runs. All traffic moves at once. Then Kestiro watches the app and
goes back to the release from before when a process crashes or the site fails.

The key comes from HEROKU_API_KEY.`,
		Example: `  kestiro rollout heroku shop --slug 01234567-89ab-cdef-0123-456789abcdef --path /health`,
	}
	cmd.Flags().StringVar(&slug, "slug", "", "id of the slug")
	cmd.Flags().StringVar(&image, "image", "", "id of the image, for apps that run images")
	siteFlag(cmd, &f)
	f.add(cmd, false, time.Minute, 10*time.Minute)
	return rolloutFor(app, cmd, &f, "heroku", "app", nil, func() rolloutSpec { return rolloutSpec{"slug": slug, "image": image} })
}
