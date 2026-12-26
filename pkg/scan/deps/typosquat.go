// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package deps

import (
	"regexp"
	"strings"
)

// popular lists widely used package names. A dependency whose name is one
// edit away from one of these (or equal after removing separators) and is
// not itself on the list may be a typosquat.
var popular = map[Ecosystem][]string{
	NPM: strings.Fields(`react react-dom vue angular svelte next nuxt express koa fastify hapi axios lodash underscore
		moment dayjs date-fns chalk commander yargs inquirer debug dotenv cross-env uuid nanoid jsonwebtoken bcrypt bcryptjs
		mongoose mongodb mysql mysql2 pg sequelize prisma typeorm knex redis ioredis socket.io ws cors helmet morgan
		body-parser cookie-parser multer nodemailer passport webpack vite rollup esbuild babel-core typescript eslint
		prettier jest mocha chai sinon cypress playwright puppeteer electron jquery bootstrap tailwindcss postcss sass
		node-fetch cheerio request colors rimraf mkdirp glob minimist semver async bluebird rxjs zod yup joi ajv
		classnames styled-components redux react-redux react-router react-router-dom graphql apollo-server openai
		langchain stripe twilio aws-sdk firebase supabase discord.js sharp jimp qs formidable ejs pug handlebars
		nodemon concurrently husky lint-staged winston pino js-yaml xml2js marked highlight.js chart.js d3 three
		socket.io-client event-stream coffee-script electron-builder pm2 serve http-server`),
	PyPI: strings.Fields(`requests urllib3 numpy pandas scipy matplotlib seaborn scikit-learn tensorflow torch keras
		flask django fastapi uvicorn gunicorn starlette pydantic sqlalchemy alembic psycopg2 psycopg2-binary pymysql
		redis celery boto3 botocore awscli pyyaml jinja2 markupsafe click rich typer pytest tox black flake8 mypy
		isort pylint setuptools wheel pip six certifi idna charset-normalizer chardet cryptography pyjwt bcrypt
		paramiko pillow opencv-python beautifulsoup4 lxml selenium scrapy httpx aiohttp openai anthropic langchain
		transformers datasets huggingface-hub tqdm python-dateutil pytz simplejson ujson orjson colorama termcolor
		docker kubernetes google-cloud-storage protobuf grpcio pymongo elasticsearch stripe twilio sentry-sdk
		python-dotenv attrs packaging virtualenv poetry jupyter ipython notebook networkx sympy nltk spacy xgboost
		lightgbm openpyxl xlrd python-multipart passlib itsdangerous werkzeug gevent eventlet`),
	Crates: strings.Fields(`serde serde_json serde_derive serde_yaml tokio tokio-util futures hyper reqwest actix-web actix-rt axum tower
		tower-http rocket warp clap structopt anyhow thiserror tracing tracing-subscriber env_logger chrono time uuid rand rand_core
		regex lazy_static once_cell itertools rayon crossbeam parking_lot bytes bitflags syn quote proc-macro2 libc nix winapi
		windows-sys sqlx diesel rusqlite redis mongodb openssl rustls native-tls sha2 digest hmac base64 image tonic prost
		bincode toml smallvec hashbrown indexmap ahash dashmap memchr num-traits num_cpus tempfile walkdir url percent-encoding
		mime http bindgen criterion crossterm ratatui wasm-bindgen web-sys js-sys bevy tauri egui nalgebra ndarray polars`),
	RubyGems: strings.Fields(`rails rack rake bundler sinatra puma unicorn sidekiq resque redis pg mysql2 sqlite3 activerecord activesupport
		actionpack activemodel actionview activejob nokogiri rspec rspec-core rspec-rails minitest capybara factory_bot faker devise
		omniauth pundit cancancan kaminari will_paginate carrierwave paperclip shrine jwt bcrypt faraday httparty rest-client
		typhoeus json oj multi_json builder thor pry byebug rubocop simplecov webmock vcr dotenv figaro aws-sdk aws-sdk-s3 fog
		stripe twilio-ruby slack-ruby-client grape graphql jbuilder haml slim sass coffee-rails uglifier turbolinks webpacker
		bootsnap listen spring i18n tzinfo concurrent-ruby addressable public_suffix mail premailer jekyll kramdown rouge redcarpet`),
	Packagist: strings.Fields(`laravel/framework laravel/laravel laravel/tinker laravel/sanctum symfony/symfony symfony/console symfony/http-foundation
		symfony/http-kernel symfony/yaml symfony/process symfony/finder guzzlehttp/guzzle guzzlehttp/psr7 monolog/monolog phpunit/phpunit
		doctrine/orm doctrine/dbal twig/twig phpmailer/phpmailer nesbot/carbon ramsey/uuid firebase/php-jwt league/flysystem
		league/oauth2-server league/oauth2-client predis/predis vlucas/phpdotenv fakerphp/faker mockery/mockery psr/log psr/container
		slim/slim cakephp/cakephp codeigniter4/framework yiisoft/yii2 drupal/core stripe/stripe-php aws/aws-sdk-php intervention/image
		dompdf/dompdf phpoffice/phpspreadsheet squizlabs/php_codesniffer phpstan/phpstan friendsofphp/php-cs-fixer`),
	NuGet: strings.Fields(`Newtonsoft.Json System.Text.Json Serilog NLog log4net AutoMapper Dapper MediatR FluentValidation Polly xunit NUnit Moq
		RestSharp Swashbuckle.AspNetCore EntityFramework Microsoft.EntityFrameworkCore Microsoft.EntityFrameworkCore.SqlServer
		Microsoft.Extensions.Logging Microsoft.Extensions.DependencyInjection Npgsql MySql.Data MongoDB.Driver StackExchange.Redis
		RabbitMQ.Client Confluent.Kafka Hangfire Quartz IdentityModel IdentityServer4 BouncyCastle.Cryptography CsvHelper EPPlus
		HtmlAgilityPack AngleSharp ImageSharp Azure.Storage.Blobs Azure.Identity AWSSDK.S3 AWSSDK.Core Grpc.Net.Client Google.Protobuf
		FluentAssertions BenchmarkDotNet Humanizer Bogus Selenium.WebDriver Stripe.net Twilio SendGrid`),
	Maven: strings.Fields(`org.springframework:spring-core org.springframework:spring-web org.springframework.boot:spring-boot-starter-web
		org.springframework.boot:spring-boot-starter com.fasterxml.jackson.core:jackson-databind com.fasterxml.jackson.core:jackson-core
		com.google.guava:guava com.google.code.gson:gson org.apache.commons:commons-lang3 org.apache.commons:commons-text commons-io:commons-io
		org.apache.logging.log4j:log4j-core org.apache.logging.log4j:log4j-api org.slf4j:slf4j-api ch.qos.logback:logback-classic
		org.apache.httpcomponents:httpclient com.squareup.okhttp3:okhttp com.squareup.retrofit2:retrofit junit:junit org.mockito:mockito-core
		org.projectlombok:lombok org.hibernate:hibernate-core mysql:mysql-connector-java org.postgresql:postgresql io.netty:netty-all
		org.yaml:snakeyaml org.jsoup:jsoup org.apache.kafka:kafka-clients org.jetbrains.kotlin:kotlin-stdlib io.jsonwebtoken:jjwt`),
	Go: strings.Fields(`github.com/gin-gonic/gin github.com/gorilla/mux github.com/gorilla/websocket github.com/labstack/echo github.com/gofiber/fiber
		github.com/spf13/cobra github.com/spf13/viper github.com/sirupsen/logrus go.uber.org/zap github.com/rs/zerolog github.com/stretchr/testify
		github.com/golang-jwt/jwt github.com/google/uuid github.com/pkg/errors github.com/lib/pq github.com/jackc/pgx github.com/go-sql-driver/mysql
		github.com/redis/go-redis github.com/go-redis/redis gorm.io/gorm github.com/jmoiron/sqlx github.com/aws/aws-sdk-go
		github.com/prometheus/client_golang google.golang.org/grpc google.golang.org/protobuf github.com/golang/protobuf github.com/hashicorp/consul
		github.com/hashicorp/vault k8s.io/client-go k8s.io/apimachinery github.com/docker/docker github.com/boltdb/bolt github.com/shopspring/decimal
		github.com/fatih/color github.com/urfave/cli github.com/go-chi/chi github.com/mitchellh/mapstructure gopkg.in/yaml.v3`),
}

// legitNear are established packages that happen to sit one edit away from
// a popular name.
var legitNear = map[string]bool{
	"color": true, "react-dnd": true, "scapy": true, "server": true, "jinja": true, "request-promise": true, "chalk-template": true,
	"pymysql": true, "mysqlclient": true, "requests-toolbelt": true, "redux-thunk": true, "pandas-stubs": true, "colorette": true,
	"cookies": true, "expresso": true, "uglify-js": true, "jsdom": true, "commonmark": true, "dateutil": true, "black-box": true,
	"preact": true, "nest": true, "vuex": true, "pgx": true,
}

var popularSet = func() map[Ecosystem]map[string]bool {
	m := map[Ecosystem]map[string]bool{}
	for eco, names := range popular {
		m[eco] = map[string]bool{}
		for _, n := range names {
			m[eco][strings.ToLower(n)] = true
		}
	}
	return m
}()

var goMajorSuffix = regexp.MustCompile(`(?:/v|\.v)\d+$`)

// LookAlike returns the popular package a name imitates, if any.
func LookAlike(eco Ecosystem, name string) (string, bool) {
	set := popularSet[eco]
	if set == nil {
		return "", false
	}
	n := strings.ToLower(name)
	switch eco {
	case PyPI:
		n = normalizePyPI(n)
	case Go:
		n = goMajorSuffix.ReplaceAllString(n, "") // example.com/mod/v2
	}
	if set[n] || legitNear[n] {
		return "", false
	}
	// Scoped npm packages (@org/name) are owned namespaces.
	if strings.HasPrefix(n, "@") {
		return "", false
	}
	strip := func(s string) string { return strings.NewReplacer("-", "", "_", "", ".", "").Replace(s) }
	for _, p := range popular[eco] {
		lp := strings.ToLower(p)
		if eco == Go {
			lp = goMajorSuffix.ReplaceAllString(lp, "")
			if lp == n {
				return "", false // another major version of the same module
			}
		}
		if eco == PyPI {
			lp = normalizePyPI(lp)
		}
		if strip(lp) == strip(n) {
			return p, true
		}
		if len(lp) >= 5 && len(n) >= 5 && damerau(lp, n) == 1 {
			return p, true
		}
	}
	return "", false
}

// damerau is the optimal string alignment distance (adjacent swaps count
// as one edit).
func damerau(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	if abs(len(ra)-len(rb)) > 1 {
		return 2
	}
	d := make([][]int, len(ra)+1)
	for i := range d {
		d[i] = make([]int, len(rb)+1)
		d[i][0] = i
	}
	for j := 0; j <= len(rb); j++ {
		d[0][j] = j
	}
	for i := 1; i <= len(ra); i++ {
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[len(ra)][len(rb)]
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// knownInstallScripts are widely used packages whose install step builds or
// downloads a native binary. They are not reported.
var knownInstallScripts = map[string]bool{
	"esbuild": true, "sharp": true, "bcrypt": true, "node-sass": true, "puppeteer": true, "core-js": true, "husky": true,
	"fsevents": true, "protobufjs": true, "@swc/core": true, "canvas": true, "sqlite3": true, "better-sqlite3": true,
	"electron": true, "cypress": true, "playwright": true, "playwright-core": true, "nodemon": true, "es5-ext": true,
	"@parcel/watcher": true, "msgpackr-extract": true, "deasync": true, "re2": true, "argon2": true, "node-gyp": true,
	"bufferutil": true, "utf-8-validate": true, "@prisma/client": true, "prisma": true, "@prisma/engines": true,
	"lefthook": true, "@biomejs/biome": true, "turbo": true, "nx": true, "spawn-sync": true, "styled-components": true,
	"ssh2": true, "cpu-features": true, "unrs-resolver": true, "@tailwindcss/oxide": true, "@sentry/cli": true,
}

// UnusualInstallScript reports an npm package that runs code at install
// time and is not a well-known native module.
func UnusualInstallScript(p Package) bool {
	return p.Ecosystem == NPM && p.InstallScript && !knownInstallScripts[p.Name]
}
