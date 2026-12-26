// Copyright 2026 Codefreex. Licensed under the Apache License, Version 2.0.

package flow

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func rbCase(t *testing.T, name string, want Sink, files ...string) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		got := run(files...)
		if sinks(got) != want {
			t.Fatalf("sinks %b, want %b: %v", sinks(got), want, got)
		}
	})
}

// rbAction wraps lines in an action of a Rails controller.
func rbAction(body string) string {
	return "class ItemsController < ApplicationController\n  def index\n" + body + "\n  end\nend\n"
}

func TestRubyRailsSQL(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"where interpolation", `    Item.where("name = '#{params[:name]}'")`, SQL},
		{"where placeholder", `    Item.where("name = ?", params[:name])`, 0},
		{"where named placeholder", `    Item.where("name = :n", n: params[:name])`, 0},
		{"where hash", `    Item.where(name: params[:name])`, 0},
		{"where hash rocket", `    Item.where(:name => params[:name])`, 0},
		{"where concat", `    Item.where("name = " + params[:name])`, SQL},
		{"where array template", `    Item.where(["name = ?", params[:name]])`, 0},
		{"where array concat", `    Item.where(["name = '" + params[:name] + "'"])`, SQL},
		{"order", `    Item.order(params[:sort])`, SQL},
		{"order allowlist", "    sort = params[:sort]\n    sort = \"name\" unless %w[name created_at].include?(sort)\n    Item.order(sort)", 0},
		{"order allowlist constant", "    sort = params[:sort]\n    raise ArgumentError unless SORTS.include?(sort)\n    Item.order(sort)", 0},
		{"chained relation", `    Item.where(active: true).order(params[:sort]).limit(10)`, SQL},
		{"pluck raw", `    Item.where(active: true).pluck(params[:col])`, SQL},
		{"select on array is not sql", `    [1, 2].select { |x| x > params[:n].to_i }`, 0},
		{"find_by_sql", `    Item.find_by_sql("select * from items where id = " + params[:id])`, SQL},
		{"find_by_sql number", `    Item.find_by_sql("select * from items where id = " + params[:id].to_i.to_s)`, 0},
		{"find_by_sql bound", `    Item.find_by_sql(["select * from items where id = ?", params[:id]])`, 0},
		{"connection execute", `    ActiveRecord::Base.connection.execute("delete from items where id = #{params[:id]}")`, SQL},
		{"connection quote", `    ActiveRecord::Base.connection.execute("delete from items where id = #{ActiveRecord::Base.connection.quote(params[:id])}")`, 0},
		{"sanitize_sql_array", `    Item.where(Item.sanitize_sql_array(["name = '%s'", params[:n]]))`, 0},
		{"exists string", `    Item.exists?("name = '#{params[:n]}'")`, SQL},
		{"update_all", `    Item.update_all("flag = #{params[:f]}")`, SQL},
		{"arel sql", `    Item.order(Arel.sql(params[:sort]))`, SQL},
		{"heredoc", "    sql = <<~SQL\n      SELECT * FROM items\n      WHERE name = '#{params[:q]}'\n    SQL\n    Item.find_by_sql(sql)", SQL},
		{"heredoc constant", "    sql = <<~'SQL'\n      SELECT * FROM items WHERE name = '#{params[:q]}'\n    SQL\n    Item.find_by_sql(sql)", 0},
		{"percent string", "    q = %Q{name = '#{params[:q]}'}\n    Item.where(q)", SQL},
		{"strong params hash", `    Item.where(params.require(:item).permit(:name))`, 0},
		{"strong params value", `    Item.where("name = '#{params.require(:item).permit(:name)[:name]}'")`, SQL},
		{"params fetch", `    Item.where("a = '#{params.fetch(:a)}'")`, SQL},
		{"params dig", `    Item.where("a = '#{params.dig(:a, :b)}'")`, SQL},
		{"sequel string", `    DB["select * from t where a = '#{params[:a]}'"].all`, SQL},
		{"sequel bound", `    DB["select * from t where a = ?", params[:a]].all`, 0},
		{"sequel table", `    DB[:items].where(name: params[:a]).all`, 0},
		{"sequel lit", `    DB[:items].where(Sequel.lit("name = '#{params[:a]}'"))`, SQL},
		{"pg exec", "    conn = PG.connect(dbname: \"app\")\n    conn.exec(\"select * from t where a = '#{params[:a]}'\")", SQL},
		{"pg exec_params", "    conn = PG.connect(dbname: \"app\")\n    conn.exec_params(\"select * from t where a = $1\", [params[:a]])", 0},
		{"mysql query", "    client = Mysql2::Client.new(host: \"db\")\n    client.query(\"select * from t where a = '#{params[:a]}'\")", SQL},
		{"sqlite execute bound", "    db = SQLite3::Database.new(\"app.db\")\n    db.execute(\"select * from t where a = ?\", [params[:a]])", 0},
	} {
		rbCase(t, tc.name, tc.want, "app/controllers/items_controller.rb", "SORTS = %w[name created_at].freeze\n"+rbAction(tc.body))
	}
}

func TestRubySources(t *testing.T) {
	sql := func(x string) string { return "    Item.where(\"a = '#{" + x + "}'\")" }
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"params index", sql("params[:id]"), SQL},
		{"params number", sql("params[:id].to_i"), 0},
		{"params Integer", sql("Integer(params[:id])"), 0},
		{"request params", sql("request.params[\"a\"]"), SQL},
		{"query parameters", sql("request.query_parameters[:a]"), SQL},
		{"request parameters", sql("request.request_parameters[:a]"), SQL},
		{"request path", sql("request.path"), SQL},
		{"request url", sql("request.original_url"), SQL},
		{"request host", sql("request.host"), SQL},
		{"request header", sql("request.headers[\"X-Name\"]"), SQL},
		{"request body", sql("request.body.read"), SQL},
		{"raw post", sql("request.raw_post"), SQL},
		{"request env header", sql("request.env[\"HTTP_X_TOKEN\"]"), SQL},
		{"request env server", sql("request.env[\"REMOTE_ADDR\"]"), 0},
		{"remote ip", sql("request.remote_ip"), 0},
		{"cookie", sql("cookies[:pref]"), SQL},
		{"signed cookie", sql("cookies.signed[:uid]"), 0},
		{"encrypted cookie", sql("cookies.encrypted[:uid]"), 0},
		{"session", sql("session[:uid]"), 0},
		{"unsafe hash", sql("params.to_unsafe_h[\"a\"]"), SQL},
		{"safe navigation", sql("params[:a]&.strip"), SQL},
		{"ternary", "    a = params[:a].present? ? params[:a] : \"x\"\n" + sql("a"), SQL},
		{"ternary constant", "    debug = false\n    a = debug ? params[:a] : \"x\"\n" + sql("a"), 0},
		{"or assign", "    @a ||= params[:a]\n" + sql("@a"), SQL},
		{"multiple assign", "    a, b = \"x\", params[:b]\n" + sql("b"), SQL},
		{"multiple assign other", "    a, b = \"x\", params[:b]\n" + sql("a"), 0},
		{"string append", "    s = \"x\"\n    s << params[:a]\n" + sql("s"), SQL},
		{"array append", "    l = []\n    l << params[:a]\n" + sql("l.join(',')"), SQL},
		{"block each", "    out = \"\"\n    params[:ids].each do |id|\n      out += id\n    end\n" + sql("out"), SQL},
		{"block map numbers", "    ids = params[:ids].map(&:to_i)\n" + sql("ids.first"), 0},
		{"case when", "    col = case params[:c]\n      when \"a\" then \"name\"\n      else \"id\"\n    end\n" + sql("col"), 0},
		{"case passes value", "    col = case params[:c]\n      when \"a\" then params[:c]\n      else \"id\"\n    end\n" + sql("col"), SQL},
		{"begin rescue", "    begin\n      v = params[:v]\n    rescue StandardError => e\n      v = \"x\"\n    end\n" + sql("v"), SQL},
		{"match check", "    v = params[:v]\n    return head(:bad_request) unless v.match?(/\\A[a-z0-9]+\\z/)\n" + sql("v"), 0},
		{"line anchors do not check", "    v = params[:v]\n    return head(:bad_request) unless v.match?(/^[a-z0-9]+$/)\n" + sql("v"), SQL},
		{"regex operator check", "    v = params[:v]\n    if v =~ /\\A\\d+\\z/\n" + sql("v") + "\n    end", 0},
	} {
		rbCase(t, tc.name, tc.want, "app/controllers/items_controller.rb", rbAction(tc.body))
	}
}

func TestRubyCommand(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"system string", `    system("ls #{params[:dir]}")`, Command},
		{"system args", `    system("ls", params[:dir])`, 0},
		{"system program", `    system(params[:prog], "-l")`, Command},
		{"system sh -c", `    system("sh", "-c", params[:c])`, Command},
		{"exec", `    exec("tar xf #{params[:f]}")`, Command},
		{"spawn env", `    spawn({"A" => "1"}, "echo #{params[:a]}")`, Command},
		{"backticks", "    `cat #{params[:f]}`", Command},
		{"backticks escaped", "    `cat #{Shellwords.escape(params[:f])}`", 0},
		{"percent x", `    %x(ls #{params[:d]})`, Command},
		{"percent x escaped", `    %x(ls #{params[:d].shellescape})`, 0},
		{"open3 string", `    Open3.capture2("grep #{params[:q]} log.txt")`, Command},
		{"open3 args", `    Open3.capture2("grep", params[:q], "log.txt")`, 0},
		{"popen string", `    IO.popen(params[:cmd]).read`, Command},
		{"popen array", `    IO.popen(["ls", params[:dir]]).read`, 0},
		{"kernel open", `    open(params[:f]).read`, Command},
		{"kernel open pipe", `    open("|ls #{params[:d]}")`, Command},
		{"kernel open file", `    open("/srv/files/#{File.basename(params[:f])}")`, 0},
		{"pty", `    PTY.spawn("ping #{params[:host]}")`, Command},
		{"lambda", "    run = ->(c) { system(c) }\n    run.call(params[:c])", Command},
		{"lambda constant", "    run = ->(c) { system(c) }\n    run.call(\"uptime\")", 0},
		{"modifier if", `    system("rm -rf #{params[:p]}") if params[:confirm] == "yes"`, Command},
		{"unless block", "    unless params[:p].nil?\n      system(\"echo \" + params[:p])\n    end", Command},
		{"while loop", "    i = 0\n    while i < 3\n      system(\"echo #{params[:m]}\")\n      i += 1\n    end", Command},
	} {
		rbCase(t, tc.name, tc.want, "app/controllers/items_controller.rb", rbAction(tc.body))
	}
}

func TestRubyCodePathSSRF(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"eval", `    eval(params[:code])`, Code},
		{"eval constant", `    eval("1 + 1")`, 0},
		{"instance_eval string", `    Item.instance_eval(params[:code])`, Code},
		{"instance_eval block", `    Item.instance_eval { params[:code].length }`, 0},
		{"send", `    Item.new.send(params[:m])`, Code},
		{"send symbol", `    Item.new.send(:name)`, 0},
		{"send allowlist", "    m = params[:m]\n    Item.new.send(m) if %w[name size].include?(m)", 0},
		{"public_send", `    current.public_send(params[:m], 1)`, Code},
		{"constantize", `    params[:type].constantize.new`, Code},
		{"constantize constant", `    "Item".constantize`, 0},
		{"const_get", `    Object.const_get(params[:k])`, Code},
		{"erb template", `    ERB.new(params[:tpl]).result(binding)`, Code},
		{"erb fixed", `    ERB.new("<p><%= name %></p>").result(binding)`, 0},
		{"render inline", `    render inline: params[:t]`, Code},
		{"render plain", `    render plain: params[:t]`, 0},
		{"render json", `    render json: { q: params[:t] }`, 0},
		{"file read", `    File.read(params[:f])`, Path},
		{"file read basename", `    File.read(File.basename(params[:f]))`, 0},
		{"file open block", "    File.open(params[:f]) do |fh|\n      fh.read\n    end", Path},
		{"file write data", `    File.write("/tmp/out.txt", params[:data])`, 0},
		{"send_file", `    send_file params[:path]`, Path},
		{"send_file fixed", `    send_file Rails.root.join("public", "manual.pdf")`, 0},
		{"send_file joined", `    send_file Rails.root.join("public", params[:f])`, Path},
		{"rails root plus", `    send_file Rails.root + "public" + params[:f]`, Path},
		{"fileutils", `    FileUtils.rm_rf(params[:dir])`, Path},
		{"dir glob", `    Dir.glob(params[:pattern])`, Path},
		{"dir index", `    Dir[params[:pattern]]`, Path},
		{"pathname", `    Pathname.new(params[:f]).read`, Path},
		{"render file", `    render file: params[:page]`, Path},
		{"render template", `    render template: "pages/#{params[:page]}"`, Path},
		{"expand path check", "    path = File.expand_path(params[:f], BASE)\n    raise \"bad path\" unless path.start_with?(BASE)\n    File.read(path)", 0},
		{"expand path unchecked", "    path = File.expand_path(params[:f], BASE)\n    File.read(path)", Path},
		{"net http", `    Net::HTTP.get(URI(params[:url]))`, SSRF},
		{"net http parse", `    Net::HTTP.get_response(URI.parse(params[:url]))`, SSRF},
		{"net http fixed host", `    Net::HTTP.get(URI("https://api.example.com/items/#{params[:id]}"))`, 0},
		{"httparty", `    HTTParty.get(params[:url])`, SSRF},
		{"httparty escaped query", `    HTTParty.get("https://api.example.com/search?q=#{CGI.escape(params[:q])}")`, 0},
		{"faraday", `    Faraday.get(params[:u])`, SSRF},
		{"faraday base", "    conn = Faraday.new(url: \"https://api.example.com\")\n    conn.get(\"/items/#{params[:id]}\")", 0},
		{"faraday new url", `    Faraday.new(url: params[:u]).get("/")`, SSRF},
		{"rest client", `    RestClient.get(params[:u])`, SSRF},
		{"uri open", `    URI.open(params[:u]).read`, SSRF},
		{"uri parse open", `    URI.parse(params[:u]).open`, SSRF},
		{"http rb", `    HTTP.headers(accept: "application/json").get(params[:u])`, SSRF},
	} {
		rbCase(t, tc.name, tc.want, "app/controllers/items_controller.rb", "BASE = \"/srv/files\"\n"+rbAction(tc.body))
	}
}

func TestRubyRedirectXSSDeserialize(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       Sink
	}{
		{"redirect param", `    redirect_to params[:url]`, Redirect},
		{"redirect referer", `    redirect_to request.referer`, Redirect},
		{"redirect route helper", `    redirect_to root_path`, 0},
		{"redirect helper with param", `    redirect_to item_path(params[:id])`, 0},
		{"redirect local path", `    redirect_to "/items/#{params[:id]}"`, 0},
		{"redirect protocol relative", `    redirect_to "//#{params[:host]}/x"`, Redirect},
		{"redirect back", `    redirect_back(fallback_location: params[:u])`, 0},
		{"redirect record", "    @item = Item.find(params[:id])\n    redirect_to @item", 0},
		{"redirect route hash", `    redirect_to action: :show, id: params[:id]`, 0},
		{"redirect only path", `    redirect_to params[:url], only_path: true`, 0},
		{"html_safe", `    @msg = params[:msg].html_safe`, XSS},
		{"html_safe escaped", `    @msg = ERB::Util.html_escape(params[:msg]).html_safe`, 0},
		{"html_safe sanitized", `    @msg = sanitize(params[:msg]).html_safe`, 0},
		{"raw", `    @msg = raw(params[:msg])`, XSS},
		{"raw escaped", `    @msg = raw(h(params[:msg]))`, 0},
		{"render html escapes", `    render html: params[:msg]`, 0},
		{"render html safe", `    render html: "<b>#{params[:msg]}</b>".html_safe`, XSS},
		{"response body", `    response.body = "<p>#{params[:m]}</p>"`, XSS},
		{"marshal", `    Marshal.load(Base64.decode64(params[:data]))`, Deserialize},
		{"marshal file", `    Marshal.load(File.binread("cache.bin"))`, 0},
		{"yaml load", `    YAML.load(params[:y])`, Deserialize},
		{"yaml unsafe", `    YAML.unsafe_load(request.body.read)`, Deserialize},
		{"yaml safe", `    YAML.safe_load(params[:y])`, 0},
		{"psych", `    Psych.unsafe_load(params[:y])`, Deserialize},
		{"json load", `    JSON.load(params[:j])`, Deserialize},
		{"json parse", `    JSON.parse(params[:j])`, 0},
		{"json create additions", `    JSON.parse(params[:j], create_additions: true)`, Deserialize},
		{"oj", `    Oj.load(params[:j])`, Deserialize},
		{"oj strict", `    Oj.load(params[:j], mode: :strict)`, 0},
	} {
		rbCase(t, tc.name, tc.want, "app/controllers/items_controller.rb", rbAction(tc.body))
	}
}

func TestRubyWeak(t *testing.T) {
	lib := func(body string) string { return "class Tokens\n  def make(x)\n" + body + "\n  end\nend\n" }
	rbCase(t, "md5", WeakHash, "lib/tokens.rb", lib(`    Digest::MD5.hexdigest(x)`))
	rbCase(t, "sha1", WeakHash, "lib/tokens.rb", lib(`    Digest::SHA1.new.update(x)`))
	rbCase(t, "sha256", 0, "lib/tokens.rb", lib(`    Digest::SHA256.hexdigest(x)`))
	rbCase(t, "openssl digest md5", WeakHash, "lib/tokens.rb", lib(`    OpenSSL::Digest.new("MD5").hexdigest(x)`))
	rbCase(t, "openssl digest sha256", 0, "lib/tokens.rb", lib(`    OpenSSL::Digest.new("SHA256").hexdigest(x)`))
	rbCase(t, "des", WeakCipher, "lib/tokens.rb", lib(`    c = OpenSSL::Cipher.new("des-cbc")`))
	rbCase(t, "aes ecb", WeakCipher, "lib/tokens.rb", lib(`    c = OpenSSL::Cipher.new("aes-128-ecb")`))
	rbCase(t, "aes gcm", 0, "lib/tokens.rb", lib(`    c = OpenSSL::Cipher.new("aes-256-gcm")`))
	rbCase(t, "rand", WeakRandom, "lib/tokens.rb", lib(`    "t#{rand(1_000_000)}"`))
	rbCase(t, "random rand", WeakRandom, "lib/tokens.rb", lib(`    Random.rand(100)`))
	rbCase(t, "securerandom", 0, "lib/tokens.rb", lib(`    SecureRandom.hex(16)`))
}

func TestRubyAcrossFiles(t *testing.T) {
	ctrl := "class UsersController < ApplicationController\n  def index\n    @users = User.search(params[:q])\n  end\nend\n"
	model := func(where string) string {
		return "class User < ApplicationRecord\n  has_many :posts\n  validates :name, presence: true\n\n  def self.search(q)\n    " + where + "\n  end\nend\n"
	}
	rbCase(t, "model class method", SQL, "app/controllers/users_controller.rb", ctrl, "app/models/user.rb", model(`where("name LIKE '%#{q}%'")`))
	rbCase(t, "model class method bound", 0, "app/controllers/users_controller.rb", ctrl, "app/models/user.rb", model(`where("name LIKE ?", "%#{q}%")`))
	rbCase(t, "model find_by_sql", SQL, "app/controllers/users_controller.rb", ctrl, "app/models/user.rb", model(`find_by_sql("select * from users where name = '" + q + "'")`))

	svcCtrl := "class ExportsController < ApplicationController\n  def show\n    data = Reports::Export.new(params[:file]).run\n    send_data data\n  end\nend\n"
	svc := func(read string) string {
		return "module Reports\n  class Export\n    def initialize(file)\n      @file = file\n    end\n\n    def run\n      " + read + "\n    end\n  end\nend\n"
	}
	rbCase(t, "service object", Path, "app/controllers/exports_controller.rb", svcCtrl, "app/services/reports/export.rb", svc(`File.read(Rails.root.join("exports", @file))`))
	rbCase(t, "service object basename", 0, "app/controllers/exports_controller.rb", svcCtrl, "app/services/reports/export.rb", svc(`File.read(Rails.root.join("exports", File.basename(@file)))`))

	// An inherited class method and a module function.
	rbCase(t, "inherited class method", SQL, "app/controllers/users_controller.rb", ctrl,
		"app/models/base_search.rb", "class BaseSearch < ApplicationRecord\n  self.abstract_class = true\n  def self.search(q)\n    where(\"name = '#{q}'\")\n  end\nend\n",
		"app/models/user.rb", "class User < BaseSearch\nend\n")
	rbCase(t, "module function", Command, "app/controllers/users_controller.rb", "class UsersController < ApplicationController\n  def run\n    Shell.call(params[:c])\n  end\nend\n",
		"lib/shell.rb", "module Shell\n  def self.call(cmd)\n    `#{cmd}`\n  end\nend\n")
	rbCase(t, "top-level function", Command, "app/controllers/users_controller.rb", "class UsersController < ApplicationController\n  def run\n    run_it(params[:c])\n  end\nend\n",
		"lib/helpers.rb", "def run_it(cmd)\n  system(cmd)\nend\n")
	rbCase(t, "concern method", SQL, "app/controllers/users_controller.rb", "class UsersController < ApplicationController\n  include Sorting\n  def index\n    sorted(User.all, params[:s])\n  end\nend\n",
		"app/controllers/concerns/sorting.rb", "module Sorting\n  extend ActiveSupport::Concern\n  def sorted(scope, col)\n    scope.order(col)\n  end\nend\n")
}

func TestRubyControllerShapes(t *testing.T) {
	rbCase(t, "before_action", SQL, "app/controllers/posts_controller.rb",
		"class PostsController < ApplicationController\n  before_action :set_query, only: [:search]\n\n  def search\n    Post.where(\"title = '#{@q}'\")\n  end\n\n  private\n\n  def set_query\n    @q = params[:q]\n  end\nend\n")
	rbCase(t, "before_action other action", 0, "app/controllers/posts_controller.rb",
		"class PostsController < ApplicationController\n  before_action :set_query, only: [:search]\n\n  def index\n    Post.where(\"title = '#{@q}'\")\n  end\n\n  private\n\n  def set_query\n    @q = params[:q]\n  end\nend\n")
	rbCase(t, "private helper", SQL, "app/controllers/posts_controller.rb",
		"class PostsController < ApplicationController\n  def index\n    Post.order(sort_column)\n  end\n\n  private\n\n  def sort_column\n    params[:sort] || \"created_at\"\n  end\nend\n")
	rbCase(t, "private helper allowlist", 0, "app/controllers/posts_controller.rb",
		"class PostsController < ApplicationController\n  def index\n    Post.order(sort_column)\n  end\n\n  private\n\n  def sort_column\n    col = params[:sort]\n    %w[title created_at].include?(col) ? col : \"created_at\"\n  end\nend\n")
	rbCase(t, "api controller", Command, "app/controllers/api/jobs_controller.rb",
		"module Api\n  class JobsController < ActionController::API\n    def create\n      system(\"run #{params[:job]}\")\n      head :created\n    end\n  end\nend\n")
	rbCase(t, "yield", Command, "app/controllers/jobs_controller.rb",
		"class JobsController < ApplicationController\n  def create\n    with_lock { |c| system(c) }\n  end\n\n  private\n\n  def with_lock\n    yield params[:cmd]\n  end\nend\n")
	rbCase(t, "class << self", SQL, "app/controllers/users_controller.rb",
		"class UsersController < ApplicationController\n  def index\n    Finder.by_name(params[:n])\n  end\nend\n",
		"app/models/finder.rb", "class Finder\n  class << self\n    def by_name(n)\n      User.where(\"name = '#{n}'\")\n    end\n  end\nend\n")
	rbCase(t, "scope lambda", SQL, "app/controllers/users_controller.rb",
		"class UsersController < ApplicationController\n  def index\n    User.named(params[:n])\n  end\nend\n",
		"app/models/user.rb", "class User < ApplicationRecord\n  scope :named, ->(n) { where(\"name = '#{n}'\") }\nend\n")
	rbCase(t, "attr accessor", Path, "app/controllers/files_controller.rb",
		"class FilesController < ApplicationController\n  def show\n    loader = Loader.new\n    loader.path = params[:p]\n    loader.load\n  end\nend\n",
		"lib/loader.rb", "class Loader\n  attr_accessor :path\n  def load\n    File.read(path)\n  end\nend\n")
	rbCase(t, "keyword arguments", Path, "app/controllers/files_controller.rb",
		"class FilesController < ApplicationController\n  def show\n    Reader.new(name: params[:p]).call\n  end\nend\n",
		"lib/reader.rb", "class Reader\n  def initialize(name:, mode: \"r\")\n    @name = name\n  end\n  def call\n    File.open(@name)\n  end\nend\n")
}

func TestRubySinatraRack(t *testing.T) {
	app := func(body string) string { return "require 'sinatra'\n\n" + body }
	rbCase(t, "sinatra xss", XSS, "app.rb", app("get '/hi' do\n  name = params[:name]\n  \"<h1>Hello #{name}</h1>\"\nend\n"))
	rbCase(t, "sinatra escaped", 0, "app.rb", app("get '/hi' do\n  \"<h1>Hello #{Rack::Utils.escape_html(params[:name])}</h1>\"\nend\n"))
	rbCase(t, "sinatra json", 0, "app.rb", app("get '/hi' do\n  content_type :json\n  { name: params[:name] }.to_json\nend\n"))
	rbCase(t, "sinatra route param", Command, "app.rb", app("get '/ping/:host' do |host|\n  `ping -c 1 #{host}`\nend\n"))
	rbCase(t, "sinatra redirect", Redirect, "app.rb", app("post '/login' do\n  redirect params[:next]\nend\n"))
	rbCase(t, "sinatra send_file", Path, "app.rb", app("get '/f' do\n  send_file File.join('public', params[:f])\nend\n"))
	rbCase(t, "sinatra modular", SQL, "web.rb", "class Web < Sinatra::Base\n  post '/q' do\n    DB[\"select * from t where a = '#{params[:a]}'\"].to_a.to_json\n  end\nend\n")
	rbCase(t, "grape returns json", 0, "api.rb", "class API < Grape::API\n  get :echo do\n    { said: params[:s] }\n  end\nend\n")
	rbCase(t, "rack xss", XSS, "config.ru", "class App\n  def call(env)\n    req = Rack::Request.new(env)\n    [200, { \"Content-Type\" => \"text/html\" }, [\"<p>#{req.params['q']}</p>\"]]\n  end\nend\nrun App.new\n")
	rbCase(t, "rack plain text", 0, "config.ru", "class App\n  def call(env)\n    req = Rack::Request.new(env)\n    [200, { \"Content-Type\" => \"text/plain\" }, [req.params['q']]]\n  end\nend\nrun App.new\n")
	rbCase(t, "rack query string", Command, "config.ru", "class App\n  def call(env)\n    system(\"echo \" + env[\"QUERY_STRING\"])\n    [200, {}, [\"ok\"]]\n  end\nend\n")
	rbCase(t, "rack server key", 0, "config.ru", "class App\n  def call(env)\n    system(\"echo \" + env[\"SERVER_NAME\"])\n    [200, {}, [\"ok\"]]\n  end\nend\n")
	rbCase(t, "roda", XSS, "app.rb", "class App < Roda\n  route do |r|\n    r.get \"hello\" do\n      \"<p>#{r.params['n']}</p>\"\n    end\n  end\nend\n")
}

// rbMessy is a long file in the style of real code: comments, heredocs,
// blocks, metaprogramming, modifiers and a data section.
const rbMessy = `# frozen_string_literal: true
require 'json'
require_relative 'support/helpers'

=begin
Notes written as a block comment. def broken( stays inside the comment
end end end
=end

module Admin
  # Settings for the reports screen.
  REPORT_KINDS = %i[daily weekly monthly].freeze

  class ReportsController < ApplicationController
    include Admin::Paging
    before_action :authenticate_user!
    before_action :load_report, only: %i[show update]
    skip_before_action :verify_authenticity_token, if: -> { request.format.json? }
    after_action :track, except: :index
    helper_method :current_kind

    LIMITS = { small: 10, large: 100 }.freeze

    class << self
      def kinds
        REPORT_KINDS.map(&:to_s)
      end

      def label_for(kind) = kind.to_s.titleize
    end

    %w[pdf csv].each do |fmt|
      define_method("export_#{fmt}") do |*args, **opts, &blk|
        exporter(fmt).call(*args, **opts, &blk)
      end
    end

    def index
      @reports = Report.where(owner: current_user).order(created_at: :desc)
      @reports = @reports.where(kind: params[:kind]) if params[:kind].present?
      respond_to do |format|
        format.html
        format.json { render json: @reports.map { |r| { id: r.id, name: r.name } } }
      end
    end

    def show
      @title = "Report #{@report&.name}"
      text = <<~TEXT
        Report: #{@report.name}
        Kind:   #{current_kind}
      TEXT
      flash[:notice] = text.strip unless text.empty?
      render :show
    end

    def update
      attrs = params.require(:report).permit(:name, :kind, tags: [])
      if @report.update(attrs)
        redirect_to admin_report_path(@report), notice: 'Saved'
      else
        render :edit, status: :unprocessable_entity
      end
    rescue ActiveRecord::StaleObjectError => e
      logger.warn("stale: #{e.message}")
      retry if (attempts = (attempts || 0) + 1) < 3
    ensure
      @report&.touch
    end

    def stats
      totals = Hash.new { |h, k| h[k] = 0 }
      Report.find_each(batch_size: 500) do |r|
        totals[r.kind] += 1 unless r.archived?
      end
      size = LIMITS.fetch(params.fetch(:size, :small).to_sym, 10)
      data = totals.sort_by { |_, v| -v }.first(size).to_h
      case params[:as]
      when 'json' then render json: data
      when /\Acsv\z/i
        send_data data.map { |k, v| [k, v].join(',') }.join("\n")
      else
        render plain: data.inspect
      end
    end

    def search
      term = params[:term].to_s.strip
      return render(json: []) if term.blank?
      column = (params[:col] || 'name').downcase
      results = Report.where("#{column} LIKE ?", "%#{term}%").limit(20)
      render json: results
    end

    private

    def load_report
      @report = Report.find(params[:id])
    end

    def current_kind
      (REPORT_KINDS & [params[:kind]&.to_sym]).first || :daily
    end

    def exporter(fmt)
      klass = "Exporters::#{fmt.upcase}".safe_constantize
      klass ? klass.new(@report) : ->(*) { head :not_found }
    end

    def track
      Analytics.track(event: action_name, user: current_user&.id) rescue nil
    end
  end
end
__END__
This text is data, not code: def x( end end end "unterminated
`

func TestRubyMessyFile(t *testing.T) {
	if _, n := parseRubyCount("x.rb", rbMessy); n != 0 {
		t.Fatalf("%d statements skipped", n)
	}
	got := run("app/controllers/admin/reports_controller.rb", rbMessy)
	if s := sinks(got); s != SQL {
		t.Fatalf("sinks %b, want only the SQL at the end: %v", s, got)
	}
	for _, f := range got {
		if f.Line != 91 {
			t.Fatalf("finding at line %d, want 91: %v", f.Line, f)
		}
	}
}

func TestRubyParserSurvives(t *testing.T) {
	// Each of these is valid Ruby that once tripped the parser; the call
	// after it must still be found.
	tail := "\ndef run\n  system(params[:c])\nend\n"
	for _, tc := range []struct{ name, src string }{
		{"operators", "def <=>(other) = id <=> other.id\ndef [](k)\n  @h[k]\nend\ndef +(o); self; end\ndef -@; self; end\n"},
		{"setter", "def name=(v)\n  @name = v\nend\n"},
		{"alias", "def a; end\nalias b a\nalias_method :c, :a\n"},
		{"symbols", "x = [:a, :\"b c\", :c?, :d!, :e=, :[], :<=>]\n"},
		{"char literal", "x = ?a + ?b\n"},
		{"percent", "a = %w[x y]\nb = %i(p q)\nc = %q{it's}\nd = %r{/a/b}i\n"},
		{"nested interpolation", "x = \"a #{\"b #{1 + 2} c\"} d\"\n"},
		{"heredocs", "x = <<-EOS\n  a #{1}\n  EOS\ny = <<~A + <<~B\n  one\nA\n  two\nB\n"},
		{"ranges", "(1..10).step(2) { |i| i }\nx = (1...)\n"},
		{"splats", "def f(*a, **k, &b); g(*a, **k, &b); end\n"},
		{"pattern matching", "case {name: 'x'}\nin {name: String => nm}\n  nm\nin [Integer => i, *]\n  i\nelse\n  nil\nend\n"},
		{"defined", "x = defined?(Foo) ? 1 : 2\n"},
		{"begin while", "begin\n  i = 1\nend while false\n"},
		{"unless else", "unless true\n  1\nelse\n  2\nend\n"},
		{"until", "i = 0\nuntil i > 2 do i += 1 end\n"},
		{"for in", "for a, b in [[1, 2]] do\n  a + b\nend\n"},
		{"global vars", "$stdout.puts $0\n"},
		{"class vars", "class K\n  @@count = 0\n  def self.inc; @@count += 1; end\nend\n"},
		{"leading dot", "x = [1, 2]\n  .map { |v| v * 2 }\n  .select(&:even?)\n"},
		{"line continuation", "x = 1 + \\\n  2\n"},
		{"struct", "Point = Struct.new(:x, :y) do\n  def dist = Math.sqrt(x**2 + y**2)\nend\n"},
		{"stabby do", "f = ->(a) do\n  a * 2\nend\n"},
		{"rescue modifier", "x = Integer('a') rescue 0\n"},
		{"op assign index", "h = {}\nh[:a] ||= []\nh[:a] << 1\n"},
		{"backslash regex", "x = 'a/b' =~ /\\//\ny = 'a'.gsub(/[^a-z]/, '')\n"},
		{"broken line", "x = (1 +\n" + "y = 2\n" + ")\n"},
	} {
		src := "require 'sinatra'\n" + tc.src + tail + "get '/' do\n  run\nend\n"
		if _, n := parseRubyCount("app.rb", src); n != 0 && tc.name != "broken line" {
			t.Errorf("%s: %d statements skipped", tc.name, n)
		}
		rbCase(t, tc.name, Command, "app.rb", src)
	}
}

func TestRubyParseTree(t *testing.T) {
	f := parseRuby("a.rb", "class A < B::C\n  attr_reader :x\n  def initialize(x, y = 2, *r, k:, &blk)\n    @x = x\n  end\n  def self.make = new(1)\n  private\n  def hid; end\nend\n")
	if len(f.Classes) != 1 {
		t.Fatalf("classes %d", len(f.Classes))
	}
	c := f.Classes[0]
	if c.Name != "A" || c.Super != "C" || rbSuper(c) != "B.C" || c.Fields["x"] == nil {
		t.Fatalf("class %+v", c)
	}
	var names []string
	for _, m := range c.Fns {
		names = append(names, fmt.Sprintf("%s/%d/%v/%v/%v", m.Name, len(m.Params), m.Static, m.Public, m.Ctor))
	}
	if got := strings.Join(names, " "); got != "initialize/5/false/true/true make/1/true/true/false hid/1/false/false/false" {
		t.Fatalf("methods %s", got)
	}
}

func TestRubyBudget(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("class BigController < ApplicationController\n")
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&sb, "  def a%d\n    x = params[:x%d]\n    y = x.to_s.strip.downcase\n    [1, 2, 3].each { |v| y += v.to_s }\n    Item.where(name: y)\n  end\n", i, i)
	}
	sb.WriteString("end\n")
	start := time.Now()
	got := run("app/controllers/big_controller.rb", sb.String())
	if len(got) != 0 {
		t.Fatalf("unexpected findings: %v", got)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("took %v", d)
	}
}

// rbSafeController is ordinary Rails code with nothing to report.
const rbSafeController = `class UsersController < ApplicationController
  before_action :set_user, only: [:show, :edit, :update, :destroy, :avatar]

  def index
    @users = User.all.order(:name).page(params[:page])
    @users = @users.where("name LIKE ?", "%#{params[:q]}%") if params[:q]
  end

  def show
    respond_to do |format|
      format.html
      format.json { render json: @user }
    end
  end

  def create
    @user = User.new(user_params)
    if @user.save
      redirect_to @user, notice: "Created"
    else
      render :new
    end
  end

  def update
    if @user.update(user_params)
      redirect_to user_url(@user)
    else
      render :edit, status: :unprocessable_entity
    end
  end

  def destroy
    @user.destroy
    redirect_to users_url, notice: "Gone #{params[:id]}"
  end

  def avatar
    send_file @user.avatar_path, disposition: "inline"
  end

  def export
    csv = CSV.generate { |c| User.all.each { |u| c << [u.id, u.name] } }
    send_data csv, filename: "users-#{Date.today}.csv"
  end

  def search
    render json: User.where(email: params[:email]).select(:id, :name)
  end

  def page
    @page = Page.find_by!(slug: params[:slug])
    render :show, layout: "pages"
  end

  def jump
    case params[:to]
    when "home" then redirect_to root_path
    when "admin" then redirect_to admin_root_path
    else redirect_to "/dashboard?tab=#{params[:tab]}"
    end
  end

  def count
    n = params[:n].to_i
    @items = Item.limit(n).offset(params[:o].to_i)
    logger.info "count #{params[:n]}"
    render plain: "#{n} items"
  end

  private

  def set_user
    @user = User.find(params[:id])
  end

  def user_params
    params.require(:user).permit(:name, :email)
  end
end
`

const rbSafeSinatra = `require 'sinatra'
require 'json'

get '/' do
  erb :index, locals: { q: params[:q] }
end

get '/item/:id' do
  item = DB[:items].where(id: params[:id].to_i).first
  halt 404 unless item
  json item
end

post '/upload' do
  name = File.basename(params[:file][:filename])
  File.open(File.join("uploads", name), "wb") { |f| f.write(params[:file][:tempfile].read) }
  redirect to("/done")
end

get '/api' do
  content_type :json
  { echo: params[:e] }.to_json
end
`

func TestRubyRealisticSafe(t *testing.T) {
	for _, files := range [][]string{{"app/controllers/users_controller.rb", rbSafeController}, {"app.rb", rbSafeSinatra}} {
		if _, n := parseRubyCount(files[0], files[1]); n != 0 {
			t.Errorf("%s: %d statements skipped", files[0], n)
		}
		if got := run(files...); len(got) != 0 {
			t.Errorf("%s: unexpected findings %v", files[0], got)
		}
	}
}

func TestRubyValuesAndChains(t *testing.T) {
	sql := func(x string) string { return "    Item.where(\"a = '#{" + x + "}'\")" }
	rbCase(t, "if as value", SQL, "app/controllers/items_controller.rb", rbAction("    v = if params[:a].present?\n      params[:a]\n    else\n      \"x\"\n    end\n"+sql("v")))
	rbCase(t, "if as value constant", 0, "app/controllers/items_controller.rb", rbAction("    v = if params[:a].present?\n      \"y\"\n    else\n      \"x\"\n    end\n"+sql("v")))
	rbCase(t, "leading dot chain", SQL, "app/controllers/items_controller.rb", rbAction("    Item\n      .where(active: true)\n      .order(params[:sort])"))
	rbCase(t, "recursion", SQL, "app/controllers/items_controller.rb", "class ItemsController < ApplicationController\n  def index\n    a(params[:x], 3)\n  end\n  private\n  def a(v, n)\n    return Item.where(\"x = #{v}\") if n.zero?\n    b(v, n - 1)\n  end\n  def b(v, n)\n    a(v, n)\n  end\nend\n")
}

func TestRubyTruncated(t *testing.T) {
	for i := 0; i < len(rbMessy); i += 37 {
		src := rbMessy[:i]
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panic at %d: %v", i, r)
				}
			}()
			parseRuby("x.rb", src)
		}()
	}
	run("x.rb", rbMessy[:len(rbMessy)/2])
}
