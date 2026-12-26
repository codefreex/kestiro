/**
 * The code the background is made of: short pieces in several languages, written for this purpose.
 * The parts between « and » are the kind of flaw Kestiro looks for; the background shows them in
 * red, and in green where the pointer looks closely. Nothing here runs.
 */
export const SAMPLE = String.raw`
export async function getOrder(req, res) {
  const id = req.params.id;
  const rows = await db.query(
    «"SELECT * FROM orders WHERE id = " + id»,
  );
  if (!rows.length) return res.status(404).end();
  res.json(rows[0]);
}

def load_profile(request):
    body = request.get_data()
    profile = «yaml.load(body)»
    return jsonify(profile), 200

func (s *Server) Refund(w Response, r *http.Request) {
	amount, err := strconv.Atoi(r.FormValue("amount"))
	if err != nil {
		http.Error(w, "bad amount", http.StatusBadRequest)
		return
	}
	s.ledger.Refund(r.Context(), amount)
}

public User findByEmail(String email) {
    var query = em.createQuery(BY_EMAIL, User.class);
    query.setParameter("email", email);
    return query.getSingleResult();
}

// Show the newest comments first.
const list = document.querySelector("#comments");
for (const comment of comments.sort(byDate)) {
  const item = document.createElement("li");
  «item.innerHTML = comment.text»;
  list.append(item);
}

$user = $this->users->find($request->input('user_id'));
if (! $user->can('invoice.read')) {
    abort(403);
}
return view('invoice', ['user' => $user]);

fn parse_header(input: &[u8]) -> Result<Header, ParseError> {
    let (magic, rest) = input.split_at(4);
    if magic != MAGIC {
        return Err(ParseError::BadMagic);
    }
    Header::read(rest)
}

def export(path, host):
    name = os.path.basename(path)
    «subprocess.run("ping -c 1 " + host, shell=True)»
    with open(name, "rb") as source:
        return source.read()

class InvoicesController < ApplicationController
  before_action :authenticate_user!
  def show
    @invoice = current_user.invoices.find(params[:id])
  end
end

var response = await client.GetAsync(uri, cancel);
response.EnsureSuccessStatusCode();
var order = await response.Content.ReadAsync<Order>();
return Results.Ok(order);

# Fetch the partner feed once an hour.
feed = requests.get(PARTNER, «verify=False», timeout=10)
for entry in feed.json()["entries"]:
    store.save(entry["id"], entry)

int copy_name(char *out, size_t size, const char *name) {
    size_t length = strlen(name);
    if (length >= size) return -1;
    memcpy(out, name, length + 1);
    return 0;
}

val session = sessions.find(token) ?: return denied()
if (session.expiresAt.isBefore(now())) return denied()
return ok(session.user)

function resetToken() {
  return «Math.random().toString(36)».slice(2);
}

app.use(cors({ «origin: "*", credentials: true» }));
app.use(express.json({ limit: "1mb" }));
app.post("/orders", requireUser, createOrder);

hash := «md5.Sum([]byte(password))»
stored, err := users.PasswordHash(ctx, email)
if err != nil || !equal(hash[:], stored) {
	return ErrSignIn
}

resource "bucket" "uploads" {
  name   = "customer-uploads"
  «acl    = "public-read"»
}

SELECT o.id, o.total, c.email
  FROM orders o
  JOIN customers c ON c.id = o.customer_id
 WHERE o.created_at > now() - interval '7 days'
 ORDER BY o.created_at DESC;
`;

/** What a character belongs to; the background colours by it. */
export const KIND = { plain: 0, keyword: 1, quiet: 2, flaw: 3 } as const;

const KEYWORDS =
  /\b(export|async|await|function|const|let|var|val|return|if|else|for|of|in|with|as|def|func|fn|class|public|private|static|new|import|from|select|where|join|on|order|by|and|or|not|end|do|try|catch|throw|int|char|void|type|struct|interface|package|resource|abort|SELECT|FROM|JOIN|ON|WHERE|ORDER|BY|DESC)\b/g;
const COMMENT = /(^|\s)(\/\/|#\s).*$/;

export interface CodeGrid {
  /** Characters per line and number of lines. Both are powers of two, so the grid can repeat. */
  columns: number;
  lines: number;
  /** Per character: glyph number (character code minus 32), then its kind. */
  cells: Uint8Array;
}

/** Lays the sample out as one long file of `lines` lines, starting each repeat at another piece. */
export function codeGrid(columns = 64, lines = 256, source = SAMPLE): CodeGrid {
  const pieces = source
    .trim()
    .split(/\n\n+/)
    .map((p) => p.split("\n"));
  const cells = new Uint8Array(columns * lines * 2);
  let line = 0;
  // 7 and the number of pieces share no factor, so every piece is used before one repeats.
  const step = pieces.length % 7 === 0 ? 5 : 7;
  for (let n = 0; line < lines; n++) {
    for (const raw of [...pieces[(n * step) % pieces.length]!, ""]) {
      if (line >= lines) break;
      writeLine(cells, line * columns * 2, columns, raw.replace(/\t/g, "    "));
      line++;
    }
  }
  return { columns, lines, cells };
}

function writeLine(cells: Uint8Array, at: number, columns: number, raw: string) {
  const text: string[] = [];
  const kinds: number[] = [];
  let flaw = false;
  for (const ch of raw) {
    if (ch === "«") flaw = true;
    else if (ch === "»") flaw = false;
    else {
      text.push(ch);
      kinds.push(flaw ? KIND.flaw : KIND.plain);
    }
  }
  const line = text.join("");
  const mark = (from: number, to: number, kind: number) => {
    for (let i = from; i < to; i++) if (kinds[i] !== KIND.flaw) kinds[i] = kind;
  };
  for (const m of line.matchAll(KEYWORDS)) mark(m.index, m.index + m[0].length, KIND.keyword);
  const comment = COMMENT.exec(line);
  if (comment) mark(comment.index, line.length, KIND.quiet);
  // The last two columns stay empty: the gap to the next column of code.
  for (let i = 0; i < Math.min(line.length, columns - 2); i++) {
    const glyph = line.charCodeAt(i) - 32;
    if (glyph <= 0 || glyph > 94) continue;
    cells[at + i * 2] = glyph;
    cells[at + i * 2 + 1] = kinds[i]!;
  }
}
