<?php
namespace App\Http;
use App\Models\Order;
#[Route('/orders', methods: ['GET'])]
final class OrderController extends Controller {
    use Helpers;
    protected ?string $name = "x";
    public function __construct(private readonly Db $db) {}
    public function show(Request $request, int $id = 0): ?Order {
        $o = Order::where('id', $id)->first() ?? throw new NotFound();
        if ($o->user_id !== $request->user()?->id && !$o['open']) { abort(403); }
        foreach ($o->rows as $k => $row) { echo "Row {$row->id} of $k", PHP_EOL; }
        $f = fn($x) => $x + $id;
        $g = function () use ($o) { return match(true) { $o->a => 1, default => 2 }; };
        return $o;
    }
}
enum Status: string implements HasLabel { case Open = 'open'; case Paid = 'paid'; public function label() { return ucfirst($this->value); } }
$html = <<<HTML
  <b>$name</b>
HTML;
if ($_GET['a']): ?>
<p><?= $name ?></p>
<?php endif;
