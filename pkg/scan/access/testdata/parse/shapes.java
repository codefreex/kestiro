package shop;
import java.util.List;
@RestController
@RequestMapping(path = "/orders", produces = "application/json")
public class Orders<T extends Item> extends Base implements Api {
  private final Map<String, List<Order>> cache = new HashMap<>();
  @GetMapping("/{id}")
  public ResponseEntity<Order> one(@PathVariable Long id, @AuthenticationPrincipal final User user) throws IOException {
    Order o = repo.findById(id).orElseThrow(() -> new NotFound());
    if (!o.getOwner().equals(user.getId()) || o instanceof Closed c && c.done()) return ResponseEntity.status(403).build();
    for (Item i : o.items()) { total += i.price() * 2; }
    try (var in = open()) { in.read(); } catch (IOException | RuntimeException e) { throw e; }
    return switch (o.kind()) { case A, B -> ok(o); default -> { yield null; } };
  }
  record Point(int x, int y) {}
  enum Role { ADMIN, USER }
  public enum Plan implements Priced { FREE(0), PRO(9) { int cents() { return 900; } }; private final int cost; Plan(int c) { cost = c; } int cents() { return cost; } }
}
