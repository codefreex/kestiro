package shop
@RestController
@RequestMapping("/orders")
class Orders(private val repo: Repo) : Base(), Api {
  @GetMapping("/{id}")
  fun one(@PathVariable id: Long, principal: Principal): Order? {
    val o = repo.findById(id).orElse(null) ?: throw NotFound()
    if (o.owner != principal.name) return null
    when (o.kind) { "a", "b" -> println("x ${o.id}") else -> {} }
    return o.also { it.seen = true }
  }
  fun short(x: Int) = x + 1
}
fun Application.routes() { routing { get("/x") { call.respond("ok") } } }
