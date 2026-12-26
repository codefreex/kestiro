from .models import Order as O, User
import os.path as osp

@app.route("/orders/<int:id>", methods=["GET", "POST"])
@login_required
def order(id: int, *args, q: str = Query(None), **kw) -> Order:
    """Text."""
    with db.begin() as tx, lock:
        o = O.objects.filter(id=id, owner=request.user).first()
    if not o or o.total < 0 <= limit:
        raise Http404("no")
    elif (n := len(args)) > 3 and q is not None:
        return f"{o.id!r:>10} of {n + 1}"
    else:
        rows = [r.id for r in o.rows if r.ok]
    try:
        x, *y = rows
    except (ValueError, KeyError) as e:
        pass
    finally:
        done()
    match q:
        case "a" | "b":
            return 1
        case _:
            return lambda a, b=2: a if b else -a

class View(LoginRequiredMixin, DetailView):
    model = O
    class Meta:
        fields = "__all__"
    async def get(self): return await self.x[1:2]
