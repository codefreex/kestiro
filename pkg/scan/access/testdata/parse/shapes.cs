using Microsoft.AspNetCore.Mvc;
namespace Shop.Api;
[ApiController, Route("api/[controller]")]
public class OrdersController(ShopDb db) : ControllerBase
{
    public string Name { get; set; } = "x";
    private string Me => User.FindFirst("sub")?.Value;
    [HttpGet("{id:int}")]
    [Authorize(Roles = "Admin")]
    public async Task<ActionResult<Order>> One(int id, [FromQuery] string? q = null)
    {
        var o = await db.Orders.Where(x => x.Id == id && x.Owner == Me).FirstOrDefaultAsync();
        if (o is null) return NotFound();
        foreach (var l in o.Lines) l.Total += 1;
        using var s = new Stream(@"c:\a") { Mode = 1 };
        await using var tx = await db.Database.BeginTransactionAsync();
        await foreach (var l in Read()) Use(l);
        return Ok(new { o.Id, Text = $"Order {o.Id:D4}" });
    }
}
public record NewOrder(string Item, int Count);
public enum OrderStatus : byte { Pending, [Display(Name = "Paid up")] Paid = 2, Shipped }
