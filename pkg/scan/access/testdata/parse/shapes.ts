import type { User } from './types';
enum Role { Admin = 'admin', User = 'user' }
interface Body<T extends object = {}> { name: string; items?: Array<T> }
@Controller('orders')
export class Orders<T> implements Api {
  constructor(private readonly db: Db, @Inject(TOKEN) public log?: Log) { super() }
  @Get(':id')
  async one(@Param('id') id: string, @Req() req: Request & { user: User }): Promise<Order | null> {
    const o = (await this.db.find<Order>({ id })) as Order;
    return o!.owner === req.user.id ? o : null;
  }
}
const pick = <T,>(xs: T[], n = 0): T => xs[n] satisfies T;
function isUser(x: unknown): x is User { return typeof x === 'object' }
