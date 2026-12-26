// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

export type Engine = "postgresql" | "mysql" | "sqlite";
export type EngineName = Engine | "postgres" | "mariadb" | "sqlite3" | (string & {});

type Work<Tx, T> = (tx: Tx) => Promise<T> | T;
/** The session id, or undefined for the one in KESTIRO_GUARD_SESSION. */
type SessionId = string | undefined;

interface SyncSqlite {
  exec(sql: string): unknown;
  prepare(sql: string): unknown;
}
interface KnexLike<Trx> {
  raw(sql: string): unknown;
  transaction<T>(work: (trx: Trx) => Promise<T> | void, config?: any): Promise<T>;
  client: any;
}
interface PrismaLike {
  $executeRawUnsafe(query: string, ...values: any[]): Promise<number>;
}
type PrismaTx<P> = Omit<P, "$connect" | "$disconnect" | "$on" | "$transaction" | "$use" | "$extends">;
interface TypeOrmSourceLike<Manager> {
  readonly manager: Manager;
  readonly options: any;
  query: any;
  transaction: any;
}
interface TypeOrmManagerLike {
  readonly connection: any;
  getRepository: any;
  query: any;
  transaction: any;
}
interface SequelizeLike<Trx> {
  getDialect(): string;
  transaction(options?: any): Promise<Trx>;
}
interface DrizzleLike<Tx> {
  transaction(work: (tx: Tx) => any, config?: any): any;
  readonly dialect?: any;
}
interface PgPoolLike {
  readonly totalCount: number;
  connect: any;
}
type PgPoolClient<P extends PgPoolLike> = P["connect"] extends { (): Promise<infer C>; (...args: any[]): any } ? C : any;
interface PgClientLike {
  connect(): any;
  query: any;
}
interface MysqlPoolLike<Conn> {
  getConnection(): Promise<Conn>;
}
interface MysqlConnectionLike {
  beginTransaction(): Promise<any>;
  query: any;
}

/**
 * Runs work in one database transaction that is marked as the agent's, and
 * returns what work returns. Use what work gets for every statement. In a
 * transaction that is open already, the work becomes a part of it, and only
 * that part is the agent's.
 */
export function agentTransaction<Trx, T>(db: KnexLike<Trx>, sessionId: SessionId, work: Work<Trx, T>, options?: object): Promise<T>;
export function agentTransaction<P extends PrismaLike, T>(db: P, sessionId: SessionId, work: Work<PrismaTx<P>, T>, options?: object): Promise<T>;
export function agentTransaction<M, T>(db: TypeOrmSourceLike<M>, sessionId: SessionId, work: Work<M, T>, options?: object): Promise<T>;
export function agentTransaction<M extends TypeOrmManagerLike, T>(db: M, sessionId: SessionId, work: Work<M, T>, options?: object): Promise<T>;
export function agentTransaction<Trx, T>(db: SequelizeLike<Trx>, sessionId: SessionId, work: Work<Trx, T>, options?: object): Promise<T>;
export function agentTransaction<P extends PgPoolLike, T>(db: P, sessionId: SessionId, work: Work<PgPoolClient<P>, T>): Promise<T>;
export function agentTransaction<C, T>(db: MysqlPoolLike<C>, sessionId: SessionId, work: Work<C, T>): Promise<T>;
export function agentTransaction<C extends MysqlConnectionLike, T>(db: C, sessionId: SessionId, work: Work<C, T>): Promise<T>;
export function agentTransaction<C extends PgClientLike, T>(db: C, sessionId: SessionId, work: Work<C, T>): Promise<T>;
/** better-sqlite3 and node:sqlite: the work runs in one go and cannot be async. */
export function agentTransaction<D extends SyncSqlite, T>(db: D, sessionId: SessionId, work: (db: D) => T): T;
export function agentTransaction<Tx, T>(db: DrizzleLike<Tx>, sessionId: SessionId, work: Work<Tx, T>, options?: object): Promise<T>;

/** Whether Kestiro records changes in this database (kestiro recover capture). */
export function recording(db: object): Promise<boolean>;

/** The statements that mark the open transaction, for libraries this package does not know. */
export function markStatements(engine: EngineName, sessionId?: string): string[];
/** The statements that end the mark. Run them before the transaction ends. */
export function clearStatements(engine: EngineName): string[];
