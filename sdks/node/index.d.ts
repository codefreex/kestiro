// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

import type { IncomingMessage, ServerResponse } from 'node:http'

export type Mode = 'monitor' | 'block' | 'off'

export interface Options {
  /** Where Kestiro listens (KESTIRO_APP_URL). */
  url?: string
  /** Connects this app (KESTIRO_APP_TOKEN). */
  token?: string
  /** Used until the first settings arrive (KESTIRO_APP_MODE, default monitor). */
  mode?: Mode
  /** Keeps the last signed settings for the next start (KESTIRO_APP_CACHE). */
  cacheFile?: string
  /** Receives short notes about the connection. */
  log?: (message: string) => void
  /** Called for every event, before it is sent. */
  onEvent?: (event: ProtectEvent) => void
  /** Replaces the key that rule updates must be signed with (base64). */
  ruleKeys?: (string | Buffer)[]
}

export interface ProtectEvent {
  id: string
  at: string
  rule: string
  category: string
  severity: string
  title: string
  action: 'blocked' | 'logged'
  mode: Mode
  call?: 'sql' | 'shell' | 'file' | 'web' | 'deserialize' | 'template'
  method: string
  path: string
  where: string
  param: string
  sample: string
  [key: string]: unknown
}

/** Thrown by a dangerous call that must not happen. status is 403. */
export class KestiroBlocked extends Error {
  code: 'KESTIRO_BLOCKED'
  status: 403
  statusCode: 403
  readonly event: ProtectEvent
}

export interface Protector {
  handle(req: IncomingMessage, res: ServerResponse, next: () => unknown): unknown
  close(): Promise<void>
  stopped(): boolean
}

/** Starts the library. Call it before the rest of the app loads. */
export function protect(options?: Options): Protector
/** Middleware for Express, Connect and NestJS. */
export function express(options?: Options): (req: any, res: any, next: (err?: unknown) => void) => void
/** Fastify plugin. */
export function fastify(app: any, options: Options): Promise<void>
/** Wraps a Next.js route handler, so a blocked call answers 403. */
export function next<T extends (...args: any[]) => any>(handler: T): T
/** Names the signed-in user in the events of this request. */
export function setUser(user: string): void
/** Reports whether Stop agents is on. */
export function stopped(): boolean
export const VERSION: string
