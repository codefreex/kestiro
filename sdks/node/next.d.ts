// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

/** Wraps the settings in next.config.js, so that Next.js leaves database drivers and template engines where they can be watched. */
declare function withKestiro<T>(config?: T): T
export = withKestiro
