// Kestiro Copyright 2026
// SPDX-License-Identifier: Apache-2.0

package router

import (
	"time"

	"github.com/codefreex/kestiro/pkg/router/config"
)

// LocalTimeout is how long one answer of a model on your own computers may
// take. A small computer without a graphics card writes a few words a second,
// so the time that is right for a cloud service would end every longer answer
// just before it is complete, and start it again.
const LocalTimeout = 20 * time.Minute

// localTimeout is the time for a local model. A time that somebody set in the
// config (model.timeout_seconds) is kept.
func localTimeout(set time.Duration) time.Duration {
	if set == config.DefaultTimeoutSeconds*time.Second {
		return LocalTimeout
	}
	return set
}

// lostTime reports whether a model on your own computers used up a long time
// without coming to an end. Asked the same again it would take as long again,
// so it is not.
func lostTime(local bool, limit time.Duration, e *Error) bool {
	return local && e.Kind == KindTimeout && limit > config.DefaultTimeoutSeconds*time.Second
}
