/* Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.
 * Test fixture for Kestiro's fuzzing tests. The length check is wrong on
 * purpose: a name longer than eight bytes overflows the record. */
#include <string.h>
#include "record.h"

int parse_record(const uint8_t *data, size_t size, struct record *out) {
	if (size < 2 || data[0] != 'R') {
		return -1;
	}
	size_t n = data[1];
	if (size < 2 + n) {
		return -1;
	}
	memcpy(out->name, data + 2, n);
	out->len = (int)n;
	return 0;
}
