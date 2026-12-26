/* Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0. */
#include <stdlib.h>
#include "record.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	struct record *r = malloc(sizeof *r);
	if (r == NULL) {
		return 0;
	}
	parse_record(data, size, r);
	free(r);
	return 0;
}
