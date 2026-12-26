/* Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0. */
#ifndef KESTIRO_FIXTURE_RECORD_H
#define KESTIRO_FIXTURE_RECORD_H
#include <stddef.h>
#include <stdint.h>

struct record {
	char name[8];
	int len;
};

int parse_record(const uint8_t *data, size_t size, struct record *out);
#endif
