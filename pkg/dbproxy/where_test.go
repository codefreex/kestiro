// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package dbproxy

import "testing"

// A WHERE clause that is true for every row is no WHERE clause.
func TestREQ_GRD017_WhereThatPicksNoRows(t *testing.T) {
	for cond, want := range map[string]bool{
		"": false, "WHERE true": false, "WHERE 1=1": false, "WHERE (1 = 1)": false, "WHERE ((TRUE))": false, "WHERE NOT false": false,
		"WHERE 'a' = 'a' AND 2 > 1": false, "WHERE id = 5 OR 1 = 1": false, "WHERE (id = 5 OR true)": false, "WHERE 1 = 1 OR id = 5": false,
		"WHERE id = 5 AND total = 3 OR 1 = 1": false, "WHERE 1 IN (1, 2)": false, "WHERE 1 BETWEEN 0 AND 2": false,
		"WHERE id = 5": true, "WHERE (id = 5)": true, "WHERE (id = 5) OR (id = 6)": true, "WHERE true AND id = 5": true, "WHERE 1 = 1 AND id = 5": true,
		"WHERE id = 5 AND (total = 3 OR true)": true, "WHERE EXISTS (SELECT 1 FROM x)": true, "WHERE id IN (SELECT id FROM gone)": true,
		"WHERE id = 5 OR total IN (1, 2)": true, "WHERE paid": true, "WHERE (id, total) = (1, 2)": true, "WHERE": true, "WHERE (": false, "WHERE )": false,
		"WHERE false": true, "WHERE 1=0": true, "WHERE (0 = 1)": true, "WHERE 1 <> 1": true, "WHERE 1 != 1": true, "WHERE 0": true,
		"WHERE id = 5 OR 1 = 0": true, "WHERE 1 = 0 OR 1 = 1": false, "WHERE NOT 1 = 0": false, "WHERE 1 <> 0": false, "WHERE 1.5 = 1.5": false,
	} {
		for _, q := range []string{"DELETE FROM orders " + cond, "UPDATE orders SET note = 'x' " + cond} {
			ss, _ := mySplit(q, myLex{})
			for name, s := range map[string]Statement{"PostgreSQL": Inspect(q), "MySQL": ss[0]} {
				if s.HasWhere != want {
					t.Errorf("%s: %s: %v, want %v", name, q, s.HasWhere, want)
				}
			}
		}
	}
	for q, want := range map[string]bool{
		"DELETE FROM orders WHERE true RETURNING id": false, "DELETE FROM orders WHERE id = 5 RETURNING true": true,
		`DELETE FROM orders WHERE "id" = 5`: true, "DELETE FROM orders WHERE $1 = $1": false, "DELETE FROM orders WHERE CURRENT OF c": true,
		"WITH x AS (SELECT 1) DELETE FROM orders WHERE 1=1": false,
	} {
		if s := Inspect(q); s.HasWhere != want {
			t.Errorf("%s: %v, want %v", q, s.HasWhere, want)
		}
	}
	for q, want := range map[string]bool{
		"DELETE FROM orders WHERE 1 ORDER BY id LIMIT 5": false, "DELETE FROM orders WHERE `id` = 5 LIMIT 1": true, "DELETE FROM orders WHERE ? = ?": false,
	} {
		if ss, _ := mySplit(q, myLex{}); ss[0].HasWhere != want {
			t.Errorf("%s: %v, want %v", q, ss[0].HasWhere, want)
		}
	}
}
