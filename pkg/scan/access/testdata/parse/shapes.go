package main

import (
	"net/http"

	mw "example.com/app/middleware"
)

type Order struct {
	ID    int `json:"id"`
	Owner string
}

func (s *Server) one(w http.ResponseWriter, r *http.Request) (err error) {
	id, ok := mux.Vars(r)["id"]
	if !ok || id == "" {
		http.Error(w, "no", http.StatusBadRequest)
		return nil
	}
	var o Order
	if err := s.db.QueryRow("select * from orders where id = $1", id).Scan(&o.ID, &o.Owner); err != nil {
		return err
	}
	for i, x := range o.items {
		total += x * i
	}
	switch o.Owner {
	case "a", "b":
		defer done()
	default:
		go func() { work(o) }()
	}
	json.NewEncoder(w).Encode(map[string]any{"id": o.ID, "all": []int{1, 2}})
	return
}
