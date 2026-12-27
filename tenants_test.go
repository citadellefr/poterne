package main

import (
	"os"
	"testing"
	"time"
)

// Whatever writes this file may be unable to signal us; the watcher is the only
// thing that makes a machine's very first tunnel work.
func TestTenantsWatchPicksUpAWrite(t *testing.T) {
	store := testTenantStore(t, map[string]string{"tenant1": testKey})
	reg := newRegistry(limits{})
	store.watch(10*time.Millisecond, reg, func(string, ...any) {})

	// the mtime is what is compared: a write inside the same clock tick as
	// the initial read would otherwise be invisible
	if err := os.Chtimes(store.path, time.Now().Add(time.Second), time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.path, []byte(`{"tenant1":"`+testKey+`","nouveau":"`+testKey+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for !store.has("nouveau") {
		if time.Now().After(deadline) {
			t.Fatal("le tenant écrit dans le fichier n'a pas été repris")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// a half-written file must leave the running set alone
	if err := os.WriteFile(store.path, []byte(`{"tenant1":`), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if !store.has("nouveau") || !store.has("tenant1") {
		t.Error("un fichier illisible a vidé la liste des tenants")
	}
}
