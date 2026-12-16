package main

import (
	"strings"
	"testing"
	"time"
)

// One node, three indices with one replica each: the replicas cannot be
// assigned, so a real 7.10.2 reports the cluster yellow at 50% of shards.
const esHealthAll = `{"cluster_name":"office-cluster","status":"yellow","timed_out":false,"number_of_nodes":1,"number_of_data_nodes":1,"active_primary_shards":3,"active_shards":3,"relocating_shards":0,"initializing_shards":0,"unassigned_shards":3,"delayed_unassigned_shards":0,"number_of_pending_tasks":0,"number_of_in_flight_fetch":0,"task_max_waiting_in_queue_millis":0,"active_shards_percent_as_number":50.0}`

func TestESClusterHealth(t *testing.T) {
	one := strings.NewReplacer(`"active_primary_shards":3,"active_shards":3`, `"active_primary_shards":1,"active_shards":1`,
		`"unassigned_shards":3`, `"unassigned_shards":1`).Replace(esHealthAll)
	two := strings.NewReplacer(`"active_primary_shards":3,"active_shards":3`, `"active_primary_shards":2,"active_shards":2`,
		`"unassigned_shards":3`, `"unassigned_shards":2`).Replace(esHealthAll)
	for _, c := range []struct{ path, body string }{
		{"/_cluster/health", esHealthAll},
		{"/_cluster/health?wait_for_status=yellow&timeout=50s", esHealthAll},
		{"/_cluster/health/", esHealthAll},
		{"/_cluster/health/_all", esHealthAll},
		{"/_cluster/health/customers", one},
		{"/_cluster/health/customers,payments", two},
	} {
		rec := esDo(t, "GET", c.path)
		if rec.Code != 200 || rec.Body.String() != c.body {
			t.Errorf("%s: got %d %s\nwant 200 %s", c.path, rec.Code, rec.Body.String(), c.body)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=UTF-8" {
			t.Errorf("%s: content type %q", c.path, ct)
		}
	}
}

// A missing index never turns healthy: ES waits for the timeout, then answers
// 408 with a red, timed-out health over no shards.
func TestESClusterHealthOfMissingIndexTimesOut(t *testing.T) {
	old := esHealthWait
	esHealthWait = 10 * time.Millisecond
	defer func() { esHealthWait = old }()
	want := `{"cluster_name":"office-cluster","status":"red","timed_out":true,"number_of_nodes":1,"number_of_data_nodes":1,"active_primary_shards":0,"active_shards":0,"relocating_shards":0,"initializing_shards":0,"unassigned_shards":0,"delayed_unassigned_shards":0,"number_of_pending_tasks":0,"number_of_in_flight_fetch":0,"task_max_waiting_in_queue_millis":0,"active_shards_percent_as_number":100.0}`
	start := time.Now()
	rec := esDo(t, "GET", "/_cluster/health/backup")
	if rec.Code != 408 || rec.Body.String() != want {
		t.Errorf("got %d %s\nwant 408 %s", rec.Code, rec.Body.String(), want)
	}
	if time.Since(start) < esHealthWait {
		t.Error("must wait for the timeout before answering")
	}
}

func TestESCatHealth(t *testing.T) {
	old := esNow
	esNow = func() time.Time { return time.Unix(1765891440, 0) } // 13:24:00 UTC
	defer func() { esNow = old }()
	rec := esDo(t, "GET", "/_cat/health")
	if want := "1765891440 13:24:00 office-cluster yellow 1 1 3 3 0 0 3 0 - 50.0%\n"; rec.Body.String() != want {
		t.Errorf("_cat/health:\n%q\nwant\n%q", rec.Body.String(), want)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/plain; charset=UTF-8" {
		t.Errorf("content type %q", ct)
	}
	rec = esDo(t, "GET", "/_cat/health?v")
	want := "epoch      timestamp cluster        status node.total node.data shards pri relo init unassign pending_tasks max_task_wait_time active_shards_percent\n" +
		"1765891440 13:24:00  office-cluster yellow          1         1      3   3    0    0        3             0                  -                 50.0%\n"
	if rec.Body.String() != want {
		t.Errorf("_cat/health?v:\n%s\nwant\n%s", rec.Body.String(), want)
	}
}

// _cat/indices must agree with the health: replicas unassigned, so yellow.
func TestESCatIndicesAreYellow(t *testing.T) {
	body := esDo(t, "GET", "/_cat/indices").Body.String()
	lines := strings.Split(strings.TrimSpace(body), "\n")
	if len(lines) != 3 {
		t.Fatalf("want 3 indices, got %q", body)
	}
	for _, l := range lines {
		if !strings.HasPrefix(l, "yellow open ") {
			t.Errorf("index line %q must be yellow", l)
		}
	}
}
