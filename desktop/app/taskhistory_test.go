package app

import "testing"

func TestTaskHistory(t *testing.T) {
	w, c, _, cluster, db := adaDB(t)
	if _, err := db.Exec(t.Context(), `INSERT INTO task_log (connection_id, upid, node, kind, object, who, status, started, ended)
		VALUES ($1, 'UPID:pve1:old:', 'pve1', 'qmstop', '100', 'root@pam', 'VM 100 got no answer', 1765000000, 1765000060)`, cluster); err != nil {
		t.Fatal(err)
	}
	w.click("Task history")
	w.until("qmstart", true)
	w.until("web (100)", true)
	w.until("qmstop", false)
	w.click("Time") // which opens the list
	w.click("Two years")
	w.until("qmstop", true) // which the node has forgotten
	w.picture("task-history")
	w.click("Result")
	w.click("Failed")
	w.until("got no answer", true)
	w.until("qmstart", false)
	w.click("How long to keep")
	w.until("deletes older tasks for good", true)
	w.fill("Days", "0") // 900
	w.click("Save")
	w.until("Give a number of days from 7 to 730", true)
	if n, err := c.TaskDays(t.Context()); err != nil || n != 90 {
		t.Error(n, err)
	}
}
