package jobs

import "testing"

func TestRotationAgeStartsAtCreation(t *testing.T) {
	db := openDrillSQLite(t)
	for _, q := range []string{
		`PRAGMA foreign_keys=OFF`,
		`INSERT INTO customer_wg_peer (id,client_id,node_id,name,assigned_ip,status,key_rotation_days,created_at,last_key_rotation_at) VALUES
		 (1,1,1,'fresh','10.0.0.1','active',30,CURRENT_TIMESTAMP,NULL),
		 (2,1,1,'due','10.0.0.2','active',30,datetime('now','-31 days'),NULL),
		 (3,1,1,'rotated','10.0.0.3','active',30,datetime('now','-31 days'),CURRENT_TIMESTAMP)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := rotationCandidates(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var c rotationCandidate
	if !rows.Next() || rows.Scan(&c.peerID, &c.clientID, &c.nodeID, &c.group) != nil || c.peerID != 2 || rows.Next() || rows.Err() != nil {
		t.Fatalf("want only peer 2, got %+v err=%v", c, rows.Err())
	}
}
