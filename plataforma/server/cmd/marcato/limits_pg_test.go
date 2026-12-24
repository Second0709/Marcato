package main

import (
	"context"
	"testing"
	"time"
)

func TestPGContadoresSobrevivenYSeDepuran(t *testing.T) {
	st, _ := pgTest(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	viva := limitRow{Key: "a", Fails: 5, BlockedUntil: now.Add(time.Minute), LastFail: now}
	vieja := limitRow{Key: "b", Fails: 1, LastFail: now.Add(-time.Hour)}
	for _, r := range []limitRow{viva, vieja, viva} {
		if err := st.SaveLimit(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.LoadLimits(ctx, now.Add(-forgetAfter))
	if err != nil || len(got) != 1 || got[0].Fails != 5 || !got[0].BlockedUntil.Equal(viva.BlockedUntil) {
		t.Fatalf("%v %+v", err, got)
	}
	if err := st.DeleteLimit(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if n := count(t, st, `SELECT count(*) FROM login_limits`); n != 0 {
		t.Fatalf("filas: %d", n)
	}
}

func TestPGRolSeLeeYSeCambia(t *testing.T) {
	st, dsn := pgTest(t)
	ctx := context.Background()
	if err := st.CreateUser(ctx, newUser{Username: "1001", Role: roleAgent, Hash: "h"}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MARCATO_DATABASE_URL", dsn)
	var out, errOut logBuf
	if c := runUserCommand([]string{"role", "1001", "supervisor"}, nil, &out, &errOut); c != 0 {
		t.Fatal(errOut.String())
	}
	if _, role, _, _ := st.UserCredentials(ctx, "1001"); role != roleSupervisor {
		t.Fatal(role)
	}
	for _, args := range [][]string{{"role", "1001", "jefe"}, {"role", "1001"}, {"role", "9999", "admin"}} {
		if runUserCommand(args, nil, &out, &errOut) == 0 {
			t.Fatal("debía fallar", args)
		}
	}
}

func TestPGUsernames(t *testing.T) {
	st, _ := pgTest(t)
	ctx := context.Background()
	for _, u := range []string{"1002", "1001"} {
		if err := st.CreateUser(ctx, newUser{Username: u, Role: roleAgent, Hash: "h"}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.Usernames(ctx)
	if err != nil || len(got) != 2 || got[0] != "1001" {
		t.Fatal(got, err)
	}
}
