package asset

import (
	"os"
	"runtime"
	"testing"
)

// AddEmployee changes no row that is there, and one it answers as not saved is
// not on the roster, now or after a restart.
func TestAnEmployeeIsAddedOnlyWhereNobodyIs(t *testing.T) {
	dir := t.TempDir()
	st, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	mia, added, err := st.AddEmployee(Employee{PairwiseAID: "EMIA", Name: "Mia", Status: "pending"})
	if err != nil || !added || mia.CreatedAt.IsZero() {
		t.Fatalf("a new person was not added: %+v %v %v", mia, added, err)
	}
	if there, added, err := st.AddEmployee(Employee{PairwiseAID: "EMIA", Name: "Not Mia"}); err != nil || added || there != mia {
		t.Fatalf("somebody already there was changed: %+v %v %v", there, added, err)
	}

	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("the rest needs a folder this user may write to but not read")
	}
	// The file is replaced and its folder cannot be flushed.
	if err := os.Chmod(dir, 0o300); err != nil {
		t.Fatal(err)
	}
	_, added, err = st.AddEmployee(Employee{PairwiseAID: "ESAM", Status: "pending"})
	if e := os.Chmod(dir, 0o700); e != nil {
		t.Fatal(e)
	}
	if err == nil || added {
		t.Fatal("an employee was answered as added though the save failed")
	}
	again, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	for when, s := range map[string]*Store{"now": st, "after a restart": again} {
		if _, ok := s.GetEmployee("ESAM"); ok {
			t.Errorf("%s: an employee answered as not added is on the roster", when)
		}
		if _, ok := s.GetEmployee("EMIA"); !ok {
			t.Errorf("%s: the employee who was there is gone", when)
		}
	}
}
