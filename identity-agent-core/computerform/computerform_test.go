package computerform

import "testing"

func TestWhatEachSystemSaysIsReadAsALaptopOrADesktop(t *testing.T) {
	for _, c := range []struct{ got, want, of string }{
		{ofPowerSources("Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t98%; charging"), Laptop, "a MacBook"},
		{ofPowerSources("Now drawing from 'AC Power'\n"), Desktop, "a Mac mini"},
		{ofPowerSources("Now drawing from 'AC Power'\n -Back-UPS ES 700 (id=2)\t100%; charged"), Desktop, "a Mac mini on a battery backup"},
		{ofPowerSources(""), "", "no answer"},
		{ofPlatformRole(2), Laptop, "a Windows laptop"},
		{ofPlatformRole(1), Desktop, "a Windows desktop"},
		{ofPlatformRole(4), "", "a Windows server"},
		{ofPlatformRole(0), "", "Windows not saying"},
		{ofChassis("10\n"), Laptop, "a notebook's firmware"},
		{ofChassis("3\n"), Desktop, "a desktop's firmware"},
		{ofChassis("1\n"), "", "a virtual machine's firmware"},
		{ofChassis("x"), "", "an unreadable one"},
	} {
		if c.got != c.want {
			t.Errorf("%s: %q, want %q", c.of, c.got, c.want)
		}
	}
}

func TestOnlyTheTwoFormsAreKnown(t *testing.T) {
	for _, said := range []string{"", "phone", "Laptop", " laptop", "laptop\n", "<b>desktop</b>"} {
		if got := Known(said); got != "" {
			t.Errorf("%q is taken for %q", said, got)
		}
	}
	if Known(Laptop) != Laptop || Known(Desktop) != Desktop {
		t.Error("a form is not known")
	}
	if f := OfThisComputer(); f != "" && Known(f) == "" {
		t.Errorf("this computer is a %q", f)
	}
}
