package netguard

import (
	"net/netip"
	"testing"
)

func TestClassify(t *testing.T) {
	for addr, want := range map[string]Class{
		"127.0.0.1": Loopback, "::1": Loopback, "::ffff:127.0.0.1": Loopback,
		"169.254.169.254": Metadata, "::ffff:169.254.169.254": Metadata, "fd00:ec2::254": Metadata,
		"169.254.10.1": LinkLocal, "fe80::1": LinkLocal, "fe80::1%eth0": LinkLocal,
		"10.0.4.12": Private, "192.168.1.1": Private, "172.16.0.1": Private, "fd12::1": Private,
		"100.64.0.1": CGNAT, "0.0.0.0": Unspecified, "::": Unspecified,
		"239.1.1.1": Multicast, "224.0.0.1": LinkLocal, "ff02::1": LinkLocal, "ff05::1": Multicast,
		"240.0.0.1": Reserved, "64:ff9b::7f00:1": Reserved, "192.0.2.1": Reserved,
		"93.184.216.34": Public, "2606:4700::1111": Public,
	} {
		if got := Classify(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %s, want %s", addr, got, want)
		}
	}
	if !Protected(netip.MustParseAddr("::ffff:169.254.169.254")) || Protected(netip.MustParseAddr("10.0.0.1")) {
		t.Error("Protected misclassifies")
	}
	if !Internal(netip.MustParseAddr("10.0.0.1")) || Internal(netip.MustParseAddr("8.8.8.8")) {
		t.Error("Internal misclassifies")
	}
}
