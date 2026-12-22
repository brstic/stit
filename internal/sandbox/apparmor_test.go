package sandbox

import (
	"strings"
	"testing"
)

func TestAppArmorListsWhatThePolicyLists(t *testing.T) {
	w := fpmWorkload("/srv/shop")
	p, err := AppArmor(w)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"profile stit-shop-web ", "  /srv/shop/code/{,**} mr,\n", "  /srv/shop/uploads/{,**} rwkl,\n", "  /usr/sbin/php-fpm{,[0-9]*,.[0-9]*} mrix,\n"} {
		if !strings.Contains(p, want) {
			t.Errorf("no %q in\n%s", want, p)
		}
	}
	for _, l := range strings.Split(p, "\n") {
		if strings.Contains(l, "/srv/shop/uploads") && strings.ContainsAny(strings.Fields(l)[1], "mx") {
			t.Errorf("what the application writes can be executed: %s", l)
		}
		if strings.HasPrefix(strings.TrimSpace(l), "capability") {
			t.Errorf("a capability: %s", l)
		}
	}
	w.Spec.Sandbox.ReadOnly = []string{"/srv/{shop,billing}"}
	if p, err := AppArmor(w); err == nil {
		t.Errorf("a pattern went through as a path:\n%s", p)
	}
}
