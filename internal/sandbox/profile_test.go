package sandbox

import (
	"slices"
	"strings"
	"testing"
)

// What PHP-FPM needs to start under the launcher, on any system.
func TestAGeneratedProfileLetsPHPFPMStart(t *testing.T) {
	w := fpmWorkload("/srv/shop")
	if rw := ForWorkload(w).FS.ReadWrite; !slices.Contains(rw, "/dev/null") {
		t.Errorf("no /dev/null in %v", rw)
	}
	if slices.Contains(w.Spec.Sandbox.ReadWrite, "/dev/null") {
		t.Error("the policy itself was changed")
	}
	conf, err := PHPFPM(w, "")
	if err != nil || !strings.Contains(conf, "\n; php-fpm --nodaemonize -d opcache.lockfile_path=/srv/shop/tmp --fpm-config FILE\n") {
		t.Errorf("%v\n%s", err, conf)
	}
}
