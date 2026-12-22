// Package workflows checks the repository's own build jobs: what runs in them
// is fixed, and no job can do more than its part.
package workflows

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

type job struct {
	Permissions map[string]string `yaml:"permissions"`
	Needs       any               `yaml:"needs"`
	Timeout     int               `yaml:"timeout-minutes"`
	Steps       []struct {
		Uses string         `yaml:"uses"`
		Run  string         `yaml:"run"`
		With map[string]any `yaml:"with"`
	} `yaml:"steps"`
}

type workflow struct {
	Permissions map[string]string `yaml:"permissions"`
	Jobs        map[string]job    `yaml:"jobs"`
}

func load(t *testing.T) map[string]workflow {
	t.Helper()
	files, _ := filepath.Glob("../../.github/workflows/*.yml")
	if len(files) < 4 {
		t.Fatalf("only %d workflows found", len(files))
	}
	out := map[string]workflow{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var w workflow
		if err := yaml.Unmarshal(raw, &w); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		out[filepath.Base(f)] = w
	}
	return out
}

func TestActionsAreFixedAndJobsAreNarrow(t *testing.T) {
	fixed := regexp.MustCompile(`^[\w.-]+/[\w./-]+@[0-9a-f]{40}$`)
	checkout := regexp.MustCompile(`^actions/checkout@`)
	builds := regexp.MustCompile(`\b(go (build|test|run|install)|cargo|pnpm|npm|pip|mvn|dotnet|composer|apt-get)\b|scripts/`)
	for name, w := range load(t) {
		if w.Permissions == nil {
			t.Errorf("%s: without permissions the token gets the repository's default", name)
		}
		for id, j := range w.Jobs {
			perms := w.Permissions
			if j.Permissions != nil {
				perms = j.Permissions
			}
			var strong []string
			for p, v := range perms {
				if v == "write" {
					strong = append(strong, p)
				}
			}
			slices.Sort(strong)
			if len(strong) > 1 {
				t.Errorf("%s/%s holds %v at once", name, id, strong)
			}
			for _, s := range j.Steps {
				if s.Uses != "" && !fixed.MatchString(s.Uses) {
					t.Errorf("%s/%s: %s can change under us", name, id, s.Uses)
				}
				if checkout.MatchString(s.Uses) && s.With["persist-credentials"] != false {
					t.Errorf("%s/%s: the checkout leaves its token for later steps", name, id)
				}
				if len(strong) > 0 && builds.MatchString(s.Run) {
					t.Errorf("%s/%s may write %v and runs code of others: %.60q", name, id, strong, s.Run)
				}
			}
		}
	}
}

// The parts of a release: who may sign builds nothing, and signs only what
// the build job named.
func TestTheReleaseIsMadeByThreeSeparateJobs(t *testing.T) {
	r := load(t)["release.yml"]
	if len(r.Permissions) != 0 {
		t.Errorf("the workflow itself holds %v", r.Permissions)
	}
	for id, want := range map[string]string{"build": "contents:read", "sign": "id-token:write", "publish": "contents:write"} {
		j := r.Jobs[id]
		got := ""
		for p, v := range j.Permissions {
			got += p + ":" + v
		}
		if got != want {
			t.Errorf("%s holds %q, want %q", id, got, want)
		}
		if j.Timeout == 0 {
			t.Errorf("%s has no time limit", id)
		}
		for _, s := range j.Steps {
			if id == "build" && regexp.MustCompile(`cache@`).MatchString(s.Uses) {
				t.Errorf("the release is built from a cache: %s", s.Uses)
			}
		}
	}
	if r.Jobs["sign"].Needs != "build" || r.Jobs["publish"].Needs != "sign" {
		t.Error("the jobs do not follow each other")
	}
}
