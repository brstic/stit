package control

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The API description names every route and no other.
func TestOpenAPIMatchesTheRoutes(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	param := regexp.MustCompile(`\{[^}]*\}`)
	have := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?:\bh|HandleFunc)\("([A-Z]+ /[^"]*)"`).FindAllStringSubmatch(string(src), -1) {
		have[param.ReplaceAllString(m[1], "{}")] = true
	}
	if len(have) < 50 {
		t.Fatalf("only %d routes found in server.go", len(have))
	}
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var problems []string
	for path, item := range doc.Paths {
		for method := range item {
			switch method {
			case "get", "put", "post", "delete", "patch":
				r := strings.ToUpper(method) + " " + param.ReplaceAllString(path, "{}")
				if !have[r] {
					problems = append(problems, "described but not served: "+r)
				}
				delete(have, r)
			}
		}
	}
	for r := range have {
		problems = append(problems, "served but not described: "+r)
	}
	sort.Strings(problems)
	for _, p := range problems {
		t.Error(p)
	}
	for r := range urgentWork {
		if !strings.Contains(string(src), `h("`+r+`"`) {
			t.Errorf("urgent work names no route: %s", r)
		}
		if calculations[r] {
			t.Errorf("urgent work waits for its turn: %s", r)
		}
	}
	for r := range calculations {
		if !strings.Contains(string(src), `h("`+r+`"`) {
			t.Errorf("a calculation names no route: %s", r)
		}
	}
	// Every reference inside the document leads somewhere.
	var whole map[string]any
	yaml.Unmarshal(raw, &whole)
	for _, m := range regexp.MustCompile(`\$ref: *'#/([^']+)'`).FindAllStringSubmatch(string(raw), -1) {
		var at any = whole
		for _, k := range strings.Split(m[1], "/") {
			next, _ := at.(map[string]any)
			at = next[k]
		}
		if at == nil {
			t.Errorf("reference to nothing: %s", m[1])
		}
	}
}
