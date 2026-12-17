// Package examples embeds the example policy sets so that the lab, the tests
// and the documentation all use exactly the same documents.
package examples

import (
	"embed"
	"io/fs"
	"sort"
)

//go:embed workshop/target/*.yaml workshop/before/*.yaml
var files embed.FS

// Workshop returns the concatenated YAML of one variant of the Workshop
// example: "target" (after STIT) or "before".
func Workshop(variant string) []byte {
	dir := "workshop/" + variant
	entries, err := fs.ReadDir(files, dir)
	if err != nil {
		panic("examples: unknown variant " + variant)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	var out []byte
	for _, n := range names {
		b, err := files.ReadFile(dir + "/" + n)
		if err != nil {
			panic(err)
		}
		out = append(out, []byte("\n---\n")...)
		out = append(out, b...)
	}
	return out
}
