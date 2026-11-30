// Command trimspec keeps only the operations an oapi-codegen config includes, plus the components, security schemes, scopes and tags they use.
//
//	trimspec path/to/oapi-codegen.yaml < full.yaml > trimmed.yaml
package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

var methods = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: trimspec oapi-codegen.yaml < spec.yaml > trimmed.yaml")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "trimspec:", err)
		os.Exit(1)
	}
}

func run(configPath string, in io.Reader, out io.Writer) error {
	ops, err := includedOperations(configPath)
	if err != nil {
		return err
	}
	src, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return errors.New("empty spec")
	}
	root := doc.Content[0]

	u := usage{refs: map[string]bool{}, schemes: map[string]bool{}, scopes: map[string]bool{}, tags: map[string]bool{}}
	u.security(get(root, "security"))
	if err := trimPaths(root, ops, &u); err != nil {
		return err
	}
	trimComponents(get(root, "components"), &u)
	filterSeq(get(root, "tags"), func(t *yaml.Node) bool { return u.tags[scalar(get(t, "name"))] })

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return err
	}
	_, err = out.Write(buf.Bytes())
	return err
}

func includedOperations(path string) (map[string]bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg struct {
		OutputOptions struct {
			IncludeOperationIDs []string `yaml:"include-operation-ids"`
		} `yaml:"output-options"`
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	if len(cfg.OutputOptions.IncludeOperationIDs) == 0 {
		return nil, fmt.Errorf("%s lists no include-operation-ids", path)
	}
	ops := map[string]bool{}
	for _, id := range cfg.OutputOptions.IncludeOperationIDs {
		ops[id] = true
	}
	return ops, nil
}

type usage struct {
	refs, schemes, scopes, tags map[string]bool
}

// collect records every local reference under n, $ref values and discriminator mappings alike.
func (u *usage) collect(n *yaml.Node) {
	if n == nil {
		return
	}
	if n.Kind == yaml.ScalarNode && strings.HasPrefix(n.Value, "#/components/") {
		u.refs[n.Value] = true
	}
	for _, c := range n.Content {
		u.collect(c)
	}
}

func (u *usage) security(reqs *yaml.Node) {
	if reqs == nil {
		return
	}
	for _, req := range reqs.Content {
		for i := 0; i+1 < len(req.Content); i += 2 {
			u.schemes[req.Content[i].Value] = true
			for _, s := range req.Content[i+1].Content {
				u.scopes[s.Value] = true
			}
		}
	}
}

func trimPaths(root *yaml.Node, ops map[string]bool, u *usage) error {
	paths := get(root, "paths")
	if paths == nil {
		return errors.New("spec has no paths")
	}
	found := map[string]bool{}
	filterMap(paths, func(_ string, item *yaml.Node) bool {
		filterMap(item, func(key string, op *yaml.Node) bool {
			if !slices.Contains(methods, key) {
				return true
			}
			id := scalar(get(op, "operationId"))
			found[id] = ops[id]
			return ops[id]
		})
		if !slices.ContainsFunc(methods, func(m string) bool { return get(item, m) != nil }) {
			return false
		}
		u.collect(item)
		for _, m := range methods {
			if op := get(item, m); op != nil {
				u.security(get(op, "security"))
				for _, t := range seq(get(op, "tags")) {
					u.tags[t.Value] = true
				}
			}
		}
		return true
	})
	var missing []string
	for id := range ops {
		if !found[id] {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return fmt.Errorf("operations not in the spec: %s", strings.Join(missing, ", "))
	}
	return nil
}

func trimComponents(components *yaml.Node, u *usage) {
	if components == nil {
		return
	}
	// Components reach further components, so walk until no new reference turns up.
	for {
		before := len(u.refs)
		for i := 0; i+1 < len(components.Content); i += 2 {
			kind := components.Content[i].Value
			for j := 0; j+1 < len(components.Content[i+1].Content); j += 2 {
				name, body := components.Content[i+1].Content[j].Value, components.Content[i+1].Content[j+1]
				if u.refs["#/components/"+kind+"/"+name] {
					u.collect(body)
				}
			}
		}
		if len(u.refs) == before {
			break
		}
	}

	filterMap(components, func(kind string, group *yaml.Node) bool {
		filterMap(group, func(name string, body *yaml.Node) bool {
			if kind == "securitySchemes" {
				if !u.schemes[name] {
					return false
				}
				for _, flow := range mapValues(get(body, "flows")) {
					filterMap(get(flow, "scopes"), func(scope string, _ *yaml.Node) bool { return u.scopes[scope] })
				}
				return true
			}
			return u.refs["#/components/"+kind+"/"+name]
		})
		return len(group.Content) > 0
	})
}

func get(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func scalar(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	return n.Value
}

func seq(n *yaml.Node) []*yaml.Node {
	if n == nil || n.Kind != yaml.SequenceNode {
		return nil
	}
	return n.Content
}

func mapValues(m *yaml.Node) []*yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	var out []*yaml.Node
	for i := 1; i < len(m.Content); i += 2 {
		out = append(out, m.Content[i])
	}
	return out
}

func filterMap(m *yaml.Node, keep func(key string, value *yaml.Node) bool) {
	if m == nil || m.Kind != yaml.MappingNode {
		return
	}
	kept := m.Content[:0]
	for i := 0; i+1 < len(m.Content); i += 2 {
		if keep(m.Content[i].Value, m.Content[i+1]) {
			kept = append(kept, m.Content[i], m.Content[i+1])
		}
	}
	m.Content = kept
}

func filterSeq(s *yaml.Node, keep func(*yaml.Node) bool) {
	if s == nil || s.Kind != yaml.SequenceNode {
		return
	}
	s.Content = slices.DeleteFunc(s.Content, func(n *yaml.Node) bool { return !keep(n) })
}
