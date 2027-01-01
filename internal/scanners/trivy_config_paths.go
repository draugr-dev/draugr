package scanners

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

// `trivy convert` reads each file's path as a URL on its way into SARIF. A space or an accent comes
// out percent-encoded, which names no file and which no other control prints, and a path that is not
// a valid URL, such as `50%/Dockerfile`, stops it with every finding unread. The encoded form cannot
// be decoded afterwards: `a b` and a folder really named `a%20b` come out the same.
//
// So a path convert would change goes in under a name it copies, and is put back in what it writes.

// trivyPathsConvertKeeps returns Trivy's JSON report with each target convert would change, or stop
// at, replaced by a name it keeps, and the target each name stands for. A report with no such target
// is returned as it was.
func trivyPathsConvertKeeps(report []byte) ([]byte, map[string]string, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(report, &doc); err != nil {
		return nil, nil, fmt.Errorf("read its JSON report: %w", err)
	}
	var results []map[string]json.RawMessage
	if raw, ok := doc["Results"]; ok {
		if err := json.Unmarshal(raw, &results); err != nil {
			return nil, nil, fmt.Errorf("read its JSON report: %w", err)
		}
	}
	targets := make([]string, len(results))
	taken := map[string]bool{}
	for i, res := range results {
		if raw, ok := res["Target"]; ok {
			if err := json.Unmarshal(raw, &targets[i]); err != nil {
				return nil, nil, fmt.Errorf("read its JSON report: %w", err)
			}
		}
		taken[targets[i]] = true
	}
	stands := map[string]string{}
	n := 0
	for i, target := range targets {
		if u, err := url.Parse(target); err == nil && u.String() == target {
			continue
		}
		name := ""
		for name == "" || taken[name] {
			n++
			name = fmt.Sprintf("draugr-path-%d", n)
		}
		stands[name] = target
		results[i]["Target"] = json.RawMessage(`"` + name + `"`)
	}
	if len(stands) == 0 {
		return report, nil, nil
	}
	raw, err := json.Marshal(results)
	if err != nil {
		return nil, nil, err
	}
	doc["Results"] = raw
	out, err := json.Marshal(doc)
	return out, stands, err
}

// withTrivyPaths puts back, in the SARIF convert wrote, each path trivyPathsConvertKeeps replaced:
// in a result's location, and in the two texts convert writes the path into.
func withTrivyPaths(sarifOut []byte, stands map[string]string) ([]byte, error) {
	if len(stands) == 0 {
		return sarifOut, nil
	}
	var doc map[string]any
	if err := json.Unmarshal(sarifOut, &doc); err != nil {
		return nil, fmt.Errorf("read the SARIF convert wrote: %w", err)
	}
	runs, _ := doc["runs"].([]any)
	for _, run := range runs {
		results, _ := jsonObject(run)["results"].([]any)
		for _, r := range results {
			result := jsonObject(r)
			locations, _ := result["locations"].([]any)
			for _, l := range locations {
				loc := jsonObject(l)
				art := jsonObject(jsonObject(loc["physicalLocation"])["artifactLocation"])
				name, _ := art["uri"].(string)
				target, ok := stands[name]
				if !ok {
					continue
				}
				art["uri"] = target
				if msg := jsonObject(loc["message"]); msg != nil && msg["text"] == name {
					msg["text"] = target
				}
				if msg := jsonObject(result["message"]); msg != nil {
					text, _ := msg["text"].(string)
					if rest, ok := strings.CutPrefix(text, "Artifact: "+name+"\n"); ok {
						msg["text"] = "Artifact: " + target + "\n" + rest
					}
				}
			}
		}
	}
	return json.Marshal(doc)
}
