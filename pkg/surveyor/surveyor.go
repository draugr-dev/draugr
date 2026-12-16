// Package surveyor is the discovery framework: plugins that inspect an environment
// and return Saga fragments, which are merged so the descriptor can write itself.
package surveyor

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/draugr-dev/draugr/internal/netpolicy"
	"github.com/draugr-dev/draugr/pkg/plugin"
	"github.com/draugr-dev/draugr/pkg/saga"
)

// Registry holds surveyors keyed by name.
type Registry struct {
	surveyors map[string]plugin.Surveyor
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{surveyors: make(map[string]plugin.Surveyor)}
}

// Register adds a surveyor, keyed by its Info().Name.
func (r *Registry) Register(s plugin.Surveyor) {
	r.surveyors[s.Info().Name] = s
}

// Get returns the named surveyor, if registered.
func (r *Registry) Get(name string) (plugin.Surveyor, bool) {
	s, ok := r.surveyors[name]
	return s, ok
}

// Names returns the registered surveyor names in sorted order.
func (r *Registry) Names() []string {
	names := make([]string, 0, len(r.surveyors))
	for name := range r.surveyors {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Request asks a named surveyor to survey a scope.
type Request struct {
	Surveyor string
	Scope    plugin.SurveyScope
}

// Run executes each request in order and merges the resulting fragments. Errors (unknown
// surveyor, survey failure) are collected and returned alongside whatever was discovered.
//
// Offline it runs none of them. Every surveyor asks something off this machine what exists, a code
// host, a cluster or a registry, and a survey is not a scan of a target the descriptor names.
func (r *Registry) Run(ctx context.Context, requests []Request) (saga.Fragment, error) {
	if netpolicy.Offline() {
		names := make([]string, 0, len(requests))
		for _, req := range requests {
			names = append(names, req.Surveyor)
		}
		return saga.Fragment{}, fmt.Errorf("%w\n\nSurveyors asked: %s. Each asks a code host, a cluster "+
			"or a registry what exists. Run `draugr survey` on a machine with a network and copy the "+
			"descriptor it writes", netpolicy.Refuse("survey", ""), strings.Join(names, ", "))
	}
	var (
		frags []saga.Fragment
		errs  []error
	)
	for _, req := range requests {
		s, ok := r.Get(req.Surveyor)
		if !ok {
			errs = append(errs, fmt.Errorf("no surveyor %q", req.Surveyor))
			continue
		}
		frag, err := s.Survey(ctx, req.Scope)
		if err != nil {
			errs = append(errs, fmt.Errorf("survey %s: %w", req.Surveyor, err))
			continue
		}
		frags = append(frags, frag)
	}
	return MergeFragments(frags...), errors.Join(errs...)
}

// MergeFragments combines fragments into one, deduplicating components by name and
// unioning each component's surface (repositories, images, hosts, infrastructure).
//
// Whatever a fragment says about a component has to survive the merge, or it may as well not have
// been said. A proposed exposure travels with the topology it was read from, and the two are only
// useful together, a value that arrives here without its reason is a guess nobody can check.
func MergeFragments(frags ...saga.Fragment) saga.Fragment {
	var out saga.Fragment
	for _, frag := range frags {
		for _, comp := range frag.Components {
			out.Components = saga.UpsertComponent(out.Components, comp)
		}
		// Clusters by name, first wins as for the components. Two surveys of one cluster agree on
		// it, and a disagreement surfaces when the merged fragment reaches a descriptor and is
		// validated there.
		for name, cluster := range frag.Clusters {
			if out.Clusters == nil {
				out.Clusters = map[string]saga.Cluster{}
			}
			if _, seen := out.Clusters[name]; !seen {
				out.Clusters[name] = cluster
			}
		}
		for name, reason := range frag.ExposureReasons {
			// First wins, matching the component merge: the surface unions, but a value already
			// proposed is the one that stays, so its reason has to stay with it.
			if out.ExposureReasons == nil {
				out.ExposureReasons = map[string]string{}
			}
			if _, seen := out.ExposureReasons[name]; !seen {
				out.ExposureReasons[name] = reason
			}
		}
		for name, reason := range frag.SignerReasons {
			if out.SignerReasons == nil {
				out.SignerReasons = map[string]string{}
			}
			if _, seen := out.SignerReasons[name]; !seen {
				out.SignerReasons[name] = reason
			}
		}
		// The settings a fragment is allowed to carry, appended the way a fragment read from a
		// file is. Dropped here, a surveyor could propose one and the merge would discard it
		// without saying so, which is the shape of a survey that reports success and writes
		// nothing.
		saga.AppendFragmentControls(&out.Config, frag.Config.Controls)
		out.Config.Exclude = append(out.Config.Exclude, frag.Config.Exclude...)
	}
	return out
}

// Apply merges a fragment into an existing model, upserting components by name.
//
// Delegates to saga.Merge so a surveyor's fragment and a `fragments:` entry go through one
// merge. Two merges would eventually disagree about what a repeated component name means.
func Apply(model *saga.Model, frag saga.Fragment) { saga.Merge(model, frag) }
