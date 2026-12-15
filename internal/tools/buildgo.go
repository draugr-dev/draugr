package tools

// BuildGo is the Go release Draugr's own builds use: GO_VERSION in every workflow that runs
// setup-go, and the golang image contrib/docker/Dockerfile builds from. internal/ciguard holds each
// copy to this one, so `tools outdated` reads the pin the builds use rather than the Go that happens
// to be running it, and pinbump moves every copy at once.
//
// A patch release counts as behind here, unlike for the Go a scanner is built with. A patch release
// is where Go's security fixes land, and a Draugr built on the previous one carries them.
const BuildGo = "go1.27.5"
