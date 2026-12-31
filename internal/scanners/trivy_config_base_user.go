package scanners

import (
	"os"
	"strings"

	"github.com/draugr-dev/draugr/pkg/sarif"
)

// distrolessRepository is where Google publishes its distroless images.
const distrolessRepository = "gcr.io/distroless/"

// distrolessNonrootUser is the user distroless's nonroot tags set, by the name the images give uid
// 65532.
const distrolessNonrootUser = "nonroot"

// baseImageUser is the base image the final stage of the Dockerfile at file starts from, where that
// image sets a user other than root and no USER follows. Nil for every other Dockerfile, and wherever
// the base cannot be read from the file, which leaves the finding as Trivy reported it.
//
// Known by the publisher's own tag, and for distroless alone: `nonroot`, and `debug-nonroot` beside it,
// are the names distroless gives the variants that set uid 65532. A name that merely sounds like it
// says nothing about the image's configuration, so no other image is read this way.
func baseImageUser(root *os.Root, file string) *sarif.BaseUser {
	src, ok := readBounded(root, file)
	if !ok {
		return nil
	}
	ins, ok := dockerInstructions(src)
	if !ok {
		return nil
	}
	// The stages by name, each with its FROM and whether it sets a user. A stage may start from one
	// before it, and takes that one's user as it would an image's.
	type stage struct {
		image string
		line  int
		user  bool
	}
	named := map[string]stage{}
	var cur stage
	name := ""
	started := false
	for _, in := range ins {
		switch in.name {
		case "FROM":
			if started && name != "" {
				named[name] = cur
			}
			started = true
			cur = stage{line: in.line}
			cur.image, name = fromImage(in.args)
			if before, ok := named[strings.ToLower(cur.image)]; ok {
				cur = before
			}
		case "USER":
			cur.user = true
		}
	}
	if !started || cur.user || !distrolessNonroot(cur.image) {
		return nil
	}
	return &sarif.BaseUser{Image: cur.image, User: distrolessNonrootUser, File: file, Line: cur.line}
}

// fromImage is the image a FROM instruction names, and the stage's own name in lower case, which is
// how Docker compares them. The name is "" for a stage without one.
func fromImage(args string) (image, name string) {
	words := strings.Fields(args)
	for len(words) > 0 && strings.HasPrefix(words[0], "--") {
		words = words[1:]
	}
	if len(words) == 0 {
		return "", ""
	}
	if len(words) == 3 && strings.EqualFold(words[1], "AS") {
		name = strings.ToLower(words[2])
	}
	return words[0], name
}

// distrolessNonroot reports whether an image reference is a distroless image by its nonroot tag. A
// digest after the tag is the one the tag stood for when it was written. A reference with a variable
// names whatever the build passes, so it is not one.
func distrolessNonroot(image string) bool {
	ref, _, _ := strings.Cut(image, "@")
	rest, ok := strings.CutPrefix(ref, distrolessRepository)
	if !ok || strings.Contains(ref, "$") {
		return false
	}
	_, tag, _ := strings.Cut(rest, ":")
	return tag == "nonroot" || strings.HasSuffix(tag, "-nonroot")
}

// baseUserSentence is what a DS-0002 finding on such an image says: "gcr.io/distroless/static:nonroot
// already sets the user nonroot, so the image does not run as root".
func baseUserSentence(b *sarif.BaseUser) string {
	image, _, _ := strings.Cut(b.Image, "@")
	return image + " already sets the user " + b.User + ", so the image does not run as root"
}
