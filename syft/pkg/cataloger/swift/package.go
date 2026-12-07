package swift

import (
	"strings"

	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
)

func newSwiftPackageManagerPackage(name, version, sourceURL, revision string, locations ...file.Location) pkg.Package {
	p := pkg.Package{
		Name:      name,
		Version:   version,
		PURL:      swiftPackageManagerPackageURL(name, version, sourceURL),
		Locations: file.NewLocationSet(locations...),
		Type:      pkg.SwiftPkg,
		Language:  pkg.Swift,
		Metadata: pkg.SwiftPackageManagerResolvedEntry{
			Revision: revision,
		},
	}

	p.SetID()

	return p
}

func newCocoaPodsPackage(name, version, hash string, locations ...file.Location) pkg.Package {
	p := pkg.Package{
		Name:      name,
		Version:   version,
		PURL:      cocoaPodsPackageURL(name, version),
		Locations: file.NewLocationSet(locations...),
		Type:      pkg.CocoapodsPkg,
		Language:  pkg.Swift,
		Metadata: pkg.CocoaPodfileLockEntry{
			Checksum: hash,
		},
	}

	p.SetID()

	return p
}

func cocoaPodsPackageURL(name, version string) string {
	var qualifiers packageurl.Qualifiers

	return packageurl.NewPackageURL(
		packageurl.TypeCocoapods,
		"",
		name,
		version,
		qualifiers,
		"",
	).ToString()
}

func swiftPackageManagerPackageURL(name, version, sourceURL string) string {
	var qualifiers packageurl.Qualifiers

	return packageurl.NewPackageURL(
		packageurl.TypeSwift,
		swiftNamespaceFromSourceURL(sourceURL, name),
		swiftNameFromSourceURL(sourceURL, name),
		version,
		qualifiers,
		"",
	).ToString()
}

// swiftNameFromSourceURL returns the purl name for a Swift package. The purl
// spec defines the swift name as the repository name and treats it as case
// sensitive, but SwiftPM lowercases Package.resolved identities. When the last
// path segment of the source URL matches the identity case-insensitively, use
// that segment so the original case is kept (e.g. identity "alamofire" with
// location https://github.com/Alamofire/Alamofire.git gives "Alamofire").
// Otherwise fall back to the identity. See anchore/syft#5615.
func swiftNameFromSourceURL(sourceURL, name string) string {
	path := strings.TrimSuffix(strings.TrimRight(sourceURL, "/"), ".git")
	idx := strings.LastIndex(path, "/")
	if idx < 0 {
		return name
	}
	if segment := path[idx+1:]; strings.EqualFold(segment, name) {
		return segment
	}
	return name
}

// swiftNamespaceFromSourceURL derives the purl namespace (e.g.
// "github.com/apple") from a Swift Package.resolved source URL like
// "https://github.com/apple/swift-nio-ssl.git".
//
// Two bits of cleanup are needed compared with the previous
// strings.Replace(sourceURL, "https://", "", 1) behaviour:
//
//  1. Strip the ".git" suffix. Swift Package.resolved always carries the
//     repository URL with a trailing ".git", but the purl spec uses the
//     plain web path.
//  2. Drop the trailing /<name> segment. The previous code left the repo
//     name in the namespace and then appended the package name again, so
//     the emitted purl looked like
//     pkg:swift/github.com/apple/swift-nio-ssl.git/swift-nio-ssl@2.0.0
//     which Grype cannot match against NVD. The expected form is
//     pkg:swift/github.com/apple/swift-nio-ssl@2.0.0
//     which is also what cdxgen emits. See anchore/syft#3961.
//  3. Normalize SSH locations. Package.resolved keeps the location as written
//     in Package.swift, so private dependencies often show up as
//     "git@github.com:apple/swift-nio.git" (scp-like syntax) or
//     "ssh://git@github.com/apple/swift-nio.git". The user ("git@") is not
//     part of the repository's identity and the scp-like ":" separates the
//     host from the path, so both become "github.com/apple".
func swiftNamespaceFromSourceURL(sourceURL, name string) string {
	ns := sourceURL
	hasScheme := false
	for _, prefix := range []string{"https://", "http://", "git+ssh://", "ssh://"} {
		if strings.HasPrefix(ns, prefix) {
			ns = strings.TrimPrefix(ns, prefix)
			hasScheme = true
			break
		}
	}
	ns = normalizeSSHHost(ns, hasScheme)
	ns = strings.TrimSuffix(ns, ".git")
	// drop a trailing "/<name>" segment. Package.resolved identities are lowercased
	// while the repo path may be mixed-case (e.g. github.com/Apple/Swift-NIO vs
	// identity swift-nio), so compare case-insensitively.
	if name != "" {
		if idx := strings.LastIndex(ns, "/"); idx >= 0 && strings.EqualFold(ns[idx+1:], name) {
			ns = ns[:idx]
		}
	}
	return ns
}

// normalizeSSHHost takes a source location with any URL scheme already removed and
// drops the user from the host ("git@github.com/..." -> "github.com/..."). For
// locations that had no scheme it also turns the scp-like "host:path" form into
// "host/path" ("git@github.com:apple/swift-nio.git" -> "github.com/apple/swift-nio.git").
func normalizeSSHHost(location string, hasScheme bool) string {
	host, path, hasPath := strings.Cut(location, "/")
	if !hasScheme && !strings.Contains(location, "://") {
		// scp-like syntax only applies when the ":" comes before any "/". A
		// single letter before the ":" is a Windows drive, not a host.
		if h, p, ok := strings.Cut(host, ":"); ok && len(h) > 1 {
			host = h
			if hasPath {
				path = p + "/" + path
			} else {
				path = p
			}
			hasPath = true
		}
	}
	if i := strings.LastIndex(host, "@"); i >= 0 {
		host = host[i+1:]
	}
	if !hasPath {
		return host
	}
	return host + "/" + path
}
