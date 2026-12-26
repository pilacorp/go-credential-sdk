// Package didsource decides where the DIDs of one vc or vp call are read from.
// Both packages keep a Source in their options, so the rule is one.
package didsource

import (
	verificationmethod "github.com/pilacorp/go-credential-sdk/credential/common/verification-method"
)

// Source collects what the options of one call say, in their order. The last
// source named is used. An empty URL names none: it is a setting that was lost,
// so when nothing else is named every lookup fails instead of asking a default
// the caller did not choose.
type Source struct {
	named    verificationmethod.ResolverProvider
	emptyURL bool
	fallback verificationmethod.ResolverProvider
}

// UseURL is WithBaseURL.
func (s *Source) UseURL(baseURL string) {
	if baseURL == "" {
		s.emptyURL = true
		return
	}
	s.named = verificationmethod.NewHTTPResolver(baseURL)
}

// UseResolver is WithResolver.
func (s *Source) UseResolver(r verificationmethod.ResolverProvider) {
	if r != nil {
		s.named = r
	}
}

// UseFallback sets what is asked in place of the default URL, when the options
// name no source and give no empty URL.
func (s *Source) UseFallback(r verificationmethod.ResolverProvider) { s.fallback = r }

// IsNamed reports whether an option named a source.
func (s *Source) IsNamed() bool { return s.named != nil }

// Resolver returns the source to ask.
func (s *Source) Resolver(defaultURL string) verificationmethod.ResolverProvider {
	switch {
	case s.named != nil:
		return s.named
	case s.emptyURL:
		return verificationmethod.NewHTTPResolver("")
	case s.fallback != nil:
		return s.fallback
	}
	return verificationmethod.NewHTTPResolver(defaultURL)
}
