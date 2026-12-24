// Package legacydoc is what vc.WithLegacyDocuments and vp.WithLegacyDocuments
// let Verify read beside the standard forms. vc and vp call it alike, so the
// two options cannot drift apart. It is removed with those options in a later
// minor release.
package legacydoc

import (
	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/legacyctx"
)

// Options returns the proof options and the JSON-LD options a verification
// runs with.
//
// Without the option (accepts false) it returns jsonld unchanged and no proof
// option: Verify reads only the standard forms. With it, the returned options also serve the
// @context spellings SDK v1.15.1 and earlier bundled
// (processor.JSONLDOptions.LegacyContextSpellings), and a proof that does not
// verify over the standard form is checked over the old ones, the lossy hex
// form only when every proof is a legacy hex one (hex true).
//
// The old forms run a processor that drops what it cannot read, so the caller
// passes contextgate.Check with these options before it checks the proof.
func Options(accepts, hex bool, jsonld processor.JSONLDOptions) ([]jsonmap.ProofVerifyOpt, processor.JSONLDOptions) {
	if !accepts {
		return nil, jsonld
	}
	return []jsonmap.ProofVerifyOpt{
		jsonmap.WithLossyLegacyHex(hex),
		jsonmap.WithLegacyCanonicalForm(true),
	}, jsonld.LegacyContextSpellings(legacyctx.New())
}
