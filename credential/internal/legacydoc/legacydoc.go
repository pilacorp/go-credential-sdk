// Package legacydoc is what vc.WithLegacyDocuments and vp.WithLegacyDocuments
// let Verify read beside the standard forms. vc and vp call it alike, so the
// two options cannot drift apart. It is removed with those options in a later
// minor release.
package legacydoc

import (
	"fmt"
	"strings"

	"github.com/pilacorp/go-credential-sdk/credential/common/jsonmap"
	"github.com/pilacorp/go-credential-sdk/credential/common/processor"
	"github.com/pilacorp/go-credential-sdk/credential/internal/diproof"
	"github.com/pilacorp/go-credential-sdk/credential/internal/ldproc"
	"github.com/pilacorp/go-credential-sdk/credential/internal/legacyctx"
	"github.com/pilacorp/go-credential-sdk/credential/internal/nquads"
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
		legacyctx.ProofOption(hex).(jsonmap.ProofVerifyOpt),
	}, jsonld.LegacyContextSpellings(legacyctx.New())
}

// OnlyLegacyHexProofs reports whether the document has a proof and every
// proof is the legacy hex form SDK v1.10.0 and earlier issued: a
// DataIntegrityProof with cryptosuite ecdsa-rdfc-2019 whose proofValue is not
// multibase (verifyECDSA's legacy path).
//
// It serves only documents and records of SDK v1.15.1 and earlier, and is
// removed together with vc.WithLegacyDocuments in a later minor release.
func OnlyLegacyHexProofs(m *jsonmap.JSONMap) bool {
	proofs := diproof.RawList((*m)["proof"])
	if len(proofs) == 0 {
		return false
	}
	for _, raw := range proofs {
		p, ok := raw.(map[string]interface{})
		if !ok {
			return false
		}
		typ, _ := p["type"].(string)
		suite, _ := p["cryptosuite"].(string)
		pv, _ := p["proofValue"].(string)
		if typ != jsonmap.DataIntegrityProof || suite != jsonmap.ECDSARDFC2019 || pv == "" ||
			strings.HasPrefix(pv, jsonmap.MultibaseBase58BTCPrefix) || strings.HasPrefix(pv, "u") {
			return false
		}
	}
	return true
}

// LegacyDigest returns the SHA-256 digest SDK v1.15.1 and earlier gave the full
// JSONMap, proof included. They picked the canonicalizer by the first proof's
// proofValue alone, so this does not use HasMultibaseProof, which reads the
// proof type too. jsonld is LegacyCanonicalizeDocument's.
//
// It serves only documents and records of SDK v1.15.1 and earlier, and is
// removed together with vc.WithLegacyDocuments in a later minor release.
func LegacyDigest(m *jsonmap.JSONMap, jsonld ...processor.JSONLDOptions) ([]byte, error) {
	doc, err := m.ToMap()
	if err != nil {
		return nil, err
	}
	canonicalize := ldproc.LegacyCanonicalizeDocument
	if proof, ok := firstProof(m); ok {
		pv, _ := proof["proofValue"].(string)
		if strings.HasPrefix(pv, jsonmap.MultibaseBase58BTCPrefix) || strings.HasPrefix(pv, "u") {
			canonicalize = ldproc.LegacyCanonicalize
		}
	}
	canonicalDoc, err := canonicalize(doc, jsonld...)
	if err != nil {
		return nil, fmt.Errorf("failed to canonicalize document: %w", err)
	}
	// Those releases hashed an empty form too; the value is shared by every
	// such credential, so it finds no one record.
	if len(canonicalDoc) == 0 {
		return nil, nquads.ErrEmpty
	}
	return processor.ComputeDigest(canonicalDoc)
}

// firstProof returns the proof the releases that hashed this form read: the
// first of a []interface{}, or the member itself.
func firstProof(m *jsonmap.JSONMap) (map[string]interface{}, bool) {
	raw := (*m)["proof"]
	if arr, ok := raw.([]interface{}); ok && len(arr) > 0 {
		raw = arr[0]
	}
	proof, ok := raw.(map[string]interface{})
	return proof, ok
}
