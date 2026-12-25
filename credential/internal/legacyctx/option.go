package legacyctx

// ProofOption returns the jsonmap.ProofVerifyOpt that also reads the old
// canonical forms, the lossy hex one when lossyHex is set. Set by jsonmap's init,
// so that package exports no option for it.
var ProofOption func(lossyHex bool) any
