package credentialstatus

// StatusListCredentialSubject represents the credentialSubject of the
// status list credential, including the encoded bitstring list. Fill it
// only from a list whose proof, issuer and validity period you have checked:
// CheckBitStatus and IsRevoked check none of them. Client.VerifyAndCheckStatus
// checks them and reads the bit.
type StatusListCredentialSubject struct {
	EncodedList   string `json:"encodedList"`
	ID            string `json:"id"`
	StatusPurpose string `json:"statusPurpose"`
	Type          string `json:"type"`
}
