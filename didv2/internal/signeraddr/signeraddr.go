// Package signeraddr reads the address a signer.SignerProvider says it signs for.
// Callers implement the interface, so the string can be anything, and
// common.HexToAddress makes some address of any string: 0x0…0 of "".
package signeraddr

import (
	"fmt"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pilacorp/go-credential-sdk/didv2/internal/errtext"
	"github.com/pilacorp/go-credential-sdk/didv2/signer"
)

// Of returns the address of s, or an error when GetAddress gives none. role
// names the signer in the error, as in "issuer signer".
func Of(role string, s signer.SignerProvider) (common.Address, error) {
	addr := s.GetAddress()
	if !common.IsHexAddress(addr) {
		return common.Address{}, fmt.Errorf("%s address %s is not an Ethereum address: GetAddress must return 0x and 40 hex digits",
			role, errtext.Quote(addr))
	}

	return common.HexToAddress(addr), nil
}

// Require refuses a signer that does not sign for addr, an address the caller
// has checked.
func Require(role string, s signer.SignerProvider, addr string) error {
	account, err := Of(role, s)
	if err != nil {
		return err
	}
	if account != common.HexToAddress(addr) {
		return fmt.Errorf("%s %s does not sign for %s: pass the signer of the second address, or correct that address",
			role, errtext.Quote(s.GetAddress()), errtext.Quote(addr))
	}

	return nil
}
