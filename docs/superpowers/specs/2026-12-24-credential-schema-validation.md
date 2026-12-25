# Credential schema validation

## Problem

`WithSchemaValidation` holds a credential to the JSON Schemas its `credentialSchema` names. The credential names them, so whoever wrote it chooses what the verifier reads and evaluates. At v1.15.1:

- the VC 1.1 JWT and JOSE routes read the schema beside the proof check, so a credential nobody signed made the verifier fetch a URL;
- the fetch had no time or size limit, reached private addresses and read `file://`; a remote `$ref` went the same way even with `WithSchemaLoader`;
- `{"$ref":"#"}` ended the process with a stack overflow, which `recover` does not stop; a few hundred bytes of nested `$ref` took unbounded time;
- keywords of draft 2020-12, which VC JSON Schema requires an implementation to support, were ignored.

## Requirements

- INV-01 With `WithVerifyProof`, and in `Verify`, no schema is asked for before the proof, the data model check and the context digests have passed, in every format.
- INV-02 The SDK fetches no schema. Every document, reached by `credentialSchema`, `$ref` or `$schema`, comes from the function of `WithSchemaLoader`. The JSON Schema drafts 4, 6, 7, 2019-09 and 2020-12 are built in: one named by `$ref` or `$schema` is not asked for, one named by `credentialSchema.id` is, since the author of the credential chooses that id and a draft holds subschemas that accept everything.
- INV-03 A schema that refers to itself does not end the process. A document nested deeper than 64 levels is refused, and an entry with an id the document already conformed to is not evaluated again. What else a document can cost is under "Not in scope".
- REQ-01 The loader is asked once per credential for each `credentialSchema.id` as written, fragment included, and once for each URL reached by `$ref` or `$schema`.
- REQ-02 Without a loader, a credential that names a schema is refused with `ErrNoSchemaLoader`.
- REQ-03 `ParseCredentialWithValidation` takes options, so that it can be given a loader.
- REQ-04 A schema without `$schema` is read as draft-07. This departs from VC JSON Schema §4 ("Schemas without a $schema property are not considered valid and MUST NOT be processed"), as every version so far did: the schema authen-service embeds has none. Keywords of later drafts are ignored in it. A caller refuses it in the loader.
- REQ-05 `format` is asserted under every draft. JSON Schema has an implementation leave that off until it is configured (2020-12 Validation §7.2.1, 2019-09 §7.2.2); the SDK configures it on, because VC JSON Schema §4.2.2, an example, gives a malformed `email` as Failure, and every version so far did.
- REQ-06 `credentialSchema.id` that is not an absolute URL is an error, and nothing is read.
- REQ-07 At `Verify` each document read is held to the digest `relatedResource` states for its URL (VC Data Model 2.0 §5.3): `ErrRelatedResourceMismatch`.
- REQ-08 The error of a mismatch names up to 10 members by JSON Pointer, each with the keyword (for `propertyNames` the name alone), and never a value of the credential. An error of the loader is wrapped.
- REQ-09 An entry of a type other than `JsonSchema` and `JsonSchemaValidator2018` is skipped; v1.15.1 validated every entry. VC-JOSE-COSE §5.4 requires it for JOSE and COSE, and the other formats follow.
- REQ-10 A document that does not conform is `ErrSchemaMismatch`. Any other error means that no judgement was reached. So Failure and Indeterminate of VC JSON Schema §4.2 can be told apart. A schema that refers to itself without end is the latter, except where the evaluator counts the reference as a failed branch and goes on: under `not` or `if`, and in `anyOf`, `oneOf` or `contains` when what else matches is enough.

## Acceptance

| # | Given | Then |
|---|---|---|
| 1 | each format, a proof that does not hold, a counting loader | the proof's error, 0 calls |
| 2 | each format, a valid proof, a schema that does not match | `credential validation failed`, 1 call |
| 3 | `$ref` with the right digest, a wrong one, a loader that fails | passes; `ErrRelatedResourceMismatch`; the loader's error by `errors.Is` |
| 4 | no loader, `Verify` and `ParseCredentialWithValidation` | `ErrNoSchemaLoader` |
| 4a | an id that names a published draft, with and without a fragment, a loader that refuses it | the loader's error, 1 call |
| 4b | 65 nested levels; 20,000 entries with one id | refused; within seconds |
| 4c | an accepted id, then the same document with another fragment, a loader that refuses that one | the loader's error, 2 calls |
| 5 | `{"$ref":"#"}`, the same under `allOf`, under `propertyNames`, after 11 mismatches, under `not` | an error that is not `ErrSchemaMismatch`, but valid under `not`; the process goes on |
| 6 | `unevaluatedProperties`, `dependentRequired`, `prefixItems` under 2020-12 | applied |
| 7 | a wrong value under each of seven keywords | the error holds the pointer, not the value |

## Not in scope

- `digestSRI` on the `credentialSchema` entry is not checked. VC JSON Schema §4.1 recommends it; the MUST of VC Data Model 2.0 §5.3 is for `relatedResource`.
- `$id`, which VC JSON Schema §3.1.1 requires in a schema, is not demanded.
- A digest stated for a published draft that only `$ref` or `$schema` names is not compared: the copy in the evaluator is used. For a draft that `credentialSchema.id` names, the loader's bytes are compared with the digest, but the credential is held to the copy in the evaluator. Likewise, when two ids differ only in the fragment, the document returned first is used for both.
- `pattern` is a Go regular expression, not ECMA-262 (JSON Schema core §6.4, SHOULD); `idn-email`, `idn-hostname` and unknown formats are not checked.
- `JsonSchemaCredential` is skipped as an unknown type.
- No limit on what a schema costs to evaluate. The loader returns only schemas the verifier trusts, as `WithContextLoader` does for contexts. The document has a part in that cost: against a schema that refers to itself more than once for the same member (two branches of `anyOf`, `if` and `then`, `properties` and `patternProperties`, a `$ref` beside them), time and memory at least double with each level it nests, and the evaluator keeps every failed branch (20 levels: 2.6 s, 5.6 GB allocated). The godoc and README say not to trust such a schema. Under `uniqueItems` the evaluator compares every pair of items whose hashes are equal, and nested arrays can be written so that all are: 40,000 items in 1.2 MB took 3 to 6 s. The caller limits the size of the credential. A step budget was tried and dropped: it has to price the evaluator's work from outside, and each version let some schema run for tens of seconds or refused ordinary credentials.

## Compatibility

A caller of `WithSchemaValidation` without a loader must add one. A caller that passes a loader for a schema without `$ref` changes nothing. What else changes is listed in the README under "Behaviour changes since v1.15.0".
