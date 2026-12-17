# Reviewing PyJWT configuration

Use the development branch and enable Python syntax analysis. The scanner
parses source without executing the application or importing jwt.

~~~sh
npm run scan -- tests/kdf-development --python-syntax python
npm run --silent scan -- tests/kdf-development --python-syntax python --format json
~~~

For each matching inventory location, read dataFlow.jwt. Consider this source-only example.

~~~python
import jwt
jwt.decode(token, key, algorithms=["RS256"],
           options={"verify_signature": False, "require": ["exp"]})
~~~

The scanner reports RS256, disabled signature verification, and exp in
requiredClaims. The signature-verification-disabled warning calls for review
of whether untrusted claims influence authorization. Requiring exp establishes
a presence requirement. It does not establish that the expiry time was checked.
An omitted verify_exp stays omitted in the report.

## Reading the fields

| Field | Meaning |
| --- | --- |
| algorithms, algorithmSelection | Recognized names from encode or the decode allowlist. An encode header alg takes precedence. The name none triggers unsigned-algorithm-selected. |
| verifySignature | Explicit verify_signature setting on decode or decode_complete. False triggers signature-verification-disabled. |
| claimChecks | Explicit verify_exp, verify_nbf, verify_iat, verify_aud, verify_iss, verify_sub and verify_jti settings. False produces a claim-specific warning. |
| requiredClaims, requiredClaimsStatus | Recognized registered names from options.require. Custom names are withheld and mark the list unknown. |
| claimArguments | Presence of audience, issuer and subject keywords. Values are withheld. |
| strictAudience | Explicit strict_aud option. |

An omitted field setting means the call supplied no explicit value. Unknown
means the scanner could not fully resolve the expression. A partially known
list can retain recognized names. Enabled describes a source setting only.
A disabled check can be intentional for inspection. Trace how the application
uses the decoded data before making a security decision.

## Bounds

Supports resolved module functions, aliases and PyJWT instance calls. Handles
inline literals, selected single-use local assignments, the first four positional
arguments and keyword arguments. Dynamic unpacking can obscure earlier settings.
Reused dictionaries, instance constructor defaults, runtime keys, legacy verify
arguments and provider versions require manual review. The jwt import alone
cannot identify the installed distribution. The scanner makes no inference of
effective defaults, valid tokens, successful verification or PQ protection.
Warnings are inventory annotations and do not grant readiness credit.

See the [PyJWT API reference](https://pyjwt.readthedocs.io/en/stable/api.html)
for provider semantics. Run npm run test:api to reproduce the regression checks.
