# Development-only static input. No tokens, keys or provider installation needed.
import jwt as tokens
from jwt import decode as read

tokens.encode(payload, key, "HS256")
tokens.encode(payload, key, algorithm="RS256", headers={"alg": "ES256"})
algorithms = ["RS256", "PS256"]
options = {"verify_signature": True, "verify_exp": True, "verify_aud": False,
           "require": ["exp", "iss"], "strict_aud": True}
read(token, key, algorithms, options, audience="private-audience", issuer=issuer)
tokens.PyJWT().decode_complete(token, algorithms=["none"], options={"verify_signature": False})
tokens.decode(token, algorithms=runtime, options={"verify_exp": False, **dynamic})
tokens.decode(token, options={**dynamic, "verify_exp": False, "verify_iss": True})
tokens.decode(token, options={"require": ["sub", "private-claim"], "verify_sub": False})
