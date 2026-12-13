
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from jwcrypto import jwk, jws
from jwcrypto.common import json_encode
from oauth2_provider.settings import oauth2_settings


def sign_json(payload):
    """Sign a payload using the configured OIDC RSA private key and return a compact JWS."""

    algorithms = getattr(settings, "JWT_JWS_ALGORITHMS", ["RS256"])
    alg = algorithms[0] if isinstance(algorithms, (list, tuple)) else algorithms

    private_key_pem = getattr(oauth2_settings, "OIDC_RSA_PRIVATE_KEY", None)
    if not private_key_pem:
        raise ImproperlyConfigured("Missing OIDC_RSA_PRIVATE_KEY in settings")

    key = jwk.JWK.from_pem(private_key_pem.encode("utf-8"))

    jws_token = jws.JWS(payload=payload)
    jws_token.add_signature(
        key=key,
        alg=alg,
        protected=json_encode({"alg": alg, "kid": key.thumbprint()}),
    )

    return {"signature": jws_token.serialize(compact=True)}

