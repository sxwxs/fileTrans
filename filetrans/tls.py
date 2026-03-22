from __future__ import annotations

import ssl

from .config import TLS_CERT_FILE, TLS_KEY_FILE, ensure_config_dir

CERT_PEM = """-----BEGIN CERTIFICATE-----
MIIDCTCCAfGgAwIBAgIUR0/3LyvQRCio+bLy9zgSLTipKZ4wDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJZmlsZXRyYW5zMB4XDTI2MDMxNjE0MDQ0NVoXDTM2MDMx
MzE0MDQ0NVowFDESMBAGA1UEAwwJZmlsZXRyYW5zMIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAtp9Ic8tfN4Cx61vLo31j3sm9bB8QtICfN1fO3vRzEIuc
CgbJeEAB8TiTeXICYgElu8ffK2knacwM2iL2DEVIV1YAZIWkAjFOoNK2jY0XAFI0
scQEEl1pMGt/euHY/SvZbfRYhumgFmy+ECsm+FPu6vla8WOsVCsRcRZxaWjcbREE
+JsZ6kgE9y9Bbu++rUhUAGlmPSUTeQlaHVZnL2JQbfpr+zo+A34bueKQgd1p1b++
vhnG+PID5wGzwDqywcIbQIOSPnPGR7PKGZtyR+4311bpgbxG73tZzIe5IdHW0/PC
naalVh33yvOYEyIAdWxdHISohPhupOMaF55xKMKnIwIDAQABo1MwUTAdBgNVHQ4E
FgQUYePFonqnZSMdX4OfFHVFBkfA3w0wHwYDVR0jBBgwFoAUYePFonqnZSMdX4Of
FHVFBkfA3w0wDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEALROO
Pk5Ufv3jU4WGUrrUmTl1sem4vvvxfXdryKKUS5S/qJ3q2YUxR7JsgMiUirE6Ac2F
nNXVfJ8HJ4B+/IAzTQSzVY80GoFnZf+LaNtRWESgrPIhO/8Ke5eUEYeZORIPSCY8
dIa8YGh8lv/3Tfl+0bhX0gv/+30KBRbrVphhxHV8UAJnbp05FC0V7z8CpwRuTnv3
tWPIqpr6dY5tsIAWu6u7dm5GzcZABB0ZWwhfm1NfC3ioC7wHQVOmMzOcJ5Ls0qxM
WlGw738Yw4OBWduiDmMUv8Tzq5C4ev61krWi9fwbrq8HGRwAaCI03MHm700Ko3ZG
dZNsWG7+HYpAHYzNdg==
-----END CERTIFICATE-----
"""

KEY_PEM = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC2n0hzy183gLHr
W8ujfWPeyb1sHxC0gJ83V87e9HMQi5wKBsl4QAHxOJN5cgJiASW7x98raSdpzAza
IvYMRUhXVgBkhaQCMU6g0raNjRcAUjSxxAQSXWkwa3964dj9K9lt9FiG6aAWbL4Q
Kyb4U+7q+VrxY6xUKxFxFnFpaNxtEQT4mxnqSAT3L0Fu776tSFQAaWY9JRN5CVod
VmcvYlBt+mv7Oj4Dfhu54pCB3WnVv76+Gcb48gPnAbPAOrLBwhtAg5I+c8ZHs8oZ
m3JH7jfXVumBvEbve1nMh7kh0dbT88KdpqVWHffK85gTIgB1bF0chKiE+G6k4xoX
nnEowqcjAgMBAAECggEAD+Sh0g3/bd2h3klBWiuV7vQgq5GyivrsoEzggI/GmciE
nmzDyNbNNHiHgRi2c2AFMCfvWKBQoUj0T2GehyfaaVtfMmBdCyHOZXmhEIWYXFtL
IbNc5VpCxsd8My4Hi9Tumb6bm7YmS/1PtymCPTdUwhdMXlidzT9oR6671QAeutEL
whUvCVCVHA11gsT+1Akd2/TElfjTt+pWTrrJTl+Z8TB1vlXeUx7bx4MuB78RUYWS
SElz85T95QNoZoUsSSJCb6J61Vpbo+oi5DQ9SvEzBmNC9jDp0enJ5WNtTyfQESor
JL6T/QH6pxR0n+cJYGwfPXQakcuHOyqrtHy1bcE56QKBgQD9QLdfdyUnUFBA/UI6
XdwQLh01hVLOoJAu2JaMs8L91U2XXOD2bCzQeeQh+7Svh9c7ZgWII433rA+pg0tL
BXVJZVDKR9y5ZablqOrN2LaOaSJk5wRFLM+Q/45UtnAZwx4nd9C6RZHi3PcLwvvT
Ai4F/CrRXa3+BqFhMb98/BQEewKBgQC4mmzkA1hwazdaveoKHDZAOjj0j89//ibL
qT36WAhtsZctOuyPyeT4G1jq26j7oUlcUrosbeOiNlqJFeHWF+KkTZGDAWBQT2CL
MbA9Dok9xUTF5C2gdUjvMQ14JIDbKXctXRnoetutd7uc+MBYEe76E7NRLViIVL1u
KGTZRI3LeQKBgF9um6slwqJl6VgUF3jXFa4jMm6QpvumFa8RfunWc4wjbPG01jEF
4n1M8WK87wGWNszzTPJYM485D03ZY+4JSIE35JHVMp/KZnH0jUa0e1Z+168ePsWy
dSU2p/PUK7oJhLtqswT+YlMS4SVVfH+vOpiWxavPmVk4Nmfhzz7R3tkxAoGAKC5s
z0CvKmEb/mNiIus7H8XMiecXmlt+pEvlUq2AwCesqUqvHSkr7pk9RHmlkYfsyOy0
22Db8H32POqHaqtuSKcdqi9NgI2WjRW2r8OPOePLcWuWRtvgkTfTH7iKV6nx5+zg
68p6MIrkSmmWrFTS+Jn7KQs+vwX66ZRfRy910bkCgYEAn/B/NtmGKm3JjjgHvce2
TNVnfOpZRvOFfnN8Y6d5ygIGZgAnAgDKzrV1GAYTzvJrLT/GV711VNoTj2qQtqMx
sXZh8z+i5+5ncpPUFZGQqk7K1ystJpzyOO6CiKa7BblRKlP5FYPalejE0sXCQj8x
e3rBSJbYDQ/YdKmpXaGliU0=
-----END PRIVATE KEY-----
"""


def ensure_tls_material() -> tuple[str, str]:
    ensure_config_dir()
    if not TLS_CERT_FILE.exists():
        TLS_CERT_FILE.write_text(CERT_PEM, encoding="utf-8")
    if not TLS_KEY_FILE.exists():
        TLS_KEY_FILE.write_text(KEY_PEM, encoding="utf-8")
    return str(TLS_CERT_FILE), str(TLS_KEY_FILE)


def create_server_context() -> ssl.SSLContext:
    cert_path, key_path = ensure_tls_material()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=cert_path, keyfile=key_path)
    return context


def create_client_context() -> ssl.SSLContext:
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    context.check_hostname = False
    context.load_verify_locations(cadata=CERT_PEM)
    return context

