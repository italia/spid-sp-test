import pathlib
import pytest
import re
import subprocess

from spid_sp_test.utils import get_xmlsec1_bin, get_xmlsec1_trusted_key_args

from . import UNSIGNED_AUTHNREQ
from . import UNSIGNED_METADATA
from . import load_authnreq

CERTS_DIR = pathlib.Path(__file__).parent / "certs"


def test_authnreq_spid():
    md = load_authnreq(
        metadata = UNSIGNED_METADATA,
        authn_request_url = UNSIGNED_AUTHNREQ
    )
    md.test_AuthnRequest_SPID()
    assert not md.errors


def test_authnreq_spid_noacs_url():
    _authn_req = re.sub(
        r'AssertionConsumerServiceURL=".*"', "", UNSIGNED_AUTHNREQ.decode()
    )
    md = load_authnreq(
        metadata = UNSIGNED_METADATA,
        authn_request_url = _authn_req.encode()
    )
    md.test_AuthnRequest_SPID()
    _errors = [err['test'] for err in md.errors]
    assert 'The AssertionConsumerServiceURL attribute MUST be present' in _errors
    assert 'The AssertionConsumerServiceURL attribute MUST be equal to an AssertionConsumerService Location' in _errors
    assert 'The AttributeConsumingServiceIndex attribute MUST be present' in _errors


def test_authnreq_spid_noacs_double_acs_url():
    _authn_req = re.sub(
        r'AttributeConsumingServiceIndex="0"',
        'AttributeConsumingServiceIndex="0" AssertionConsumerServiceURL="https://that-thing.net"',
        UNSIGNED_AUTHNREQ.decode()
    )
    with pytest.raises(Exception):
        md = load_authnreq(
            metadata = UNSIGNED_METADATA,
            authn_request_url = _authn_req.encode()
        )

def test_authnreq_spid_noacs_double_acs_faulty():
    _authn_req = re.sub(
        r'AssertionConsumerServiceURL=".*"',
        'AttributeConsumingServiceIndex="0" AssertionConsumerServiceURL=""',
        UNSIGNED_AUTHNREQ.decode()
    )
    md = load_authnreq(
        metadata = UNSIGNED_METADATA,
        authn_request_url = _authn_req.encode()
    )
    md.test_AuthnRequest_SPID()
    _errors = [err['test'] for err in md.errors]
    assert 'The AssertionConsumerServiceURL attribute MUST have a value' in _errors
    assert 'The AssertionConsumerServiceURL attribute MUST be equal to an AssertionConsumerService Location' in _errors


def cert_body(name):
    pem = (CERTS_DIR / f"{name}_crt.pem").read_text()
    return re.search(r"BEGIN CERTIFICATE-----(.*?)-----END", pem, re.S).group(1)


def signed_authnreq(name, tmp_path):
    """UNSIGNED_AUTHNREQ signed with a key of tests/certs, its certificate inside"""
    signature = f"""</saml:Issuer>
<ds:Signature>
    <ds:SignedInfo>
        <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
        <ds:Reference URI="#id-SnKShnfyySFgj04dH">
            <ds:Transforms>
                <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
                <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
            </ds:Transforms>
            <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
            <ds:DigestValue/>
        </ds:Reference>
    </ds:SignedInfo>
    <ds:SignatureValue/>
    <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_body(name)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
</ds:Signature>"""
    template = tmp_path / "template.xml"
    template.write_bytes(
        UNSIGNED_AUTHNREQ.replace(b"</saml:Issuer>", signature.encode())
    )
    return subprocess.check_output(
        [
            get_xmlsec1_bin(),
            "--sign",
            "--id-attr:ID",
            "urn:oasis:names:tc:SAML:2.0:protocol:AuthnRequest",
            *get_xmlsec1_trusted_key_args().split(),
            "--privkey-pem",
            f"{CERTS_DIR}/{name}_key.pem",
            str(template),
        ]
    )


def metadata_with_signing_certs(*names):
    descriptors = ""
    for name in names:
        descriptors += (
            '<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data>'
            f"<ds:X509Certificate>{cert_body(name)}</ds:X509Certificate>"
            "</ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
        )
    return UNSIGNED_METADATA.replace(
        b"<md:SingleLogoutService", descriptors.encode() + b"<md:SingleLogoutService"
    )


@pytest.mark.parametrize(
    "metadata_certs, valid",
    [(["pub"], True), (["priv", "pub"], True), (["priv"], False)],
    ids=["declared", "second-declared", "not-declared"],
)
def test_authnreq_post_signature_uses_metadata_cert(metadata_certs, valid, tmp_path):
    md = load_authnreq(
        metadata=metadata_with_signing_certs(*metadata_certs),
        authn_request_url=signed_authnreq("pub", tmp_path),
    )
    md.test_xmldsig()
    assert [err["test"] for err in md.errors] == (
        [] if valid else ["AuthnRequest Signature validation"]
    )
