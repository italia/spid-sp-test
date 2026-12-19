import base64
import codecs
import pytest
import re
import urllib.parse
import zlib

from . import UNSIGNED_AUTHNREQ
from . import UNSIGNED_METADATA
from . import get_authnreq_check
from . import load_authnreq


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


@pytest.mark.parametrize("bom", [b"", codecs.BOM_UTF8], ids=["no-bom", "bom"])
def test_authnreq_redirect_xsd(bom, tmp_path):
    # on a single line: xmlschema takes a one-line string that does not start
    # with "<" for a path
    xml = UNSIGNED_AUTHNREQ.strip().replace(b"\n", b"")
    deflated = zlib.compress(bom + xml)[2:-4]
    query = urllib.parse.urlencode(
        {
            "SAMLRequest": base64.b64encode(deflated).decode(),
            "RelayState": "/",
            "SigAlg": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
            "Signature": "unused",
        }
    )
    redirect = tmp_path / "authn.url"
    redirect.write_text(f"https://localhost:8080/sso?{query}")

    md = get_authnreq_check(UNSIGNED_METADATA, f"file://{redirect}")
    md.test_xsd()
    assert not md.errors
