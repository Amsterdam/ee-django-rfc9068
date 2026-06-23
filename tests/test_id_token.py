import base64
import json
from time import time
from unittest import TestCase
from unittest.mock import Mock

from rfc9068 import (
    AudienceValidatorInterface,
    ExpirationValidatorInterface,
    IssuerValidatorInterface,
    SignatureValidatorInterface,
)
from rfc9068.parser import PadderInterface, SignatureParserInterface
from rfc9068.payload import InvalidAudienceError

from django_rfc9068.id_token import (
    AuthTimeValidator,
    HeaderParser,
    HeaderParserInterface,
    IDTokenParser,
    IDTokenParserInterface,
    IDTokenValidator,
    IDTokenValidatorFactory,
    InvalidAuthTimeError,
    InvalidHeaderError,
    InvalidIssuedAtError,
    InvalidNonceError,
    InvalidPayloadError,
    InvalidSubjectError,
    IssuedAtValidator,
    JWTHeader,
    NonceValidator,
    NonceValidatorInterface,
    ParsedIDToken,
    Payload,
    PayloadParser,
    PayloadParserInterface,
    RefreshedAudienceValidator,
    RefreshedNonceValidator,
    SubjectValidator,
)


class TestHeaderParser(TestCase):
    def setUp(self) -> None:
        self.parse = HeaderParser()

    def test_header_parser(self) -> None:
        header = base64.urlsafe_b64encode(
            json.dumps({"typ": "JWT", "alg": "RS256", "kid": "1234"}).encode(),
        )

        parsed_header = self.parse(header.decode())
        self.assertIsInstance(parsed_header, JWTHeader)

    def test_header_parser_fails_when_header_is_empty(self) -> None:
        header = base64.urlsafe_b64encode(
            json.dumps({}).encode(),
        )

        with self.assertRaises(InvalidHeaderError) as context:
            self.parse(header.decode())

        self.assertIn("""typ
  Field required""", str(context.exception))
        self.assertIn("""alg
  Field required""", str(context.exception))
        self.assertIn("""kid
  Field required""", str(context.exception))

    def test_header_parser_fails_when_typ_is_incorrect(self) -> None:
        header = base64.urlsafe_b64encode(
            json.dumps({"typ": "TWJ", "alg": "RS256", "kid": "1234"}).encode(),
        )

        with self.assertRaises(InvalidHeaderError) as context:
            self.parse(header.decode())

        self.assertIn("""typ
  Input should be 'JWT'""", str(context.exception))

    def test_header_parser_fails_when_alg_is_incorrect(self) -> None:
        header = base64.urlsafe_b64encode(
            json.dumps({"typ": "JWT", "alg": "HS256", "kid": "1234"}).encode(),
        )

        with self.assertRaises(InvalidHeaderError) as context:
            self.parse(header.decode())

        self.assertIn("""alg
  Input should be 'RS256'""", str(context.exception))

    def test_header_parser_fails_when_kid_is_incorrect(self) -> None:
        header = base64.urlsafe_b64encode(
            json.dumps({"typ": "JWT", "alg": "RS256", "kid": 1234}).encode(),
        )

        with self.assertRaises(InvalidHeaderError) as context:
            self.parse(header.decode())

        self.assertIn("""kid
  Input should be a valid string""", str(context.exception))

    def test_header_parser_fails_when_typ_is_missing(self) -> None:
        header = base64.urlsafe_b64encode(
            json.dumps({"alg": "RS256", "kid": "1234"}).encode(),
        )

        with self.assertRaises(InvalidHeaderError) as context:
            self.parse(header.decode())

        self.assertIn("""typ
  Field required""", str(context.exception))

    def test_header_parser_fails_when_alg_is_missing(self) -> None:
        header = base64.urlsafe_b64encode(
            json.dumps({"typ": "JWT", "kid": "1234"}).encode(),
        )

        with self.assertRaises(InvalidHeaderError) as context:
            self.parse(header.decode())

        self.assertIn("""alg
  Field required""", str(context.exception))

    def test_header_parser_fails_when_kid_is_missing(self) -> None:
        header = base64.urlsafe_b64encode(
            json.dumps({"typ": "JWT", "alg": "RS256"}).encode(),
        )

        with self.assertRaises(InvalidHeaderError) as context:
            self.parse(header.decode())

        self.assertIn("""kid
  Field required""", str(context.exception))


class TestPayloadParser(TestCase):
    def setUp(self) -> None:
        self.parse = PayloadParser()

    def test_payload_parser_all_fields_multiple_audiences(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "sub": "1234",
                "aud": ["our_audience", "another_audience"],
                "exp": 1778663020,
                "iat": 1778662720,
                "email": "me@example.com",
                "auth_time": 1778662721,
                "nonce": "noncense",
                "acr": "1",
                "amr": ["mfa", "otp"],
                "azp": "django-rfc9068",
            }).encode(),
        )

        parsed_payload = self.parse(payload.decode())
        self.assertIsInstance(parsed_payload, Payload)

    def test_payload_parser_all_fields_single_audience(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "sub": "1234",
                "aud": "our_audience",
                "exp": 1778663020,
                "iat": 1778662720,
                "email": "me@example.com",
                "auth_time": 1778662721,
                "nonce": "noncense",
                "acr": "1",
                "amr": ["mfa", "otp"],
                "azp": "django-rfc9068",
            }).encode(),
        )

        parsed_payload = self.parse(payload.decode())
        self.assertIsInstance(parsed_payload, Payload)

    def test_payload_parser_minimum_fields_single_audience(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "sub": "1234",
                "aud": "our_audience",
                "exp": 1778663020,
                "iat": 1778662720,
                "email": "me@example.com",
            }).encode(),
        )

        parsed_payload = self.parse(payload.decode())
        self.assertIsInstance(parsed_payload, Payload)

    def test_payload_parser_accepts_extra_fields(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "sub": "1234",
                "aud": "our_audience",
                "exp": 1778663020,
                "iat": 1778662720,
                "email": "me@example.com",
                "auth_time": 1778662721,
                "nonce": "noncense",
                "acr": "1",
                "amr": ["mfa", "otp"],
                "azp": "django-rfc9068",
                "unspecified": "unspecified",
                "extra": "extra",
            }).encode(),
        )

        parsed_payload = self.parse(payload.decode())
        self.assertIsInstance(parsed_payload, Payload)

    def test_payload_parser_fails_when_iss_is_missing(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "sub": "1234",
                "aud": "our_audience",
                "exp": 1778663020,
                "iat": 1778662720,
                "email": "me@example.com",
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""iss
  Field required""", str(context.exception))

    def test_payload_parser_fails_when_iss_is_not_url(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "arbitrary value",
                "sub": "1234",
                "aud": "our_audience",
                "exp": 1778663020,
                "iat": 1778662720,
                "email": "me@example.com",
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""iss
  Input should be a valid URL, relative URL without a base""", str(context.exception))

    def test_payload_parser_fails_when_sub_is_missing(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "aud": "our_audience",
                "exp": 1778663020,
                "iat": 1778662720,
                "email": "me@example.com",
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""sub
  Field required""", str(context.exception))

    def test_payload_parser_fails_when_sub_is_incorrect_type(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "sub": 1234,
                "aud": "our_audience",
                "exp": 1778663020,
                "iat": 1778662720,
                "email": "me@example.com",
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""sub
  Input should be a valid string""", str(context.exception))

    def test_payload_parser_fails_when_aud_is_missing(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "sub": "1234",
                "exp": 1778663020,
                "iat": 1778662720,
                "email": "me@example.com",
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""aud
  Field required""", str(context.exception))

    def test_payload_parser_fails_when_aud_type_is_integer(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "aud": 1234,
                "sub": "1234",
                "exp": 1778663020,
                "iat": 1778662720,
                "email": "me@example.com",
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""aud.str
  Input should be a valid string""", str(context.exception))
        self.assertIn("""aud.list[str]
  Input should be a valid array""", str(context.exception))

    def test_payload_parser_fails_when_aud_type_is_integer_list(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "aud": [1234],
                "sub": "1234",
                "exp": 1778663020,
                "iat": 1778662720,
                "email": "me@example.com",
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""aud.str
  Input should be a valid string""", str(context.exception))
        self.assertIn("""aud.list[str].0
  Input should be a valid string""", str(context.exception))

    def test_payload_parser_fails_when_aud_type_is_mixed_type_list(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "aud": [1234, "our_adience"],
                "sub": "1234",
                "exp": 1778663020,
                "iat": 1778662720,
                "email": "me@example.com",
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""aud.str
  Input should be a valid string""", str(context.exception))
        self.assertIn("""aud.list[str].0
  Input should be a valid string""", str(context.exception))

    def test_payload_parser_fails_when_exp_is_missing(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "aud": ["our_adience"],
                "sub": "1234",
                "iat": 1778662720,
                "email": "me@example.com",
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""exp
  Field required""", str(context.exception))

    def test_payload_parser_fails_when_exp_is_string(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "aud": ["our_adience"],
                "sub": "1234",
                "exp": "1778662720",
                "iat": 1778662720,
                "email": "me@example.com",
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""exp
  Input should be a valid integer""", str(context.exception))

    def test_payload_parser_fails_when_iat_is_missing(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "aud": ["our_adience"],
                "sub": "1234",
                "exp": 1778662799,
                "email": "me@example.com",
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""iat
  Field required""", str(context.exception))

    def test_payload_parser_fails_when_iat_is_string(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "aud": ["our_adience"],
                "sub": "1234",
                "exp": 1778662799,
                "iat": "1778662720",
                "email": "me@example.com",
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""iat
  Input should be a valid integer""", str(context.exception))

    def test_payload_parser_fails_when_email_is_missing(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "aud": ["our_adience"],
                "sub": "1234",
                "exp": 1778662799,
                "iat": 1778662720,
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""email
  Field required""", str(context.exception))

    def test_payload_parser_fails_when_email_is_integer(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "aud": ["our_adience"],
                "sub": "1234",
                "exp": 1778662799,
                "iat": 1778662720,
                "email": 1234,
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""email
  Input should be a valid string""", str(context.exception))

    def test_payload_parser_fails_when_email_is_not_valid(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "aud": ["our_adience"],
                "sub": "1234",
                "exp": 1778662799,
                "iat": 1778662720,
                "email": "hello",
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn(
            "value is not a valid email address: "
            "An email address must have an @-sign.",
            str(context.exception),
        )

    def test_payload_parser_fails_when_auth_time_is_string(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "sub": "1234",
                "aud": "our_audience",
                "exp": 1778663020,
                "iat": 1778662720,
                "email": "me@example.com",
                "auth_time": "1778662721",
                "nonce": "noncense",
                "acr": "1",
                "amr": ["mfa", "otp"],
                "azp": "django-rfc9068",
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""auth_time
  Input should be a valid integer""", str(context.exception))

    def test_payload_parser_fails_when_nonce_is_integer(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "sub": "1234",
                "aud": "our_audience",
                "exp": 1778663020,
                "iat": 1778662720,
                "email": "me@example.com",
                "auth_time": 1778662721,
                "nonce": 1234,
                "acr": "1",
                "amr": ["mfa", "otp"],
                "azp": "django-rfc9068",
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""nonce
  Input should be a valid string""", str(context.exception))

    def test_payload_parser_fails_when_acr_is_integer(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "sub": "1234",
                "aud": "our_audience",
                "exp": 1778663020,
                "iat": 1778662720,
                "email": "me@example.com",
                "auth_time": 1778662721,
                "nonce": "noncense",
                "acr": 1,
                "amr": ["mfa", "otp"],
                "azp": "django-rfc9068",
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""acr
  Input should be a valid string""", str(context.exception))

    def test_payload_parser_fails_when_amr_is_integer(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "sub": "1234",
                "aud": "our_audience",
                "exp": 1778663020,
                "iat": 1778662720,
                "email": "me@example.com",
                "auth_time": 1778662721,
                "nonce": "noncense",
                "acr": "1",
                "amr": 1234,
                "azp": "django-rfc9068",
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""amr
  Input should be a valid array""", str(context.exception))

    def test_payload_parser_fails_when_amr_is_integer_list(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "sub": "1234",
                "aud": "our_audience",
                "exp": 1778663020,
                "iat": 1778662720,
                "email": "me@example.com",
                "auth_time": 1778662721,
                "nonce": "noncense",
                "acr": "1",
                "amr": [1234],
                "azp": "django-rfc9068",
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""amr.0
  Input should be a valid string""", str(context.exception))

    def test_payload_parser_fails_when_azp_is_integer(self) -> None:
        payload = base64.urlsafe_b64encode(
            json.dumps({
                "iss": "https://example.com",
                "sub": "1234",
                "aud": "our_audience",
                "exp": 1778663020,
                "iat": 1778662720,
                "email": "me@example.com",
                "auth_time": 1778662721,
                "nonce": "noncense",
                "acr": "1",
                "amr": ["mfa", "otp"],
                "azp": 1234,
            }).encode(),
        )

        with self.assertRaises(InvalidPayloadError) as context:
            self.parse(payload.decode())

        self.assertIn("""azp
  Input should be a valid string""", str(context.exception))


class TestNonceValidator(TestCase):
    def setUp(self) -> None:
        self.validate = NonceValidator()

    def test_nonce_validation_fails(self) -> None:
        with self.assertRaises(InvalidNonceError):
            self.validate(
                Payload(
                    iss="https://example.com",  # ty: ignore[invalid-argument-type]
                    aud="our_audience",
                    sub="1234",
                    exp=1778662720,
                    iat=1778662720,
                    email="me@example.com",
                ),
                "nonce_value",
            )

    def test_nonce_validation_passes(self) -> None:
        self.validate(
            Payload(
                iss="https://example.com",  # ty: ignore[invalid-argument-type]
                aud="our_audience",
                sub="1234",
                exp=1778662720,
                iat=1778662720,
                email="me@example.com",
                nonce="nonce_value",
            ),
            "nonce_value",
        )


class TestIDTokenParser(TestCase):
    def setUp(self) -> None:
        self.padder = Mock(PadderInterface)
        self.header_parser = Mock(HeaderParserInterface)
        self.payload_parser = Mock(PayloadParserInterface)
        self.signature_parser = Mock(SignatureParserInterface)
        self.parse = IDTokenParser(
            self.padder,
            self.header_parser,
            self.payload_parser,
            self.signature_parser,
        )

    def test_id_token_parser(self) -> None:
        parsed_id_token = self.parse("0.1.2")
        self.assertIsInstance(parsed_id_token, ParsedIDToken)
        self.assertEqual(self.padder.call_count, 3)
        self.assertEqual(self.header_parser.call_count, 1)
        self.assertEqual(self.payload_parser.call_count, 1)
        self.assertEqual(self.signature_parser.call_count, 1)


class TestIDTokenValidator(TestCase):
    def setUp(self) -> None:
        self.id_token_parser = Mock(IDTokenParserInterface)
        self.signature_validator = Mock(SignatureValidatorInterface)
        self.issuer_validator = Mock(IssuerValidatorInterface)
        self.audience_validator = Mock(AudienceValidatorInterface)
        self.expiration_validator = Mock(ExpirationValidatorInterface)
        self.nonce_validator = Mock(NonceValidatorInterface)
        self.algorithms = ["RS256"]
        self.issuer = "https://example.com"
        self.audience = "some_audience"
        self.validate = IDTokenValidator(
            self.id_token_parser,
            self.signature_validator,
            self.issuer_validator,
            self.audience_validator,
            self.expiration_validator,
            self.nonce_validator,
            self.algorithms,
            self.issuer,
            self.audience,
        )

    def test_id_token_parser(self) -> None:
        id_token = ParsedIDToken(
            Mock(JWTHeader),
            "raw_header",
            Mock(Payload),
            "raw_payload",
            b"signature",
        )
        self.id_token_parser.return_value = id_token

        parsed_id_token = self.validate("my_id_token", "my_nonce")

        self.assertIs(id_token, parsed_id_token)

        self.id_token_parser.assert_called()
        self.signature_validator.assert_called()
        self.issuer_validator.assert_called()
        self.audience_validator.assert_called()
        self.expiration_validator.assert_called()


class TestIDTokenValidatorFactory(TestCase):
    def test_factory_produces_validator(self) -> None:
        validator = IDTokenValidatorFactory.create("https://example.com", "audience", "https://example.com/keys")
        self.assertIsInstance(validator, IDTokenValidator)


class TestSubjectValidator(TestCase):
    def setUp(self) -> None:
        self.validate = SubjectValidator()
        self.payload = Mock(Payload)
        self.payload.sub = "123"

    def test_subject_validation_fails(self) -> None:
        with self.assertRaises(InvalidSubjectError):
            self.validate(self.payload, "abc")

    def test_subject_validation_passes(self) -> None:
        self.validate(self.payload, "123")


class TestIssuedAtValidator(TestCase):
    def setUp(self) -> None:
        self.validate = IssuedAtValidator()
        self.payload = Mock(Payload)

    def test_issued_at_validation_fails(self) -> None:
        self.payload.iat = time() - 10
        with self.assertRaises(InvalidIssuedAtError):
            self.validate(self.payload)

    def test_issued_at_validation_passes(self) -> None:
        self.payload.iat = time()
        self.validate(self.payload)


class TestRefreshedAudienceValidator(TestCase):
    def setUp(self) -> None:
        self.validate = RefreshedAudienceValidator()
        self.payload = Mock(Payload)
        self.payload.aud = "123"

    def test_audience_validation_fails_str_str(self) -> None:
        with self.assertRaises(InvalidAudienceError):
            self.validate(self.payload, "abc")

    def test_audience_validation_fails_str_list(self) -> None:
        with self.assertRaises(InvalidAudienceError):
            self.validate(self.payload, ["123"])

    def test_audience_validation_fails_list_str(self) -> None:
        self.payload.aud = ["123"]
        with self.assertRaises(InvalidAudienceError):
            self.validate(self.payload, "123")

    def test_audience_validation_fails_list_list(self) -> None:
        self.payload.aud = ["123"]
        with self.assertRaises(InvalidAudienceError):
            self.validate(self.payload, ["456"])

    def test_audience_validation_passes_str_str(self) -> None:
        self.validate(self.payload, "123")

    def test_audience_validation_passes_list_list(self) -> None:
        self.payload.aud = ["123"]
        self.validate(self.payload, ["123"])


class TestAuthTimeValidator(TestCase):
    def setUp(self) -> None:
        self.validate = AuthTimeValidator()
        self.payload = Mock(Payload)
        self.payload.auth_time = None

    def test_auth_time_validation_fails(self) -> None:
        self.payload.auth_time = 123
        with self.assertRaises(InvalidAuthTimeError):
            self.validate(self.payload, 456)

    def test_auth_time_validation_passes_when_auth_time_none(self) -> None:
        self.validate(self.payload, 123)

    def test_auth_time_validation_passes_when_auth_time_as_expected(self) -> None:
        self.payload.auth_time = 123
        self.validate(self.payload, 123)


class TestRefreshedNonceValidator(TestCase):
    def setUp(self) -> None:
        self.validate = RefreshedNonceValidator()
        self.payload = Mock(Payload)
        self.payload.nonce = None

    def test_nonce_validation_fails(self) -> None:
        self.payload.nonce = "abc"
        with self.assertRaises(InvalidNonceError):
            self.validate(self.payload, "def")

    def test_nonce_validation_passes_when_nonce_none(self) -> None:
        self.validate(self.payload, "abc")

    def test_nonce_validation_passes_when_nonce_as_expected(self) -> None:
        self.payload.nonce = "abc"
        self.validate(self.payload, "abc")
