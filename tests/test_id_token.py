import base64
import json

from django.test import TestCase

from django_rfc9068.id_token import HeaderParser, InvalidHeaderError


class TestHeaderParser(TestCase):
    def setUp(self) -> None:
        self.parse = HeaderParser()

    def test_header_parser(self) -> None:
        header = base64.urlsafe_b64encode(
            json.dumps({"typ": "JWT", "alg": "RS256", "kid": "1234"}).encode(),
        )

        self.parse(header.decode())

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
