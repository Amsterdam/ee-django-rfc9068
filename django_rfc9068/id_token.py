import base64
import logging
from abc import ABCMeta, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from jwt import InvalidSignatureError as PyJWTInvalidSignatureError
from jwt import PyJWKClient, PyJWS
from pydantic import AnyHttpUrl, BaseModel, ValidationError
from rfc9068.parser import (
    Padder,
    PadderInterface,
    SignatureParser,
    SignatureParserInterface,
)
from rfc9068.signature import JWKResolverInterface, PyJwtJWKResolver

logger = logging.getLogger(__name__)


class InvalidTokenError(Exception): ...


class InvalidHeaderError(InvalidTokenError): ...


class InvalidPayloadError(InvalidTokenError): ...


class InvalidSignatureError(InvalidTokenError): ...


class InvalidIssuerError(InvalidPayloadError): ...


class InvalidAudienceError(InvalidPayloadError): ...


class ExpiredTokenError(InvalidPayloadError): ...


class JWTHeader(BaseModel):
    typ: Literal["JWT"]
    alg: Literal["RS256"]
    kid: str


class Payload(BaseModel):
    model_config = {"extra": "allow"}

    iss: AnyHttpUrl
    sub: str
    aud: str | list[str]
    exp: int
    iat: int
    email: str
    auth_time: int | None = None
    nonce: str | None = None
    acr: str | None = None
    amr: list[str] | None = None
    azp: str | None = None


@dataclass
class ParsedIDToken:
    header: JWTHeader
    raw_header: str
    payload: Payload
    raw_payload: str
    signature: bytes


class HeaderParserInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self, header: str) -> JWTHeader: ...


class HeaderParser(HeaderParserInterface):
    def __call__(self, header: str) -> JWTHeader:
        decoded_header = base64.urlsafe_b64decode(header)
        try:
            return JWTHeader.model_validate_json(decoded_header)
        except ValidationError as e:
            raise InvalidHeaderError(str(e)) from e


class PayloadParserInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self, payload: str) -> Payload: ...


class PayloadParser(PayloadParserInterface):
    def __call__(self, payload: str) -> Payload:
        decoded_payload = base64.urlsafe_b64decode(payload).decode()
        try:
            return Payload.model_validate_json(decoded_payload)
        except ValidationError as e:
            raise InvalidPayloadError(str(e)) from e


class IDTokenParserInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self, id_token: str) -> ParsedIDToken: ...


class IDTokenParser(IDTokenParserInterface):
    _add_padding: PadderInterface
    _parse_header: HeaderParserInterface
    _parse_payload: PayloadParserInterface
    _parse_signature: SignatureParserInterface

    def __init__(
        self,
        padder: PadderInterface,
        header_parser: HeaderParserInterface,
        payload_parser: PayloadParserInterface,
        signature_parser: SignatureParserInterface,
    ) -> None:
        self._add_padding = padder
        self._parse_header = header_parser
        self._parse_payload = payload_parser
        self._parse_signature = signature_parser

    def __call__(self, id_token: str) -> ParsedIDToken:
        raw_header, raw_payload, signature = id_token.split(".")

        padded_header = self._add_padding(raw_header)
        padded_payload = self._add_padding(raw_payload)
        padded_signature = self._add_padding(signature)

        header = self._parse_header(padded_header)
        payload = self._parse_payload(padded_payload)

        decoded_signature = self._parse_signature(padded_signature)

        return ParsedIDToken(
            header,
            raw_header,
            payload,
            raw_payload,
            decoded_signature,
        )


class SignatureValidatorInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(
        self,
        header: JWTHeader,
        raw_header: str,
        raw_payload: str,
        signature: bytes,
        algorithms: Sequence[str],
    ) -> None:
        """Implementations should raise InvalidSignatureError if invalid."""


class PyJwtSignatureValidator(SignatureValidatorInterface):
    _get_signing_key: JWKResolverInterface
    _jws: PyJWS

    def __init__(self, jwk_resolver: JWKResolverInterface, jws: PyJWS) -> None:
        self._get_signing_key = jwk_resolver
        self._jws = jws

    def __call__(
        self,
        header: JWTHeader,
        raw_header: str,
        raw_payload: str,
        signature: bytes,
        algorithms: Sequence[str],
    ) -> None:
        signing_key = self._get_signing_key(header.kid)

        try:
            self._jws._verify_signature(  # noqa: SLF001
                f"{raw_header}.{raw_payload}".encode(),
                header.model_dump(),
                signature,
                signing_key,
                algorithms,
            )
        except PyJWTInvalidSignatureError as e:
            msg = "Invalid signature, the token may have been tampered with!"
            raise InvalidSignatureError(msg) from e


class IssuerValidatorInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self, claims: Payload, expected_issuer: str) -> None:
        """Implementations should raise InvalidIssuerError if invalid."""


class IssuerValidator(IssuerValidatorInterface):
    def __call__(self, claims: Payload, expected_issuer: str) -> None:
        issuer = str(claims.iss)

        if issuer != expected_issuer:
            msg = f"Expected issuer '{expected_issuer}', got '{issuer}'!"
            raise InvalidIssuerError(msg)


class AudienceValidatorInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self, claims: Payload, expected_audience: str) -> None:
        """Implementations should raise InvalidAudienceError if invalid."""


class AudienceValidator(AudienceValidatorInterface):
    def __call__(self, claims: Payload, expected_audience: str) -> None:
        audience = claims.aud
        if isinstance(audience, str) and audience != expected_audience:
            msg = f"Expected audience '{expected_audience}', got '{audience}'!"
            raise InvalidAudienceError(msg)

        if expected_audience not in audience:
            msg = (f"Expected audience '{expected_audience}' not in "
                   f"'{', '.join(aud for aud in audience)}'")
            raise InvalidAudienceError(msg)


class ExpirationValidatorInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self, claims: Payload) -> None:
        """Implementations should raise ExpiredTokenError if invalid."""


class ExpirationValidator(ExpirationValidatorInterface):
    def __call__(self, claims: Payload) -> None:
        now = datetime.now(UTC).timestamp()
        exp = claims.exp
        if exp <= now:
            msg = "The token is expired!"
            raise ExpiredTokenError(msg)


class IDTokenValidatorInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self, id_token: str) -> ParsedIDToken: ...


class IDTokenValidator(IDTokenValidatorInterface):
    _parse_id_token: IDTokenParserInterface
    _validate_signature: SignatureValidatorInterface
    _validate_issuer: IssuerValidatorInterface
    _validate_audience: AudienceValidatorInterface
    _validate_expiration: ExpirationValidatorInterface
    _algorithms: Sequence[str]
    _issuer: str
    _audience: str

    def __init__(
        self,
        id_token_parser: IDTokenParserInterface,
        signature_validator: SignatureValidatorInterface,
        issuer_validator: IssuerValidatorInterface,
        audience_validator: AudienceValidatorInterface,
        expiration_validator: ExpirationValidatorInterface,
        algorithms: Sequence[str],
        issuer: str,
        audience: str,
    ) -> None:
        self._parse_id_token = id_token_parser
        self._validate_signature = signature_validator
        self._validate_issuer = issuer_validator
        self._validate_audience = audience_validator
        self._validate_expiration = expiration_validator
        self._algorithms = algorithms
        self._issuer = issuer
        self._audience = audience

    def __call__(self, id_token: str) -> ParsedIDToken:
        parsed_id_token = self._parse_id_token(id_token)

        self._validate_signature(
            parsed_id_token.header,
            parsed_id_token.raw_header,
            parsed_id_token.raw_payload,
            parsed_id_token.signature,
            self._algorithms,
        )
        self._validate_issuer(parsed_id_token.payload, self._issuer)
        self._validate_audience(parsed_id_token.payload, self._audience)
        self._validate_expiration(parsed_id_token.payload)

        return parsed_id_token


class IDTokenValidatorFactory:
    @staticmethod
    def create(issuer: str, audience: str, jwks_url: str) -> IDTokenValidator:
        return IDTokenValidator(
            IDTokenParser(
                Padder(),
                HeaderParser(),
                PayloadParser(),
                SignatureParser(),
            ),
            PyJwtSignatureValidator(
                PyJwtJWKResolver(
                    PyJWKClient(jwks_url),
                ),
                PyJWS(),
            ),
            IssuerValidator(),
            AudienceValidator(),
            ExpirationValidator(),
            ["RS256"],
            issuer,
            audience,
        )
