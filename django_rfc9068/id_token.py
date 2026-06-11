import logging
from abc import ABCMeta, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from jwt import PyJWKClient, PyJWS
from pydantic import EmailStr, StrictInt, StrictStr
from rfc9068.parser import (
    AbstractParser,
    BaseJWTHeader,
    Padder,
    PadderInterface,
    SignatureParser,
    SignatureParserInterface,
)
from rfc9068.payload import (
    AudienceValidator,
    AudienceValidatorInterface,
    BasePayload,
    ExpirationValidator,
    ExpirationValidatorInterface,
    IssuerValidator,
    IssuerValidatorInterface,
)
from rfc9068.signature import (
    PyJwtJWKResolver,
    PyJwtSignatureValidator,
    SignatureValidatorInterface,
)

logger = logging.getLogger(__name__)


class InvalidTokenError(Exception): ...


class InvalidHeaderError(InvalidTokenError): ...


class InvalidPayloadError(InvalidTokenError): ...


class InvalidNonceError(InvalidTokenError): ...


class JWTHeader(BaseJWTHeader):
    typ: Literal["JWT"]
    alg: Literal["RS256"]
    kid: StrictStr


class Payload(BasePayload):
    model_config = {"extra": "allow"}  # noqa: RUF012

    email: EmailStr
    auth_time: StrictInt | None = None
    nonce: StrictStr | None = None
    acr: StrictStr | None = None
    amr: list[StrictStr] | None = None
    azp: StrictStr | None = None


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


class HeaderParser(
    AbstractParser[JWTHeader, InvalidHeaderError],
    HeaderParserInterface,
):
    def get_model_type(self) -> type[JWTHeader]:
        return JWTHeader

    def get_exception_type(self) -> type[InvalidHeaderError]:
        return InvalidHeaderError


class PayloadParserInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self, payload: str) -> Payload: ...


class PayloadParser(
    AbstractParser[Payload, InvalidPayloadError],
    PayloadParserInterface,
):
    def get_model_type(self) -> type[Payload]:
        return Payload

    def get_exception_type(self) -> type[InvalidPayloadError]:
        return InvalidPayloadError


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


class NonceValidatorInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self, payload: Payload, nonce: str) -> None: ...


class NonceValidator(NonceValidatorInterface):
    def __call__(self, payload: Payload, nonce: str) -> None:
        if payload.nonce != nonce:
            msg = "Nonce mismatch!"
            raise InvalidNonceError(msg)


class IDTokenValidatorInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self, id_token: str, nonce: str) -> ParsedIDToken: ...


class IDTokenValidator(IDTokenValidatorInterface):
    _parse_id_token: IDTokenParserInterface
    _validate_signature: SignatureValidatorInterface
    _validate_issuer: IssuerValidatorInterface
    _validate_audience: AudienceValidatorInterface
    _validate_expiration: ExpirationValidatorInterface
    _validate_nonce: NonceValidatorInterface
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
        nonce_validator: NonceValidatorInterface,
        algorithms: Sequence[str],
        issuer: str,
        audience: str,
    ) -> None:
        self._parse_id_token = id_token_parser
        self._validate_signature = signature_validator
        self._validate_issuer = issuer_validator
        self._validate_audience = audience_validator
        self._validate_expiration = expiration_validator
        self._validate_nonce = nonce_validator
        self._algorithms = algorithms
        self._issuer = issuer
        self._audience = audience

    def __call__(self, id_token: str, nonce: str) -> ParsedIDToken:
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
        self._validate_nonce(parsed_id_token.payload, nonce)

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
            NonceValidator(),
            ["RS256"],
            issuer,
            audience,
        )
