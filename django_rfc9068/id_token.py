import logging
import time
from abc import ABCMeta, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from django.conf import settings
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
    InvalidAudienceError,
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


class InvalidNonceError(InvalidPayloadError): ...


class InvalidSubjectError(InvalidPayloadError): ...


class InvalidIssuedAtError(InvalidPayloadError): ...


class InvalidAuthTimeError(InvalidPayloadError): ...


class ValidHeaderTypes(StrEnum):
    JWT = "JWT"

class JWTHeader(BaseJWTHeader):
    typ: ValidHeaderTypes
    kid: StrictStr


class Payload(BasePayload):
    model_config = {"extra": "allow"}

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
    def __call__(self, parseable: str) -> JWTHeader: ...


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
    def __call__(self, parseable: str) -> Payload: ...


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


class SubjectValidatorInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self, payload: Payload, expected_subject: str) -> None: ...


class SubjectValidator(SubjectValidatorInterface):
    def __call__(self, payload: Payload, expected_subject: str) -> None:
        if payload.sub != expected_subject:
            msg = "Subject mismatch!"
            raise InvalidSubjectError(msg)


class IssuedAtValidatorInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self, payload: Payload) -> None: ...


class IssuedAtValidator(IssuedAtValidatorInterface):
    def __call__(self, payload: Payload) -> None:
        current_time = time.time()
        # IAT should be greater than current time - 5 seconds
        # and smaller than current time + 5 seconds
        if payload.iat < current_time - 5 or payload.iat > current_time + 5:
            msg = ("The token was issued longer than 5 seconds ago or more than 5 "
                   "seconds into the future!")
            raise InvalidIssuedAtError(msg)


class RefreshedAudienceValidatorInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(
        self,
        payload: Payload,
        expected_audience: str | list[str],
    ) -> None: ...


class RefreshedAudienceValidator(RefreshedAudienceValidatorInterface):
    def __call__(
        self,
        payload: Payload,
        expected_audience: str | list[str],
    ) -> None:
        if payload.aud != expected_audience:
            msg = "Audience mismatch!"
            raise InvalidAudienceError(msg)


class AuthTimeValidatorInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self, payload: Payload, expected_auth_time: int) -> None: ...


class AuthTimeValidator(AuthTimeValidatorInterface):
    def __call__(self, payload: Payload, expected_auth_time: int) -> None:
        if payload.auth_time is not None and payload.auth_time != expected_auth_time:
            msg = "Auth time mismatch!"
            raise InvalidAuthTimeError(msg)


class RefreshedNonceValidatorInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self, payload: Payload, expected_nonce: str) -> None: ...


class RefreshedNonceValidator(RefreshedNonceValidatorInterface):
    def __call__(self, payload: Payload, expected_nonce: str) -> None:
        if payload.nonce is not None and payload.nonce != expected_nonce:
            msg = "Nonce mismatch!"
            raise InvalidNonceError(msg)


class RefreshedIDTokenValidatorInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(
        self,
        parsed_id_token: ParsedIDToken,
        refreshed_id_token: str,
    ) -> ParsedIDToken: ...


class RefreshedIDTokenValidator(RefreshedIDTokenValidatorInterface):
    """Parse and validate refreshed ID token following:
    https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokenResponse
    """

    _parse_id_token: IDTokenParserInterface
    _validate_signature: SignatureValidatorInterface
    _validate_issuer: IssuerValidatorInterface
    _validate_subject: SubjectValidatorInterface
    _validate_issued_at: IssuedAtValidatorInterface
    _validate_refreshed_audience: RefreshedAudienceValidatorInterface
    _validate_auth_time: AuthTimeValidatorInterface
    _validate_nonce: RefreshedNonceValidatorInterface
    _algorithms: Sequence[str]

    def __init__(
        self,
        id_token_parser: IDTokenParserInterface,
        signature_validator: SignatureValidatorInterface,
        issuer_validator: IssuerValidatorInterface,
        subject_validator: SubjectValidatorInterface,
        issued_at_validator: IssuedAtValidatorInterface,
        refreshed_audience_validator: RefreshedAudienceValidatorInterface,
        auth_time_validator: AuthTimeValidatorInterface,
        nonce_validator: RefreshedNonceValidatorInterface,
        algorithms: Sequence[str],
    ) -> None:
        self._parse_id_token = id_token_parser
        self._validate_signature = signature_validator
        self._validate_issuer = issuer_validator
        self._validate_subject = subject_validator
        self._validate_issued_at = issued_at_validator
        self._validate_refreshed_audience = refreshed_audience_validator
        self._validate_auth_time = auth_time_validator
        self._validate_nonce = nonce_validator
        self._algorithms = algorithms

    def __call__(
        self,
        parsed_id_token: ParsedIDToken,
        refreshed_id_token: str,
    ) -> ParsedIDToken:
        parsed_refreshed_id_token = self._parse_id_token(refreshed_id_token)

        self._validate_signature(
            parsed_refreshed_id_token.header,
            parsed_refreshed_id_token.raw_header,
            parsed_refreshed_id_token.raw_payload,
            parsed_refreshed_id_token.signature,
            self._algorithms,
        )

        # its iss Claim Value MUST be the same as in the ID Token issued when the
        # original authentication occurred
        self._validate_issuer(
            parsed_refreshed_id_token.payload, str(parsed_id_token.payload.iss),
        )

        # its sub Claim Value MUST be the same as in the ID Token issued when the
        # original authentication occurred
        self._validate_subject(
            parsed_refreshed_id_token.payload, parsed_id_token.payload.sub,
        )

        # its iat Claim MUST represent the time that the new ID Token is issued,
        self._validate_issued_at(parsed_refreshed_id_token.payload)

        # its aud Claim Value MUST be the same as in the ID Token issued when the
        # original authentication occurred
        self._validate_refreshed_audience(
            parsed_refreshed_id_token.payload, parsed_id_token.payload.aud,
        )

        # if the ID Token contains an auth_time Claim, its value MUST represent
        # the time of the original authentication - not the time that the new ID
        # token is issued
        if parsed_id_token.payload.auth_time is not None:
            self._validate_auth_time(
                parsed_refreshed_id_token.payload, parsed_id_token.payload.auth_time,
            )

        # it SHOULD NOT have a nonce Claim, even when the ID Token issued at the
        # time of the original authentication contained nonce; however, if it is
        # present, its value MUST be the same as in the ID Token issued at the
        # time of the original authentication, and otherwise, the same rules apply
        # as apply when issuing an ID Token at the time of the original
        # authentication.
        if parsed_id_token.payload.nonce is not None:
            self._validate_nonce(
                parsed_refreshed_id_token.payload, parsed_id_token.payload.nonce,
            )

        return parsed_refreshed_id_token


class RefreshedIDTokenValidatorFactory:
    @staticmethod
    def create() -> RefreshedIDTokenValidator:
        return RefreshedIDTokenValidator(
            IDTokenParser(
                Padder(),
                HeaderParser(),
                PayloadParser(),
                SignatureParser(),
            ),
            PyJwtSignatureValidator(
                PyJwtJWKResolver(
                    PyJWKClient(settings.RFC9068_JWKS_URL),
                ),
                PyJWS(),
            ),
            IssuerValidator(),
            SubjectValidator(),
            IssuedAtValidator(),
            RefreshedAudienceValidator(),
            AuthTimeValidator(),
            RefreshedNonceValidator(),
            ["RS256"],
        )
