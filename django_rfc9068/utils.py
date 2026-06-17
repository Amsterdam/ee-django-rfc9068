from abc import ABCMeta, abstractmethod
from base64 import urlsafe_b64encode
from hashlib import sha256

from django.utils.crypto import get_random_string
from django.utils.encoding import force_bytes


class StateGeneratorInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self) -> str: ...


class StateGenerator(StateGeneratorInterface):
    def __call__(self) -> str:
        return get_random_string(length=32)


class NonceGeneratorInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self) -> str: ...


class NonceGenerator(NonceGeneratorInterface):
    def __call__(self) -> str:
        return get_random_string(length=32)


class CodeVerifierGeneratorInterface(metaclass=ABCMeta):
    """code_verifier = high-entropy cryptographic random STRING using the
    unreserved characters [A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~"
    from Section 2.3 of [RFC3986], with a minimum length of 43 characters
    and a maximum length of 128 characters.
    """

    @abstractmethod
    def __call__(self) -> str: ...


class CodeVerifierGenerator(CodeVerifierGeneratorInterface):
    def __call__(self) -> str:
        return get_random_string(length=64)


class CodeChallengeGeneratorInterface(metaclass=ABCMeta):
    @abstractmethod
    def __call__(self, code_verifier: str) -> str: ...


class CodeChallengeGenerator(CodeChallengeGeneratorInterface):
    def __call__(self, code_verifier: str) -> str:
        code_challenge = urlsafe_b64encode(
            force_bytes(
                sha256(
                    code_verifier.encode("ascii"),
                ).digest(),
            ),
        ).decode("utf-8")

        return code_challenge.rstrip("=")
