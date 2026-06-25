from unittest import TestCase
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TransactionTestCase

from django_rfc9068.utils import (
    CodeChallengeGenerator,
    CodeVerifierGenerator,
    NonceGenerator,
    StateGenerator,
    UserFinderOrCreator,
)

UserModel = get_user_model()


class TestStateGenerator(TestCase):
    def setUp(self) -> None:
        self.generate_state = StateGenerator()

    def test_generates_state(self) -> None:
        expected_state = "1234ABCD"

        with patch("django_rfc9068.utils.get_random_string") as mock_get_random_string:
            mock_get_random_string.return_value = expected_state
            state = self.generate_state()

        self.assertEqual(state, expected_state)


class TestNonceGenerator(TestCase):
    def setUp(self) -> None:
        self.generate_nonce = NonceGenerator()

    def test_generates_nonce(self) -> None:
        expected_nonce = "1234ABCD"

        with patch("django_rfc9068.utils.get_random_string") as mock_get_random_string:
            mock_get_random_string.return_value = expected_nonce
            nonce = self.generate_nonce()

        self.assertEqual(nonce, expected_nonce)


class TestCodeVerifierGenerator(TestCase):
    def setUp(self) -> None:
        self.generate_code_verifier = CodeVerifierGenerator()

    def test_generates_code_verifier(self) -> None:
        expected_code_verifier = "1234ABCD"

        with patch("django_rfc9068.utils.get_random_string") as mock_get_random_string:
            mock_get_random_string.return_value = expected_code_verifier
            code_verifier = self.generate_code_verifier()

        self.assertEqual(code_verifier, expected_code_verifier)

class TestCodeChallengeGenerator(TestCase):
    def setUp(self) -> None:
        self.generate_code_challenge = CodeChallengeGenerator()

    def test_generates_code_challenge(self) -> None:
        code_challenge = self.generate_code_challenge("123456ABCDEF")
        self.assertEqual(code_challenge, "Gz7xV8Auee6n7n2QeKJWjWtpYiBxQwfvh15bToomr5o")


class TestUserFinderOrCreator(TransactionTestCase):
    def setUp(self) -> None:
        self.find_or_create_user = UserFinderOrCreator()

    def test_can_find_user(self) -> None:
        user = UserModel.objects.create_user(username="test")  # ty: ignore[unresolved-attribute]

        result = self.find_or_create_user("test")

        self.assertEqual(result, user)

    def test_can_create_user(self) -> None:
        user = self.find_or_create_user("test")

        self.assertEqual(user.get_username(), "test")
