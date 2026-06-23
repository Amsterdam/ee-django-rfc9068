from time import sleep
from typing import Literal

from django.contrib.auth import get_user_model
from django.contrib.staticfiles.testing import StaticLiveServerTestCase
from django.test import override_settings
from selenium.common import NoSuchElementException
from selenium.webdriver import ChromeOptions, Remote
from selenium.webdriver.common.by import By
from selenium.webdriver.remote.webelement import WebElement

UserModel = get_user_model()


class BaseTest(StaticLiveServerTestCase):
    USERNAME: Literal["ff74b3f3-f174-4a28-a059-f776d34ffbc1"] = \
        "ff74b3f3-f174-4a28-a059-f776d34ffbc1"

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.selenium = Remote(
            command_executor="http://localhost:4444/wd/hub",
            options=ChromeOptions(),
        )
        cls.selenium.implicitly_wait(3)

    def setUp(self) -> None:
        UserModel.objects.create_superuser(  # ty: ignore[unresolved-attribute]
            self.USERNAME,
            "admin@example.com",
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.selenium.quit()
        super().tearDownClass()

    def login(self) -> WebElement:
        self.selenium.get(f"{self.live_server_url}/admin/login/")
        self.selenium.find_element(By.ID, "login-button").click()

        # Redirects to keycloak
        self.selenium.find_element(By.ID, "username").send_keys("admin")
        self.selenium.find_element(By.ID, "password").send_keys("admin")
        self.selenium.find_element(By.ID, "kc-login").click()

        # Redirects back to redirect_uri
        return self.selenium.find_element(
            By.XPATH,
            "/html/body/div/header/div[2]/strong",
        )


class TestAdminLogin(BaseTest):
    def test_admin_login(self) -> None:
        element = self.login()
        # We should now see the admin dashboard
        self.assertEqual(element.text, self.USERNAME.upper())


@override_settings(
    RFC9068_CLIENT_ID="django-rfc9068-with-fast-expiry",
    RFC9068_CLIENT_SECRET="W7XuuuwZCAa3PJkESqOSl56S7YL3hc6c",  # noqa: S106
)
class TestAdminNavigateToUsers(BaseTest):
    def test_navigate_to_users(self) -> None:
        self.login()

        # Wait for tokens to expire
        sleep(11)

        # Click on the "users" link to load a page of which the url is not excluded
        # which should trigger a token refresh by the middleware
        self.selenium.find_element(
            By.XPATH,
            "/html/body/div/div/main/div/div[1]/div/table/tbody/tr[2]/th/a",
        ).click()

        # And land us on the user list page with our user in it
        element = self.selenium.find_element(
            By.XPATH,
            "/html/body/div/div/main/div/div/div/div/form/div[2]/table/tbody/tr[1]/th/a",
        )
        self.assertEqual(element.text, self.USERNAME)

class TestAdminLogout(BaseTest):
    def test_admin_logout(self) -> None:
        self.login()

        # Redirects to Keycloak which should redirect us to the admin login page
        self.selenium.find_element(By.ID, "logout-form-button").click()

        # The login page has the login button
        self.selenium.find_element(By.ID, "login-button")

        # But no logout button
        with self.assertRaises(NoSuchElementException):
            self.selenium.find_element(By.ID, "logout-form-button")
