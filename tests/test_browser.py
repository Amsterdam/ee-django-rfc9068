from django.contrib.auth import get_user_model
from django.contrib.staticfiles.testing import StaticLiveServerTestCase
from selenium.common import NoSuchElementException
from selenium.webdriver import ChromeOptions, Remote
from selenium.webdriver.common.by import By

UserModel = get_user_model()

class TestAdminLogin(StaticLiveServerTestCase):
    host = "0.0.0.0"  # noqa: S104
    port = 8080

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.selenium = Remote(
            command_executor="http://localhost:4444/wd/hub",
            options=ChromeOptions(),
        )
        cls.selenium.implicitly_wait(10)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.selenium.quit()
        super().tearDownClass()

    def test_admin_login(self) -> None:
        UserModel.objects.create_superuser(  # ty: ignore[unresolved-attribute]
            "ff74b3f3-f174-4a28-a059-f776d34ffbc1",
            "admin@example.com",
        )

        self.selenium.get("http://localhost:8080/admin/login")
        self.selenium.find_element(By.ID, "login-button").click()

        # Redirects to keycloak
        self.selenium.find_element(By.ID, "username").send_keys("admin")
        self.selenium.find_element(By.ID, "password").send_keys("admin")
        self.selenium.find_element(By.ID, "kc-login").click()

        # Redirects back to redirect_uri
        # We should now see the admin dashboard
        element = self.selenium.find_element(
            By.XPATH,
            "/html/body/div/header/div[2]/strong",
        )
        self.assertEqual(element.text, "FF74B3F3-F174-4A28-A059-F776D34FFBC1")

    def test_admin_logout(self) -> None:
        # Redirects to Keycloak which should redirect us to the admin login page
        self.selenium.find_element(By.ID, "logout-form-button").click()

        # The login page has the login button
        self.selenium.find_element(By.ID, "login-button")

        # But no logout button
        with self.assertRaises(NoSuchElementException):
            self.selenium.find_element(By.ID, "logout-form-button")
