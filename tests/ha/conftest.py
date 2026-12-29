"""Enable real HA custom integration loading for an isolated test runtime."""
import pytest


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    """Enable the repository custom integration."""
    yield
