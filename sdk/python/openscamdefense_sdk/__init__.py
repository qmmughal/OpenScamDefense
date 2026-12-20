"""OpenScamDefense Python SDK package."""

from openscamdefense_sdk.client import (
    AsyncOpenScamDefenseClient,
    LocalOpenScamDefenseClient,
    OpenScamDefenseClient,
)
from openscamdefense_sdk.exceptions import APIResponseError, OpenScamDefenseSDKError

__version__ = "1.0.0"
__all__ = [
    "APIResponseError",
    "AsyncOpenScamDefenseClient",
    "LocalOpenScamDefenseClient",
    "OpenScamDefenseClient",
    "OpenScamDefenseSDKError",
    "__version__",
]
