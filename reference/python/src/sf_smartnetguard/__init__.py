"""
sf-smartnetguard -- network device governance pack on the iaiso-governor core.

Governs routers, switches, firewalls and APs through per-vendor adapters that map a
normalized device snapshot onto the universal measure->score->decide->record loop.
"""
from ._version import __version__
from .net import DeviceSnapshot, RiskRule, VendorProfile
from .pack import HARD_DENY, NetGuard
from .sim import simulate
from .vendors import NetAdapter, REGISTRY, adapter_for

__all__ = [
    "__version__",
    "NetGuard", "HARD_DENY",
    "DeviceSnapshot", "VendorProfile", "RiskRule",
    "NetAdapter", "REGISTRY", "adapter_for",
    "simulate",
]
