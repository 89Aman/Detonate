"""Firebase Authentication helpers for the DetonatePilot Control Plane."""

from control_plane.auth.firebase_auth import AuthenticatedUser, verify_firebase_token

__all__ = ["AuthenticatedUser", "verify_firebase_token"]
