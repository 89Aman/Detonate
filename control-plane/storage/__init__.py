"""Pluggable persistence layer (SQLite WAL & Cloud Firestore)."""

from control_plane.storage.base import StoreProtocol
from control_plane.storage.firestore_store import FirestoreStore

__all__ = ["FirestoreStore", "StoreProtocol"]
