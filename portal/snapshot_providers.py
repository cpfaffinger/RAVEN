"""The hosters RAVEN can snapshot.

To add one, subclass ``snapshots.Provider`` in its own module and list it here.
Database, schedule, forms, alarms and rotation need no change; install.sh has to
install the new module.
"""

from __future__ import annotations

from contabo import ContaboProvider
from snapshots import Provider


PROVIDERS: dict[str, type[Provider]] = {provider.key: provider for provider in (ContaboProvider,)}
