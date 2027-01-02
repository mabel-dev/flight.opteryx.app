"""Flight reads each workspace through the metastore it links to, by the shared resolver.

What a workspace resolves to is tested with the resolver, in
opteryx-shared-services' tests/test_workspace_resolver.py.
"""

import app.flight.query  # noqa: F401 - installs the resolvers
import opteryx.connectors as connectors
from opteryx_shared_services import workspace_resolver


def test_queries_use_the_resolvers():
    """Without them a bound workspace answers every query with no rows and no error."""
    installed = list(vars(connectors).values())
    assert workspace_resolver.resolve_workspace in installed
    assert workspace_resolver.resolve_workspace_settings in installed
